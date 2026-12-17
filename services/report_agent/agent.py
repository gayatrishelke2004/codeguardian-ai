"""Report Generator Agent: groups, explains and renders validated findings as JSON, HTML and PDF.

The JSON report is the source of truth; HTML and PDF are rendered from it. When the
Report Validation Agent returns defects, build_report is called again with them so it
can correct the draft (bounded by MAX_REPORT_RETRIES in the orchestrator).
"""

from __future__ import annotations

import io
import os
from collections import Counter
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from common.config import get_settings
from common.llm import get_chat_model
from common.logging import setup
from common.models import SEVERITY_RANK, Finding, Severity, utcnow
from mcp_servers.analysis_mcp.normalisers.external import mask

log = setup("report")
TEMPLATES = Path(__file__).parent / "templates"
SEVERITIES = ["critical", "major", "minor", "info"]
CATEGORIES = ["vulnerability", "bug", "error", "code_smell"]


def risk_rating(counts: dict) -> str:
    if counts.get("critical"):
        return "Critical"
    if counts.get("major"):
        return "High"
    if counts.get("minor"):
        return "Medium"
    return "Low"


class ReportAgent:
    def __init__(self):
        self.env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html", "j2"]))
        self.llm = get_chat_model()
        self._corrupted: set = set()

    def build_report(
        self,
        meta: dict,
        validated: list[dict],
        suppressed: list[dict],
        fixed: list[dict],
        scope: dict,
        defects: list[str] | None = None,
    ) -> dict:
        findings = [Finding(**f) for f in validated]
        if defects:
            findings = self._correct(findings, defects)
        sev = Counter(f.severity.value for f in findings)
        cat = Counter(f.category.value for f in findings)
        matrix = {
            c: {s: sum(1 for f in findings if f.category.value == c and f.severity.value == s) for s in SEVERITIES}
            for c in CATEGORIES
        }
        per_file = Counter()
        for f in findings:
            per_file[f.file_path] += SEVERITY_RANK[f.severity] * 10 + 1
        top_files = [
            {"file": p, "findings": sum(1 for f in findings if f.file_path == p)} for p, _ in per_file.most_common(5)
        ]
        s = get_settings()
        report = {
            "schema_version": "1.0",
            "executive_summary": {
                "repository": meta.get("repo"),
                "branch": meta.get("ref"),
                "commit": meta.get("commit"),
                "mode": meta.get("mode"),
                "pr_number": meta.get("pr_number"),
                "scan_id": meta.get("scan_id"),
                "scan_date": utcnow(),
                "tools": sorted(k for k, v in scope.get("tools", {}).items() if v),
                "model": s.chat_deployment if self.llm else "none (deterministic mode)",
                "overall_risk": risk_rating(sev),
                "counts_by_severity": {k: sev.get(k, 0) for k in SEVERITIES},
                "counts_by_category": {k: cat.get(k, 0) for k in CATEGORIES},
                "total_findings": len(findings),
                "gate_result": meta.get("gate_result"),
                "narrative": self._narrative(findings, sev),
            },
            "scope": {
                "files_scanned": len(scope.get("files_scanned", [])),
                "files_skipped": scope.get("files_skipped", []),
                "tools_available": scope.get("tools", {}),
                "tool_errors": scope.get("tool_errors", []),
                "knowledge_sources": [
                    "OWASP Top 10 2021",
                    "MITRE CWE",
                    "Python secure coding guide",
                    "Organisation coding standards",
                    "Remediation patterns",
                ],
                "limits": {
                    "max_files": s.max_files,
                    "max_llm_files": s.max_llm_files,
                    "max_tokens_per_file": s.max_tokens_per_file,
                },
                "rejected_by_validator": scope.get("rejected_count", 0),
            },
            "overview": {
                "matrix": matrix,
                "top_files": top_files,
                "new": sum(1 for f in findings if f.status == "new"),
                "existing": sum(1 for f in findings if f.status == "existing"),
                "fixed": len(fixed),
            },
            "findings": [{**f.model_dump(mode="json"), "fingerprint": f.fingerprint()} for f in findings],
            "suppressed": suppressed,
            "fixed": [{k: x.get(k) for k in ("title", "file_path", "start_line", "fingerprint")} for x in fixed],
            "dependencies_and_secrets": {
                "dependencies": [f.model_dump(mode="json") for f in findings if f.cwe == "CWE-1395"],
                "secrets": [
                    {"id": f.id, "file_path": f.file_path, "line": f.start_line, "masked": _mask_line(f.evidence)}
                    for f in findings
                    if f.cwe == "CWE-798"
                ],
            },
            "code_quality": [f.model_dump(mode="json") for f in findings if f.category.value == "code_smell"],
            "recommendations": self._recommendations(findings),
            "validation_record": None,
            "appendix": {
                "limitations": [
                    "Static analysis plus LLM reasoning; no dynamic testing (DAST) was performed.",
                    "Primary language support is Python; other files get secret and dependency checks only.",
                    "Secrets are masked in this report and in logs.",
                ]
            },
        }
        # secrets are masked in every place the evidence is displayed
        for f in report["findings"] + report["dependencies_and_secrets"]["dependencies"]:
            if f.get("cwe") == "CWE-798":
                f["evidence_display"] = _mask_line(f["evidence"])
        mode = os.environ.get("CG_CORRUPT_REPORT")  # test hook for the retry / fail-closed path
        if mode in ("once", "always") and report["findings"]:
            if mode == "always" or meta.get("scan_id") not in self._corrupted:
                self._corrupted.add(meta.get("scan_id"))
                report = _corrupt(report)
        return report

    # ------------------------------------------------------------ rendering
    def render(self, report: dict) -> dict[str, bytes]:
        import copy

        report = copy.deepcopy(report)
        for f in report.get("findings", []) + report.get("dependencies_and_secrets", {}).get("dependencies", []):
            if f.get("cwe") == "CWE-798":  # published copies never contain the raw secret
                f["evidence"] = f.get("evidence_display") or _mask_line(f["evidence"])
        html = self.env.get_template("report.html.j2").render(r=report, sev_order=SEVERITIES).encode()
        out = {"report.json": _json(report), "report.html": html}
        pdf = self._pdf(report)
        if pdf:
            out["report.pdf"] = pdf
        return out

    def _pdf(self, r: dict) -> bytes | None:
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet
            from reportlab.platypus import Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle
        except ImportError:
            log.info("reportlab not installed: PDF skipped")
            return None
        from xml.sax.saxutils import escape

        st = getSampleStyleSheet()
        es = r["executive_summary"]
        buf = io.BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=A4, title="CodeGuardian AI report")
        story = [
            Paragraph("CodeGuardian AI - Code Review Report", st["Title"]),
            Paragraph(
                escape(f"{es['repository']} @ {es['branch']} ({es['commit']}) - {es['scan_date'][:19]}Z"), st["Normal"]
            ),
            Paragraph(
                f"Overall risk: <b>{es['overall_risk']}</b> | Findings: {es['total_findings']}"
                + (f" | Gate: <b>{escape(str(es['gate_result']))}</b>" if es.get("gate_result") else ""),
                st["Normal"],
            ),
            Spacer(1, 10),
        ]
        rows = [["Category"] + [s.capitalize() for s in SEVERITIES]]
        for c, by in r["overview"]["matrix"].items():
            rows.append([c.replace("_", " ")] + [str(by[s]) for s in SEVERITIES])
        t = Table(rows)
        t.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ]
            )
        )
        story += [t, Spacer(1, 12), Paragraph("Detailed findings", st["Heading2"])]
        for f in r["findings"]:
            story.append(Paragraph(escape(f"{f['id']}: {f['title']}"), st["Heading4"]))
            story.append(
                Paragraph(
                    escape(
                        f"{f['category']} | {f['severity']} | confidence {f['confidence']} | "
                        f"{f['file_path']} lines {f['start_line']}-{f['end_line']} | {f.get('cwe') or ''} {f.get('owasp') or ''}"
                    ),
                    st["Normal"],
                )
            )
            story.append(Preformatted(f.get("evidence_display") or f["evidence"], st["Code"], maxLineLength=95))
            story.append(Paragraph(escape(f["explanation"]), st["Normal"]))
            story.append(Paragraph("<b>Fix:</b> " + escape(f["suggested_fix"]), st["Normal"]))
            story.append(Spacer(1, 6))
        vr = r.get("validation_record") or {}
        story.append(Paragraph(f"Validation: {escape(str(vr.get('status', 'n/a')))}", st["Heading3"]))
        doc.build(story)
        return buf.getvalue()

    # ------------------------------------------------------------ helpers
    def _narrative(self, findings: list[Finding], sev: Counter) -> str:
        base = (
            f"{len(findings)} validated findings: {sev.get('critical', 0)} critical, {sev.get('major', 0)} major, "
            f"{sev.get('minor', 0)} minor and {sev.get('info', 0)} informational."
        )
        crit = [f for f in findings if f.severity == Severity.CRITICAL]
        if crit:
            kinds = sorted({f.title for f in crit})
            base += " Fix first: " + "; ".join(kinds[:4]) + "."
        if self.llm is None or not findings:
            return base
        try:
            msg = self.llm.invoke(
                [
                    (
                        "system",
                        "Write a 3-sentence executive summary for engineering managers. "
                        "Use only the facts given. No new findings, no file names not given.",
                    ),
                    (
                        "human",
                        base
                        + "\n"
                        + "\n".join(f"- {f.severity.value} {f.title} in {f.file_path}" for f in findings[:15]),
                    ),
                ]
            )
            return msg.content.strip()
        except Exception:
            return base

    @staticmethod
    def _recommendations(findings: list[Finding]) -> dict:
        def item(f):
            return {"id": f.id, "title": f.title, "file": f.file_path, "line": f.start_line, "fix": f.suggested_fix}

        return {
            "fix_first": [item(f) for f in findings if f.severity == Severity.CRITICAL],
            "fix_next": [item(f) for f in findings if f.severity == Severity.MAJOR],
            "backlog": [item(f) for f in findings if f.severity in (Severity.MINOR, Severity.INFO)],
        }

    @staticmethod
    def _correct(findings: list[Finding], defects: list[str]) -> list[Finding]:
        """Rebuild from the validated source data; drop findings whose own data is incomplete.

        Location/count defects are fixed by regenerating from source (the draft, not the data,
        was wrong). Findings with missing or malformed fields cannot be repaired and are dropped.
        """
        bad_ids = {
            d.split(":", 1)[0].strip() for d in defects if d.startswith("CG-") and ("missing" in d or "malformed" in d)
        }
        kept = [f for f in findings if f.id not in bad_ids]
        if len(kept) != len(findings):
            log.info("report correction dropped %d findings: %s", len(findings) - len(kept), sorted(bad_ids))
        return kept


def _mask_line(line: str) -> str:
    import re

    return re.sub(
        r"""(['"])([^'"]{4})([^'"]*)(['"])""",
        lambda m: m.group(1) + mask(m.group(2) + m.group(3)) + m.group(4),
        line or "",
    )


def _json(report: dict) -> bytes:
    import json

    return json.dumps(report, indent=2, default=str).encode()


def _corrupt(report: dict) -> dict:
    import copy

    r = copy.deepcopy(report)
    r["findings"][0]["file_path"] = "app/does_not_exist.py"
    r["executive_summary"]["counts_by_severity"]["critical"] += 1
    return r
