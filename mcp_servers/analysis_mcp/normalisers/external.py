"""Normalise external tool output (Bandit, Semgrep, Ruff, Gitleaks, pip-audit) into Finding objects.

Pure functions: tool JSON in, list[Finding] out. Unit-testable without the tools installed.
"""

from __future__ import annotations

from common.models import Category, Finding, Severity

# Bandit tests that are noise for this project (low value, high volume)
BANDIT_NOISE = {"B101", "B403", "B404", "B603", "B607", "B110", "B112"}
BANDIT_MAP = {
    # test_id: (category, severity override, cwe, owasp)
    "B105": (
        Category.VULNERABILITY,
        Severity.CRITICAL,
        "CWE-798",
        "A07:2021 Identification and Authentication Failures",
    ),
    "B106": (
        Category.VULNERABILITY,
        Severity.CRITICAL,
        "CWE-798",
        "A07:2021 Identification and Authentication Failures",
    ),
    "B107": (
        Category.VULNERABILITY,
        Severity.CRITICAL,
        "CWE-798",
        "A07:2021 Identification and Authentication Failures",
    ),
    "B608": (Category.VULNERABILITY, Severity.CRITICAL, "CWE-89", "A03:2021 Injection"),
    "B602": (Category.VULNERABILITY, Severity.CRITICAL, "CWE-78", "A03:2021 Injection"),
    "B605": (Category.VULNERABILITY, Severity.CRITICAL, "CWE-78", "A03:2021 Injection"),
    "B307": (Category.VULNERABILITY, Severity.CRITICAL, "CWE-95", "A03:2021 Injection"),
    "B102": (Category.VULNERABILITY, Severity.CRITICAL, "CWE-95", "A03:2021 Injection"),
    "B301": (Category.VULNERABILITY, Severity.CRITICAL, "CWE-502", "A08:2021 Software and Data Integrity Failures"),
    "B403": (Category.VULNERABILITY, Severity.INFO, "CWE-502", "A08:2021 Software and Data Integrity Failures"),
    "B506": (Category.VULNERABILITY, Severity.MAJOR, "CWE-502", "A08:2021 Software and Data Integrity Failures"),
    "B303": (Category.VULNERABILITY, Severity.MAJOR, "CWE-327", "A02:2021 Cryptographic Failures"),
    "B324": (Category.VULNERABILITY, Severity.MAJOR, "CWE-327", "A02:2021 Cryptographic Failures"),
    "B501": (Category.VULNERABILITY, Severity.MAJOR, "CWE-295", "A02:2021 Cryptographic Failures"),
    "B201": (Category.VULNERABILITY, Severity.MINOR, "CWE-489", "A05:2021 Security Misconfiguration"),
}
_BANDIT_SEV = {"HIGH": Severity.MAJOR, "MEDIUM": Severity.MINOR, "LOW": Severity.INFO}


def _snippet(code: str, line: int) -> str:
    """Bandit `code` is 'N line\\n' formatted; keep only the reported line's text."""
    for raw in (code or "").splitlines():
        num, _, text = raw.partition(" ")
        if num.strip().isdigit() and int(num) == line:
            return text.strip()
    return (code or "").strip().splitlines()[0] if code else ""


def from_bandit(data: dict, root: str) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        tid = r.get("test_id", "")
        if tid in BANDIT_NOISE:
            continue
        cat, sev, cwe, owasp = BANDIT_MAP.get(
            tid,
            (
                Category.VULNERABILITY,
                _BANDIT_SEV.get(r.get("issue_severity", "LOW"), Severity.INFO),
                f"CWE-{r.get('issue_cwe', {}).get('id')}" if r.get("issue_cwe") else None,
                None,
            ),
        )
        line = int(r.get("line_number", 1))
        lines = r.get("line_range") or [line]
        out.append(
            Finding(
                id="",
                category=cat,
                severity=sev,
                title=r.get("test_name", tid).replace("_", " ").capitalize(),
                file_path=_rel(r.get("filename", ""), root),
                start_line=line,
                end_line=max(lines),
                evidence=_snippet(r.get("code", ""), line),
                explanation=r.get("issue_text", ""),
                rule_id=f"bandit.{tid}",
                cwe=cwe,
                owasp=owasp,
                suggested_fix=f"See Bandit {tid} guidance: {r.get('more_info', '')}",
                tool="bandit",
            )
        )
    return out


_SEMGREP_SEV = {"ERROR": Severity.MAJOR, "WARNING": Severity.MINOR, "INFO": Severity.INFO}


def from_semgrep(data: dict, root: str) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        meta = r.get("extra", {}).get("metadata", {})
        cwe = meta.get("cwe")
        cwe = (cwe[0] if isinstance(cwe, list) and cwe else cwe) or None
        if cwe:
            cwe = cwe.split(":")[0].strip()
        owasp = meta.get("owasp")
        owasp = (owasp[0] if isinstance(owasp, list) and owasp else owasp) or None
        sev = _SEMGREP_SEV.get(r.get("extra", {}).get("severity", "INFO"), Severity.INFO)
        if meta.get("impact") == "HIGH" or (cwe in ("CWE-89", "CWE-78", "CWE-95", "CWE-798", "CWE-502")):
            sev = Severity.CRITICAL
        out.append(
            Finding(
                id="",
                category=Category.VULNERABILITY if cwe or owasp else Category.BUG,
                severity=sev,
                title=r.get("check_id", "semgrep").split(".")[-1].replace("-", " ").capitalize(),
                file_path=_rel(r.get("path", ""), root),
                start_line=r["start"]["line"],
                end_line=r["end"]["line"],
                evidence=(r.get("extra", {}).get("lines") or "").strip(),
                explanation=r.get("extra", {}).get("message", ""),
                rule_id=f"semgrep.{r.get('check_id')}",
                cwe=cwe,
                owasp=owasp,
                suggested_fix=meta.get("fix")
                or r.get("extra", {}).get("fix")
                or "Apply the remediation described in the rule message.",
                tool="semgrep",
            )
        )
    return out


# Only ruff rules not already covered by cg-rules; these are real errors
RUFF_SELECT = ["F821", "F822", "F823", "F841", "E9", "F63", "F7", "B023"]


def from_ruff(data: list, root: str, lines_of) -> list[Finding]:
    out = []
    for r in data:
        code = r.get("code") or "E999"
        line = r["location"]["row"]
        rel = _rel(r.get("filename", ""), root)
        if code == "F841":
            cat, sev = Category.CODE_SMELL, Severity.INFO
        else:
            cat, sev = Category.ERROR, Severity.MAJOR
        out.append(
            Finding(
                id="",
                category=cat,
                severity=sev,
                title=r.get("message", code)[:120],
                file_path=rel,
                start_line=line,
                end_line=r.get("end_location", {}).get("row", line),
                evidence=lines_of(rel, line),
                explanation=f"Ruff {code}: {r.get('message', '')}",
                rule_id=f"ruff.{code}",
                suggested_fix=(r.get("fix") or {}).get("message") or "Fix the reported error.",
                tool="ruff",
            )
        )
    return out


def mask(secret: str) -> str:
    s = secret or ""
    return (s[:4] + "*" * max(4, len(s) - 4)) if len(s) > 4 else "****"


def from_gitleaks(data: list, root: str, lines_of) -> list[Finding]:
    out = []
    for r in data or []:
        rel = _rel(r.get("File", ""), root)
        line = int(r.get("StartLine", 1))
        out.append(
            Finding(
                id="",
                category=Category.VULNERABILITY,
                severity=Severity.CRITICAL,
                title=f"Hard-coded secret ({r.get('RuleID', 'secret')})",
                file_path=rel,
                start_line=line,
                end_line=int(r.get("EndLine", line)),
                evidence=lines_of(rel, line),
                explanation=f"Gitleaks rule {r.get('RuleID')} matched a credential ({mask(r.get('Secret', ''))}).",
                rule_id=f"gitleaks.{r.get('RuleID')}",
                cwe="CWE-798",
                owasp="A07:2021 Identification and Authentication Failures",
                suggested_fix="Remove the secret from code, rotate it, and load it from Azure Key Vault.",
                tool="gitleaks",
            )
        )
    return out


def from_pip_audit(data: dict, req_rel: str, req_lines: list[str]) -> list[Finding]:
    """One finding per vulnerable package (all advisory ids listed), fixed version = highest needed."""
    out = []
    for dep in data.get("dependencies", []):
        vulns = dep.get("vulns", [])
        if not vulns:
            continue
        ids = list(dict.fromkeys(v.get("id") for v in vulns))
        fixes = sorted({fv for v in vulns for fv in v.get("fix_versions", [])}, key=_vkey)
        label = ids[0] if len(ids) == 1 else f"{ids[0]} +{len(ids) - 1} more"
        desc = vulns[0].get("description", "")
        if len(ids) > 1:
            desc = f"{len(ids)} advisories: {', '.join(ids)}. {desc}"
        out.append(
            _dep_finding(
                dep["name"],
                dep.get("version", "?"),
                label,
                desc,
                fixes[-1:],
                req_rel,
                _req_line(req_lines, dep["name"]),
                req_lines,
            )
        )
    return out


def _vkey(v: str) -> tuple:
    import re

    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-+]", v)[:4])


def _dep_finding(name, version, vid, desc, fixes, req_rel, line, req_lines) -> Finding:
    fix = f"Upgrade {name} to {fixes[0]} or later." if fixes else f"Upgrade or replace {name}."
    return Finding(
        id="",
        category=Category.VULNERABILITY,
        severity=Severity.MAJOR,
        title=f"Vulnerable dependency {name} {version} ({vid})",
        file_path=req_rel,
        start_line=line,
        end_line=line,
        evidence=req_lines[line - 1].strip() if 0 < line <= len(req_lines) else f"{name}=={version}",
        explanation=desc[:400] or f"{name} {version} has a published vulnerability {vid}.",
        rule_id=f"dependency.{name.lower()}",
        cwe="CWE-1395",
        owasp="A06:2021 Vulnerable and Outdated Components",
        suggested_fix=fix,
        tool="pip-audit",
    )


def _req_line(lines: list[str], name: str) -> int:
    import re

    for i, ln in enumerate(lines, 1):
        if re.match(rf"^\s*{re.escape(name)}\s*([=<>~!]|$)", ln, re.I):
            return i
    return 1


def _rel(path: str, root: str) -> str:
    p = path.replace("\\", "/")
    r = root.replace("\\", "/").rstrip("/") + "/"
    return p[len(r) :] if p.startswith(r) else p.lstrip("./")
