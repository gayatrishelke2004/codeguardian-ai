"""analysis-mcp tool implementations.

Each tool runs a static analyser on a cloned repo (shared WORK_ROOT volume with
repo-mcp) and returns normalised Finding JSON. Tools that are not installed are
skipped and reported in `tools_status()` so the report can state its limits.
No LLM is involved here, and repository code is never executed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from common.models import Finding
from mcp_servers.analysis_mcp.normalisers import custom_rules, external
from mcp_servers.repo_mcp.tools import _safe

HERE = Path(__file__).parent
TIMEOUT = int(os.environ.get("ANALYSER_TIMEOUT", "300"))


def _root(repo: str) -> Path:
    return _safe(repo)


def _py_files(repo: str, files: list[str] | None) -> list[str]:
    root = _root(repo)
    if files is not None:
        return [f for f in files if f.endswith(".py") and (root / f).is_file()]
    return [
        p.relative_to(root).as_posix()
        for p in root.rglob("*.py")
        if not any(part in {".git", ".venv", "venv", "node_modules", "__pycache__"} for part in p.parts)
    ]


def _lines_of(repo: str):
    root = _root(repo)
    cache: dict[str, list[str]] = {}

    def get(rel: str, line: int) -> str:
        if rel not in cache:
            f = root / rel
            cache[rel] = f.read_text(encoding="utf-8", errors="ignore").splitlines() if f.is_file() else []
        lines = cache[rel]
        return lines[line - 1].strip() if 0 < line <= len(lines) else ""

    return get


def _run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=TIMEOUT)


def _dump(findings: list[Finding]) -> list[dict]:
    return [f.model_dump(mode="json") for f in findings]


def tools_status() -> dict:
    """Which analysers are installed in this container."""
    return {name: bool(shutil.which(name)) for name in ("bandit", "semgrep", "ruff", "gitleaks", "pip-audit")} | {
        "cg-rules": True
    }


def run_custom_rules(repo: str, files: list[str] | None = None) -> list[dict]:
    """CodeGuardian AST rules: injection, secrets, crypto, bugs and code smells."""
    root = _root(repo)
    out: list[Finding] = []
    for rel in _py_files(repo, files):
        out.extend(custom_rules.analyse_file(root, rel))
    return _dump(out)


def run_bandit(repo: str, files: list[str] | None = None) -> list[dict]:
    """Bandit security linter (Python)."""
    if not shutil.which("bandit"):
        return []
    root = _root(repo)
    targets = _py_files(repo, files)
    if not targets:
        return []
    proc = _run(["bandit", "-f", "json", "-q", *targets], root)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return []
    return _dump(external.from_bandit(data, str(root)))


def run_semgrep(repo: str, files: list[str] | None = None) -> list[dict]:
    """Semgrep with local rules (and SEMGREP_CONFIG, e.g. p/python, when network is allowed)."""
    if not shutil.which("semgrep"):
        return []
    root = _root(repo)
    configs = ["--config", str(HERE / "semgrep_rules.yml")]
    if os.environ.get("SEMGREP_CONFIG"):
        configs += ["--config", os.environ["SEMGREP_CONFIG"]]
    if files is not None and not files:
        return []
    targets = files if files is not None else ["."]
    proc = _run(["semgrep", "scan", "--json", "--quiet", "--metrics=off", *configs, *targets], root)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return []
    return _dump(external.from_semgrep(data, str(root)))


def run_linter(repo: str, files: list[str] | None = None) -> list[dict]:
    """Ruff for real errors (undefined names, syntax) plus unused variables."""
    if not shutil.which("ruff"):
        return []
    root = _root(repo)
    targets = _py_files(repo, files)
    if not targets:
        return []
    proc = _run(
        [
            "ruff",
            "check",
            "--isolated",
            "--output-format",
            "json",
            "--select",
            ",".join(external.RUFF_SELECT),
            *targets,
        ],
        root,
    )
    try:
        data = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        return []
    return _dump(external.from_ruff(data, str(root), _lines_of(repo)))


SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("private-key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("azure-storage-key", re.compile(r"AccountKey=[A-Za-z0-9+/=]{40,}")),
    ("connection-string-password", re.compile(r"(?i)(password|pwd)=[^;\s'\"]{6,}")),
]


def run_secret_scan(repo: str, files: list[str] | None = None) -> list[dict]:
    """Gitleaks when installed; otherwise built-in high-signal regexes."""
    root = _root(repo)
    lines_of = _lines_of(repo)
    if shutil.which("gitleaks"):
        with tempfile.TemporaryDirectory() as td:
            report = Path(td) / "gl.json"
            _run(
                [
                    "gitleaks",
                    "detect",
                    "--no-git",
                    "--no-banner",
                    "--source",
                    str(root),
                    "--report-format",
                    "json",
                    "--report-path",
                    str(report),
                    "--exit-code",
                    "0",
                ],
                root,
            )
            data = json.loads(report.read_text(encoding="utf-8") or "[]") if report.exists() else []
        found = external.from_gitleaks(data, str(root), lines_of)
        if files is not None:
            found = [f for f in found if f.file_path in files]
        return _dump(found)
    out = []
    targets = (
        files
        if files is not None
        else [
            p.relative_to(root).as_posix()
            for p in root.rglob("*")
            if p.is_file() and ".git" not in p.parts and p.stat().st_size < 1_000_000
        ]
    )
    for rel in targets:
        f = root / rel
        if not f.is_file():
            continue
        for i, line in enumerate(f.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            for rule, rx in SECRET_PATTERNS:
                m = rx.search(line)
                if m:
                    out.extend(
                        external.from_gitleaks(
                            [{"File": rel, "StartLine": i, "EndLine": i, "RuleID": rule, "Secret": m.group(0)}],
                            str(root),
                            lines_of,
                        )
                    )
    return _dump(out)


def run_dependency_audit(repo: str, files: list[str] | None = None) -> list[dict]:
    """pip-audit on requirements.txt; falls back to a small offline advisory list."""
    root = _root(repo)
    out: list[Finding] = []
    for req in sorted(root.rglob("requirements*.txt")):
        rel = req.relative_to(root).as_posix()
        if files is not None and rel not in files:
            continue
        lines = req.read_text(encoding="utf-8", errors="ignore").splitlines()
        audited = False
        if shutil.which("pip-audit") and os.environ.get("OFFLINE_DEPS") != "1":
            proc = _run(
                ["pip-audit", "-r", str(req), "-f", "json", "--progress-spinner", "off", "--no-deps", "--disable-pip"],
                root,
            )
            try:
                out.extend(external.from_pip_audit(json.loads(proc.stdout), rel, lines))
                audited = True
            except (json.JSONDecodeError, KeyError):
                audited = False
        if not audited:
            out.extend(_offline_audit(rel, lines))
    return _dump(out)


def _offline_audit(rel: str, lines: list[str]) -> list[Finding]:
    db = json.loads((HERE / "offline_advisories.json").read_text(encoding="utf-8"))
    out = []
    for i, line in enumerate(lines, 1):
        m = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*==\s*([0-9][^\s;#]*)", line)
        if not m:
            continue
        name, version = m.group(1).lower(), m.group(2)
        for adv in db.get(name, []):
            if _vtuple(version) < _vtuple(adv["fixed"]):
                out.append(
                    external._dep_finding(name, version, adv["id"], adv["summary"], [adv["fixed"]], rel, i, lines)
                )
    return out


def _vtuple(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-+]", v)[:4])


def run_all(repo: str, files: list[str] | None = None) -> dict:
    """Run every available analyser; returns findings plus which tools ran."""
    findings = []
    for fn in (run_custom_rules, run_bandit, run_semgrep, run_linter, run_secret_scan, run_dependency_audit):
        try:
            findings.extend(fn(repo, files))
        except Exception as exc:  # one broken tool must not sink the scan
            findings.append({"_tool_error": f"{fn.__name__}: {exc}"})
    errors = [f["_tool_error"] for f in findings if "_tool_error" in f]
    return {"findings": [f for f in findings if "_tool_error" not in f], "tools": tools_status(), "errors": errors}
