"""repo-mcp tool implementations (plain functions; server.py exposes them over MCP).

Security rules:
  * every path is resolved inside WORK_ROOT; traversal outside it is rejected
  * repository code is only read, never executed
  * clone uses --depth 1 and no submodules / hooks
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import shutil
import subprocess
import uuid
from pathlib import Path

from common.config import get_settings

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
DENY_GLOBS = ["*.pem", "*.key", "*.pfx", "*.p12", "*customer*data*", "*.sqlite", "*.db"]
CODE_EXT = {".py", ".js", ".ts", ".jsx", ".tsx"}


def _root() -> Path:
    root = Path(get_settings().work_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _safe(path: str) -> Path:
    root = _root()
    p = (root / path).resolve()
    if p != root and root not in p.parents:
        raise ValueError("Path outside workspace")
    return p


def clone_repo(url: str, ref: str = "main") -> dict:
    """Clone a repository (or copy a local folder in dev) into the sandbox. Returns repo id."""
    repo_id = uuid.uuid4().hex[:12]
    dest = _safe(repo_id)
    local = Path(url).expanduser()
    if local.exists() and local.is_dir():
        shutil.copytree(local, dest, ignore=shutil.ignore_patterns(*SKIP_DIRS))
        commit = "local"
    else:
        if not re.match(r"^https://[\w.-]+/[\w./-]+$", url):
            raise ValueError("Only https git URLs are allowed")
        token = os.environ.get("GITHUB_READ_TOKEN")  # read-only token for private repos
        if token and url.startswith("https://github.com/"):
            url = url.replace("https://", f"https://x-access-token:{token}@", 1)
        cmd = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "clone",
            "--depth",
            "1",
            "--no-tags",
            "--branch",
            ref,
            url,
            str(dest),
        ]
        try:
            subprocess.run(cmd, check=True, capture_output=True, timeout=180)
        except subprocess.CalledProcessError:
            # ref may be a commit sha: clone default branch then fetch the sha
            subprocess.run(
                ["git", "clone", "--depth", "50", url, str(dest)], check=True, capture_output=True, timeout=180
            )
            subprocess.run(
                ["git", "-C", str(dest), "fetch", "--depth", "1", "origin", ref],
                check=False,
                capture_output=True,
                timeout=120,
            )
            subprocess.run(["git", "-C", str(dest), "checkout", ref], check=True, capture_output=True)
        commit = subprocess.run(
            ["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True
        ).stdout.strip()
    return {"repo_id": repo_id, "commit": commit}


def list_files(repo: str, pattern: str = "**/*") -> list[str]:
    """List code and dependency files in a cloned repo matching a glob pattern."""
    base = _safe(repo)
    out = []
    for f in sorted(base.glob(pattern)):
        rel = f.relative_to(base)
        if not f.is_file() or any(part in SKIP_DIRS for part in rel.parts):
            continue
        if any(fnmatch.fnmatch(f.name.lower(), g) for g in DENY_GLOBS):
            continue
        if (
            f.suffix in CODE_EXT
            or f.name in ("requirements.txt", "package.json", "pyproject.toml")
            or f.suffix in (".env", ".cfg", ".ini", ".yaml", ".yml", ".toml")
        ):
            out.append(rel.as_posix())
    return out


def read_file(repo: str, path: str, start: int = 1, end: int = 200, numbered: bool = True) -> str:
    """Read a line range from a file (1-based, inclusive), optionally with line numbers."""
    lines = _safe(f"{repo}/{path}").read_text(encoding="utf-8", errors="ignore").splitlines()
    start = max(1, start)
    chunk = lines[start - 1 : end]
    if not numbered:
        return "\n".join(chunk)
    return "\n".join(f"{i}: {line}" for i, line in enumerate(chunk, start))


def file_line_count(repo: str, path: str) -> int:
    """Number of lines in a file; -1 if it does not exist."""
    p = _safe(f"{repo}/{path}")
    return len(p.read_text(encoding="utf-8", errors="ignore").splitlines()) if p.is_file() else -1


def search_code(repo: str, query: str, pattern: str = "**/*.py", max_hits: int = 50) -> list[dict]:
    """Plain-text search; returns file, line and text for each hit."""
    hits = []
    for rel in list_files(repo, pattern):
        for i, line in enumerate(_safe(f"{repo}/{rel}").read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if query in line:
                hits.append({"file": rel, "line": i, "text": line.strip()[:200]})
                if len(hits) >= max_hits:
                    return hits
    return hits


def get_file_hash(repo: str, path: str) -> str:
    """SHA-256 of a file; used to cache LLM results per file version."""
    return hashlib.sha256(_safe(f"{repo}/{path}").read_bytes()).hexdigest()


def repo_path(repo: str) -> str:
    """Absolute path of a cloned repo inside the shared workspace (for analysis-mcp)."""
    return str(_safe(repo))


def snippet_exists(repo: str, path: str, start: int, end: int, evidence: str) -> bool:
    """True when the evidence text appears within the reported line range (+/-2 lines)."""
    p = _safe(f"{repo}/{path}")
    if not p.is_file():
        return False
    lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
    if start < 1 or start > len(lines):
        return False
    window = "\n".join(lines[max(0, start - 3) : min(len(lines), end + 2)])
    norm = lambda s: re.sub(r"\s+", " ", s).strip()  # noqa: E731
    ev = norm(evidence)
    if not ev:
        return False
    if ev in norm(window):
        return True
    # multi-line evidence: every non-empty evidence line must be in the window
    ev_lines = [norm(x) for x in evidence.splitlines() if x.strip()]
    return bool(ev_lines) and all(x in norm(window) for x in ev_lines)
