"""Shared, typed contracts exchanged by every CodeGuardian AI component.

Every agent, MCP normaliser and report reads and writes these models, so a
finding can be validated, stored, compared across scans and audited.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field


class Category(str, Enum):
    VULNERABILITY = "vulnerability"
    BUG = "bug"
    CODE_SMELL = "code_smell"
    ERROR = "error"


class Severity(str, Enum):
    CRITICAL = "critical"
    MAJOR = "major"
    MINOR = "minor"
    INFO = "info"


SEVERITY_RANK = {Severity.CRITICAL: 3, Severity.MAJOR: 2, Severity.MINOR: 1, Severity.INFO: 0}


class Citation(BaseModel):
    source: str
    title: str = ""
    url: str | None = None


class Finding(BaseModel):
    id: str
    category: Category
    severity: Severity
    title: str
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    evidence: str = Field(description="Exact code snippet from the repo")
    explanation: str
    rule_id: str | None = None  # e.g. Semgrep or Bandit rule
    cwe: str | None = None  # e.g. CWE-89
    owasp: str | None = None  # e.g. A03:2021 Injection
    suggested_fix: str
    confidence: float = 0.0  # set by Code Validation Agent
    validated: bool = False
    # --- extensions used by memory, reports and evaluation -------------
    tool: str | None = None  # bandit | semgrep | ruff | gitleaks | pip-audit | cg-rules | llm
    citations: list[Citation] = Field(default_factory=list)
    status: str = "new"  # new | existing (set from findings history)
    suppressed: bool = False
    suppression: dict | None = None  # who/when/why from the feedback store
    validation_note: str | None = None

    def fingerprint(self) -> str:
        """Stable id across scans: rule + path + normalised snippet hash."""
        snippet = re.sub(r"\s+", " ", self.evidence or "").strip()
        raw = f"{self.rule_id or self.title}|{self.file_path}|{snippet}"
        return hashlib.sha256(raw.encode()).hexdigest()[:24]


class ScanRequest(BaseModel):
    repo: str = Field(description="Git URL or local path (local only in dev)")
    ref: str = "main"
    mode: str = "full"  # full | pr
    pr_number: int | None = None
    files: list[str] | None = None  # restrict the scan (PR mode)
    head_sha: str | None = None
    repo_full_name: str | None = None  # owner/name for GitHub calls


class GateDecision(str, Enum):
    APPROVE = "approve"
    APPROVE_WITH_WARNINGS = "approve_with_warnings"
    BLOCK = "block"


class Feedback(BaseModel):
    repo: str
    fingerprint: str
    decision: str = Field(description="false_positive | accepted_risk | fixed")
    reason: str
    user: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class Override(BaseModel):
    scan_id: str
    user: str
    reason: str = Field(min_length=10)
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()
