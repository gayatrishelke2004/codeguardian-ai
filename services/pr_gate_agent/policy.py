"""PR gate decision policy (section 4.4). Deterministic and auditable: code decides, not the LLM.

| Condition on validated findings                         | Decision               |
|---------------------------------------------------------|------------------------|
| any critical/major vulnerability, bug or error           | BLOCK                  |
| only minor findings or code smells                       | APPROVE with warnings  |
| no findings                                              | APPROVE                |
| scan failed / timed out / report validation failed       | BLOCK (fail closed)    |
| reviewer override (recorded)                             | APPROVE (recorded)     |
"""

from __future__ import annotations

from collections import Counter

from common.models import GateDecision

BLOCKING_SEVERITIES = {"critical", "major"}
BLOCKING_CATEGORIES = {"vulnerability", "bug", "error"}


def is_blocking(f: dict) -> bool:
    return (
        f.get("severity") in BLOCKING_SEVERITIES
        and f.get("category") in BLOCKING_CATEGORIES
        and not f.get("suppressed")
    )


def decide(findings: list[dict], scan_ok: bool = True, report_ok: bool = True, error: str | None = None) -> dict:
    counts = dict(Counter(f.get("severity") for f in findings))
    if not scan_ok or not report_ok:
        return {
            "decision": GateDecision.BLOCK.value,
            "fail_closed": True,
            "counts": counts,
            "reasons": [error or ("scan failed" if not scan_ok else "report validation failed")],
            "blocking": [],
        }
    blocking = [f for f in findings if is_blocking(f)]
    if blocking:
        return {
            "decision": GateDecision.BLOCK.value,
            "fail_closed": False,
            "counts": counts,
            "reasons": [f"{len(blocking)} blocking finding(s) (critical/major)"],
            "blocking": [f["id"] for f in blocking],
        }
    if findings:
        return {
            "decision": GateDecision.APPROVE_WITH_WARNINGS.value,
            "fail_closed": False,
            "counts": counts,
            "reasons": [f"{len(findings)} non-blocking finding(s)"],
            "blocking": [],
        }
    return {
        "decision": GateDecision.APPROVE.value,
        "fail_closed": False,
        "counts": counts,
        "reasons": ["no findings"],
        "blocking": [],
    }
