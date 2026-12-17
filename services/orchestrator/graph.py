"""LangGraph workflow: the governed agent chain.

prepare_repo -> scan (fan-out per file group) -> validate_findings -> build_report -> validate_report
validate_report: approved -> publish (full) | decide_pr (pr); defects -> build_report (bounded); else -> fail
decide_pr -> publish -> human_review (only when blocked; interrupt waits for a reviewer) -> END
Any node error or timeout -> fail (fail closed: in PR mode the check is marked failed).
"""

from __future__ import annotations

import operator
import os
import sqlite3
import time
from collections import defaultdict
from pathlib import Path
from typing import Annotated, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Send, interrupt

from common import telemetry
from common.config import get_settings
from common.logging import correlation_id, setup
from common.models import Finding, Override, utcnow
from common.storage import get_store
from common.tools import ToolClient
from services.orchestrator.agents import AgentHub

log = setup("orchestrator")
GROUP_SIZE = 25


class ScanState(TypedDict, total=False):
    scan_id: str
    repo: str
    ref: str
    mode: str  # full | pr
    pr_number: int | None
    head_sha: str | None
    repo_full_name: str | None
    requested_files: list[str] | None
    repo_id: str
    commit: str
    file_inventory: list[str]
    groups: list[list[str]]
    check_run_id: int | None
    deadline: float
    started_at: float
    candidate_findings: Annotated[list, operator.add]  # reducer merges parallel scan results
    scan_meta: Annotated[list, operator.add]
    validated_findings: list
    suppressed_findings: list
    rejected_findings: list
    fixed_findings: list
    report_draft: dict
    report_status: str
    report_defects: list
    validation_record: dict
    retry_count: int
    decision: str
    gate: dict
    report_links: dict
    override: dict
    failed: bool
    errors: Annotated[list, operator.add]


hub = AgentHub()
tools = ToolClient()


# ---------------------------------------------------------------- helpers
def save_run(scan_id: str, **fields) -> None:
    store = get_store()
    run = store.get("runs", scan_id, scan_id) or {"id": scan_id, "created": utcnow()}
    run.update(fields, updated=utcnow())
    store.upsert("runs", run)


def _elapsed(state: ScanState) -> float | None:
    started = state.get("started_at")
    return round(time.time() - started, 2) if started else None


def guarded(name: str):
    """Wrap a node: correlation id, deadline check, progress record, errors -> failed (fail closed)."""

    def deco(fn):
        def wrapper(state: ScanState):
            correlation_id.set(state.get("scan_id", "-"))
            if state.get("deadline") and time.time() > state["deadline"]:
                return {"failed": True, "errors": [f"global time budget exceeded before {name}"]}
            save_run(state["scan_id"], status=f"running:{name}")
            t0 = time.time()
            try:
                out = fn(state) or {}
            except Exception as exc:
                log.exception("node %s failed", name)
                telemetry.record_node(name, time.time() - t0, ok=False)
                return {"failed": True, "errors": [f"{name}: {exc}"]}
            telemetry.record_node(name, time.time() - t0, ok=True)
            return out

        wrapper.__name__ = name
        return wrapper

    return deco


def _groups(files: list[str]) -> list[list[str]]:
    by_dir: dict[str, list[str]] = defaultdict(list)
    for f in files:
        by_dir[f.split("/")[0] if "/" in f else "."].append(f)
    groups = []
    for _, fs in sorted(by_dir.items()):
        groups += [fs[i : i + GROUP_SIZE] for i in range(0, len(fs), GROUP_SIZE)]
    return groups


def _neighbours(repo_id: str, changed: list[str], inventory: list[str]) -> list[str]:
    """Files that import a changed module (scan them too when a diff touches shared code)."""
    extra = []
    for path in changed:
        if not path.endswith(".py"):
            continue
        module = Path(path).stem
        if module == "__init__":
            continue
        for hit in tools.call("repo", "search_code", {"repo": repo_id, "query": f"import {module}", "max_hits": 10}):
            if hit["file"] not in changed and hit["file"] in inventory and hit["file"] not in extra:
                extra.append(hit["file"])
    return extra[:20]


# ---------------------------------------------------------------- nodes
@guarded("prepare_repo")
def prepare_repo(state: ScanState):
    s = get_settings()
    out: dict = {
        "deadline": state.get("deadline") or time.time() + s.scan_timeout_seconds,
        "started_at": state.get("started_at") or time.time(),
        "retry_count": 0,
    }
    if (
        state.get("mode") == "pr"
        and state.get("repo_full_name")
        and state.get("head_sha")
        and not state.get("check_run_id")
    ):
        cr = tools.call(
            "github",
            "create_check_run",
            {
                "repo": state["repo_full_name"],
                "head_sha": state["head_sha"],
                "details_url": f"{s.public_base_url}/scans/{state['scan_id']}",
            },
        )
        out["check_run_id"] = cr.get("id")
    cloned = tools.call("repo", "clone_repo", {"url": state["repo"], "ref": state.get("ref") or "main"})
    repo_id = cloned["repo_id"]
    inventory = tools.call("repo", "list_files", {"repo": repo_id})
    files = inventory
    if state.get("mode") == "pr":
        changed = state.get("requested_files")
        if changed is None and state.get("repo_full_name"):
            pr_files = tools.call(
                "github", "get_pr_files", {"repo": state["repo_full_name"], "pr_number": state["pr_number"]}
            )
            if pr_files is not None:
                changed = [f["filename"] for f in pr_files if f.get("status") != "removed"]
        if changed is not None:
            changed = [f for f in changed if f in inventory]
            files = changed + _neighbours(repo_id, changed, inventory)
    elif state.get("requested_files"):
        files = [f for f in state["requested_files"] if f in inventory]
    save_run(state["scan_id"], repo_id=repo_id, commit=cloned["commit"], files=len(files))
    return out | {"repo_id": repo_id, "commit": cloned["commit"], "file_inventory": files, "groups": _groups(files)}


def route_after_prepare(state: ScanState):
    if state.get("failed"):
        return "fail"
    if not state.get("groups"):
        return "validate_findings"  # e.g. a documentation-only PR
    return [
        Send("scan", {"scan_id": state["scan_id"], "repo_id": state["repo_id"], "files": g}) for g in state["groups"]
    ]


def scan(task: dict):
    """One parallel branch: scan a group of files through the Scanner Agent."""
    correlation_id.set(task.get("scan_id", "-"))
    try:
        res = hub.call("scanner", "scan_files", {"repo_id": task["repo_id"], "files": task["files"]})
    except Exception as exc:
        log.exception("scan group failed")
        return {"scan_meta": [{"error": str(exc), "files": task["files"]}]}
    meta = {k: res.get(k) for k in ("tools", "tool_errors", "files_scanned", "files_skipped", "llm_used")}
    return {"candidate_findings": res["candidates"], "scan_meta": [meta]}


@guarded("validate_findings")
def validate_findings(state: ScanState):
    errors = [m["error"] for m in state.get("scan_meta", []) if m.get("error")]
    if errors:
        return {"failed": True, "errors": [f"scan: {e}" for e in errors]}
    res = hub.call(
        "validator",
        "validate_findings",
        {
            "repo_id": state["repo_id"],
            "repo": state.get("repo_full_name") or state["repo"],
            "candidates": state.get("candidate_findings", []),
            "mode": state.get("mode", "full"),
        },
    )
    save_run(
        state["scan_id"],
        candidates=len(state.get("candidate_findings", [])),
        validated=len(res["validated"]),
        rejected=len(res["rejected"]),
    )
    return {
        "validated_findings": res["validated"],
        "rejected_findings": res["rejected"],
        "suppressed_findings": res["suppressed"],
        "fixed_findings": res["fixed"],
    }


@guarded("build_report")
def build_report(state: ScanState):
    metas = [m for m in state.get("scan_meta", []) if not m.get("error")]
    tools_avail: dict = {}
    for m in metas:
        tools_avail.update(m.get("tools") or {})
    if any(m.get("llm_used") for m in metas):
        tools_avail["azure-openai"] = True
    scope = {
        "tools": tools_avail,
        "files_scanned": [f for m in metas for f in (m.get("files_scanned") or [])],
        "files_skipped": [f for m in metas for f in (m.get("files_skipped") or [])],
        "tool_errors": [e for m in metas for e in (m.get("tool_errors") or [])],
        "rejected_count": len(state.get("rejected_findings", [])),
    }
    meta = {k: state.get(k) for k in ("scan_id", "repo", "ref", "commit", "mode", "pr_number")}
    meta["repo"] = state.get("repo_full_name") or state.get("repo")
    draft = hub.call(
        "report",
        "build_report",
        {
            "meta": meta,
            "validated": state.get("validated_findings", []),
            "suppressed": state.get("suppressed_findings", []),
            "fixed": state.get("fixed_findings", []),
            "scope": scope,
            "defects": state.get("report_defects") or None,
        },
    )
    return {"report_draft": draft}


@guarded("validate_report")
def validate_report(state: ScanState):
    res = hub.call(
        "report_validator", "validate_report", {"repo_id": state["repo_id"], "report": state["report_draft"]}
    )
    attempts = state.get("retry_count", 0) + 1
    record = {
        **res,
        "attempts": attempts,
        "defects": (state.get("validation_record") or {}).get("defects", []) + res["defects"],
    }
    out = {"report_status": res["status"], "validation_record": record}
    if res["status"] != "approved":
        out |= {"retry_count": state.get("retry_count", 0) + 1, "report_defects": res["defects"]}
        log.warning("report defects (attempt %d): %s", attempts, res["defects"][:5])
    return out


def route_after_report_check(state: ScanState) -> str:
    if state.get("failed"):
        return "fail"
    if state["report_status"] == "approved":
        return "decide_pr" if state.get("mode") == "pr" else "publish"
    return "build_report" if state.get("retry_count", 0) <= get_settings().max_report_retries else "fail"


@guarded("decide_pr")
def decide_pr(state: ScanState):
    gate = hub.call("pr_gate", "decide_pr", {"findings": state.get("validated_findings", [])})
    return {"gate": gate, "decision": gate["decision"]}


@guarded("publish")
def publish(state: ScanState):
    report = dict(state["report_draft"])
    report["validation_record"] = state.get("validation_record")
    report["executive_summary"] = {**report["executive_summary"], "gate_result": state.get("decision")}
    links = hub.call("report", "render_report", {"scan_id": state["scan_id"], "report": report})
    base = f"{get_settings().public_base_url}/scans/{state['scan_id']}/report"
    report_url = f"{base}.html"
    _remember(state)
    if state.get("mode") == "pr" and state.get("repo_full_name"):
        hub.call(
            "pr_gate",
            "publish_result",
            {
                "repo": state["repo_full_name"],
                "pr_number": state["pr_number"],
                "head_sha": state.get("head_sha"),
                "check_run_id": state.get("check_run_id"),
                "gate": state["gate"],
                "findings": state.get("validated_findings", []),
                "report_url": report_url,
            },
        )
    es = report["executive_summary"]
    save_run(
        state["scan_id"],
        status="completed" if state.get("decision") != "block" else "blocked",
        decision=state.get("decision"),
        report_url=report_url,
        report_files=links,
        counts=es["counts_by_severity"],
        risk=es["overall_risk"],
    )
    telemetry.record_scan(
        repo=telemetry.repo_label(state.get("repo_full_name"), state.get("repo")),
        mode=state.get("mode", "full"),
        decision=state.get("decision") or "none",
        status="completed",
        seconds=_elapsed(state),
        pr_number=state.get("pr_number"),
        counts=es["counts_by_severity"],
        risk=es.get("overall_risk"),
        report_url=report_url,
        files=len(state.get("file_inventory") or []),
        retries=state.get("retry_count", 0),
    )
    return {"report_links": links}


def _remember(state: ScanState) -> None:
    """Long-term memory: findings history per repository (fingerprints, status, fixed)."""
    store = get_store()
    repo = state.get("repo_full_name") or state["repo"]
    for f in state.get("validated_findings", []):
        fp = Finding(**f).fingerprint()
        prev = store.get("findings", fp, repo) or {}
        store.upsert(
            "findings",
            {
                "id": fp,
                "repo": repo,
                "fingerprint": fp,
                "title": f["title"],
                "file_path": f["file_path"],
                "start_line": f["start_line"],
                "severity": f["severity"],
                "category": f["category"],
                "state": "open",
                "first_seen": prev.get("first_seen", utcnow()),
                "last_seen": utcnow(),
                "last_scan": state["scan_id"],
            },
        )
    for h in state.get("fixed_findings", []):
        store.upsert("findings", {**h, "state": "fixed", "fixed_in": state["scan_id"]})


def route_after_publish(state: ScanState) -> str:
    if state.get("failed"):
        return "fail"
    if state.get("mode") == "pr" and state.get("decision") == "block":
        return "human_review"
    return END


def human_review(state: ScanState):
    """Pause until an authorised reviewer decides. Resume with Command(resume={...})."""
    answer = interrupt(
        {
            "scan_id": state["scan_id"],
            "decision": "block",
            "blocking": state.get("gate", {}).get("blocking", []),
            "question": "Override the block? Provide user and reason.",
        }
    )
    repo = telemetry.repo_label(state.get("repo_full_name"), state.get("repo"))
    if not answer or not answer.get("approve"):
        save_run(state["scan_id"], status="blocked", override_declined=True)
        telemetry.record_override(repo, False, state.get("pr_number"), (answer or {}).get("user"))
        return {}
    ov = Override(scan_id=state["scan_id"], user=answer["user"], reason=answer["reason"])
    get_store().upsert("runs", {"id": f"override-{state['scan_id']}", **ov.model_dump()})
    if state.get("repo_full_name"):
        hub.call(
            "pr_gate",
            "publish_override",
            {
                "repo": state["repo_full_name"],
                "pr_number": state["pr_number"],
                "head_sha": state.get("head_sha"),
                "check_run_id": state.get("check_run_id"),
                "user": ov.user,
                "reason": ov.reason,
            },
        )
    save_run(state["scan_id"], status="approved_by_override", decision="approve_override", override=ov.model_dump())
    telemetry.record_override(repo, True, state.get("pr_number"), ov.user)
    return {"decision": "approve_override", "override": ov.model_dump()}


def fail(state: ScanState):
    errors = state.get("errors") or [f"report validation failed: {state.get('report_defects')}"]
    gate = {"decision": "block", "fail_closed": True, "reasons": errors[:3], "counts": {}, "blocking": []}
    if state.get("mode") == "pr" and state.get("repo_full_name"):
        try:
            hub.call(
                "pr_gate",
                "publish_result",
                {
                    "repo": state["repo_full_name"],
                    "pr_number": state["pr_number"],
                    "head_sha": state.get("head_sha"),
                    "check_run_id": state.get("check_run_id"),
                    "gate": gate,
                    "findings": [],
                    "report_url": None,
                },
            )
        except Exception:
            log.exception("could not publish fail-closed result")
    save_run(state["scan_id"], status="failed", decision="block", errors=errors)
    telemetry.record_scan(
        repo=telemetry.repo_label(state.get("repo_full_name"), state.get("repo")),
        mode=state.get("mode", "full"),
        decision="block",
        status="failed",
        seconds=_elapsed(state),
        pr_number=state.get("pr_number"),
        errors=errors[:3],
    )
    return {"decision": "block", "gate": gate}


def _ok_or_fail(target: str):
    def route(state: ScanState) -> str:
        return "fail" if state.get("failed") else target

    return route


# ---------------------------------------------------------------- graph
def build_graph(checkpointer=None):
    g = StateGraph(ScanState)
    for name, fn in [
        ("prepare_repo", prepare_repo),
        ("scan", scan),
        ("validate_findings", validate_findings),
        ("build_report", build_report),
        ("validate_report", validate_report),
        ("decide_pr", decide_pr),
        ("publish", publish),
        ("human_review", human_review),
        ("fail", fail),
    ]:
        g.add_node(name, fn)
    g.add_edge(START, "prepare_repo")
    g.add_conditional_edges("prepare_repo", route_after_prepare, ["scan", "validate_findings", "fail"])
    g.add_edge("scan", "validate_findings")
    g.add_conditional_edges("validate_findings", _ok_or_fail("build_report"), ["build_report", "fail"])
    g.add_conditional_edges("build_report", _ok_or_fail("validate_report"), ["validate_report", "fail"])
    g.add_conditional_edges(
        "validate_report", route_after_report_check, ["decide_pr", "publish", "build_report", "fail"]
    )
    g.add_conditional_edges("decide_pr", _ok_or_fail("publish"), ["publish", "fail"])
    g.add_conditional_edges("publish", route_after_publish, ["human_review", "fail", END])
    g.add_edge("human_review", END)
    g.add_edge("fail", END)
    return g.compile(checkpointer=checkpointer if checkpointer is not None else get_checkpointer())


def get_checkpointer():
    """Durable SQLite checkpoints when langgraph-checkpoint-sqlite is installed, else in-memory.

    In Azure point CHECKPOINT_DB at the shared Azure Files volume (or swap in a Postgres saver).
    """
    try:
        from langgraph.checkpoint.sqlite import SqliteSaver

        path = os.environ.get("CHECKPOINT_DB", str(Path(get_settings().state_dir) / "checkpoints.sqlite"))
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        return SqliteSaver(sqlite3.connect(path, check_same_thread=False))
    except ImportError:
        from langgraph.checkpoint.memory import MemorySaver

        return MemorySaver()
