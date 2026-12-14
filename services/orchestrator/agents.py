"""How the orchestrator reaches the specialised agents.

AGENT_TRANSPORT=inproc -> instantiate agents in this process (local dev, tests, notebooks)
AGENT_TRANSPORT=a2a    -> call each agent service through the A2A protocol (compose / Azure)
"""

from __future__ import annotations

from functools import lru_cache

from common.a2a import A2AClient
from common.config import get_settings


class AgentHub:
    def __init__(self, transport: str | None = None):
        self.transport = transport or get_settings().agent_transport

    # ---- inproc singletons
    @staticmethod
    @lru_cache
    def _local(name: str):
        if name == "scanner":
            from services.scanner_agent.agent import ScannerAgent

            return ScannerAgent()
        if name == "validator":
            from services.validator_agent.agent import ValidatorAgent

            return ValidatorAgent()
        if name == "report":
            from services.report_agent.agent import ReportAgent

            return ReportAgent()
        if name == "report_validator":
            from services.report_validator_agent.agent import ReportValidatorAgent

            return ReportValidatorAgent()
        if name == "pr_gate":
            from services.pr_gate_agent.agent import PRGateAgent

            return PRGateAgent()
        raise KeyError(name)

    @staticmethod
    @lru_cache
    def _remote(name: str) -> A2AClient:
        s = get_settings()
        url = {
            "scanner": s.scanner_a2a_url,
            "validator": s.validator_a2a_url,
            "report": s.report_a2a_url,
            "report_validator": s.report_validator_a2a_url,
            "pr_gate": s.prgate_a2a_url,
        }[name]
        return A2AClient(url, timeout=s.scan_timeout_seconds, retries=1)

    def call(self, agent: str, skill: str, payload: dict) -> dict:
        if self.transport == "a2a":
            return self._remote(agent).send(skill, payload)
        return _LOCAL_SKILLS[skill](self._local(agent), payload)


def _render(agent, p):
    from common.storage import ReportStore

    store = ReportStore()
    return {name: store.save(p["scan_id"], name, data) for name, data in agent.render(p["report"]).items()}


_LOCAL_SKILLS = {
    "scan_files": lambda a, p: a.scan_files(p["repo_id"], p.get("files")),
    "validate_findings": lambda a, p: a.validate_findings(
        p["repo_id"], p["repo"], p["candidates"], p.get("mode", "full")
    ),
    "build_report": lambda a, p: a.build_report(
        p["meta"], p["validated"], p.get("suppressed", []), p.get("fixed", []), p.get("scope", {}), p.get("defects")
    ),
    "render_report": _render,
    "validate_report": lambda a, p: a.validate_report(p["repo_id"], p["report"]),
    "decide_pr": lambda a, p: a.decide_pr(
        p["findings"], p.get("scan_ok", True), p.get("report_ok", True), p.get("error")
    ),
    "publish_result": lambda a, p: a.publish_result(
        p["repo"],
        p["pr_number"],
        p.get("head_sha"),
        p.get("check_run_id"),
        p["gate"],
        p["findings"],
        p.get("report_url"),
    ),
    "publish_override": lambda a, p: a.publish_override(
        p["repo"], p["pr_number"], p.get("head_sha"), p.get("check_run_id"), p["user"], p["reason"]
    ),
}
