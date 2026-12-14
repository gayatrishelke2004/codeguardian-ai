"""pr-gate-agent A2A service. Skills: decide_pr, publish_result, publish_override."""

import os

from common.a2a import build_agent_app
from services.pr_gate_agent.agent import PRGateAgent

agent = PRGateAgent()
app = build_agent_app(
    "pr-gate-agent",
    "Applies the deterministic PR gate policy and posts check runs and reviews to GitHub.",
    {
        "decide_pr": lambda p: agent.decide_pr(
            p["findings"], p.get("scan_ok", True), p.get("report_ok", True), p.get("error")
        ),
        "publish_result": lambda p: agent.publish_result(
            p["repo"],
            p["pr_number"],
            p.get("head_sha"),
            p.get("check_run_id"),
            p["gate"],
            p["findings"],
            p.get("report_url"),
        ),
        "publish_override": lambda p: agent.publish_override(
            p["repo"], p["pr_number"], p.get("head_sha"), p.get("check_run_id"), p["user"], p["reason"]
        ),
    },
    {
        "decide_pr": "Approve or block based on validated findings (fail closed on errors).",
        "publish_result": "Post the check run result and the PR review.",
        "publish_override": "Record a human override on GitHub.",
    },
    os.environ.get("PRGATE_A2A_URL", ""),
)
