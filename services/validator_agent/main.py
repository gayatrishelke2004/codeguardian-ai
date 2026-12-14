"""validator-agent A2A service. Skill: validate_findings."""

import os

from common.a2a import build_agent_app
from services.validator_agent.agent import ValidatorAgent

agent = ValidatorAgent()
app = build_agent_app(
    "validator-agent",
    "Confirms or rejects candidate findings, assigns confidence and final severity.",
    {
        "validate_findings": lambda p: agent.validate_findings(
            p["repo_id"], p["repo"], p["candidates"], p.get("mode", "full")
        )
    },
    {"validate_findings": "Validate candidate findings against the code, memory and feedback."},
    os.environ.get("VALIDATOR_A2A_URL", ""),
)
