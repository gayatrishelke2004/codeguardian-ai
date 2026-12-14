"""report-validator-agent A2A service. Skill: validate_report."""

import os

from common.a2a import build_agent_app
from services.report_validator_agent.agent import ReportValidatorAgent

agent = ReportValidatorAgent()
app = build_agent_app(
    "report-validator-agent",
    "Independently checks a report: evidence, paths, lines, counts, duplicates and id formats.",
    {"validate_report": lambda p: agent.validate_report(p["repo_id"], p["report"])},
    {"validate_report": "Return approved, or the list of defects the report generator must correct."},
    os.environ.get("REPORT_VALIDATOR_A2A_URL", ""),
)
