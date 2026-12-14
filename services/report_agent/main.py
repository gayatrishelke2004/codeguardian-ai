"""report-agent A2A service. Skills: build_report, render_report."""

import os

from common.a2a import build_agent_app
from common.storage import ReportStore
from services.report_agent.agent import ReportAgent

agent = ReportAgent()


def render_report(p: dict) -> dict:
    store = ReportStore()
    return {name: store.save(p["scan_id"], name, data) for name, data in agent.render(p["report"]).items()}


app = build_agent_app(
    "report-agent",
    "Groups, explains and renders validated findings as HTML, PDF and JSON reports.",
    {
        "build_report": lambda p: agent.build_report(
            p["meta"], p["validated"], p.get("suppressed", []), p.get("fixed", []), p.get("scope", {}), p.get("defects")
        ),
        "render_report": render_report,
    },
    {
        "build_report": "Build a report draft (JSON) from validated findings; pass defects to correct a draft.",
        "render_report": "Render HTML/PDF/JSON and store them (Blob Storage or local).",
    },
    os.environ.get("REPORT_A2A_URL", ""),
)
