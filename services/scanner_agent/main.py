"""scanner-agent A2A service. Skills: scan_files, scan_diff."""

import os

from common.a2a import build_agent_app
from services.scanner_agent.agent import ScannerAgent

agent = ScannerAgent()
app = build_agent_app(
    "scanner-agent",
    "Finds vulnerabilities, bugs, smells and errors using static analysis plus LLM reasoning.",
    {
        "scan_files": lambda p: agent.scan_files(p["repo_id"], p.get("files")),
        "scan_diff": lambda p: agent.scan_diff(p["repo_id"], p["changed_files"]),
    },
    {
        "scan_files": "Scan a cloned repo (optionally a file subset); returns candidate findings.",
        "scan_diff": "Scan the changed files of a pull request.",
    },
    os.environ.get("SCANNER_A2A_URL", ""),
)
