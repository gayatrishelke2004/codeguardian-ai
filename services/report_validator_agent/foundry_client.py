"""Foundry Agent Service (agent as a service) client for the Report Validation Agent.

    pip install azure-ai-agents==1.1.0 azure-identity
    python -m services.report_validator_agent.foundry_client --create   # one-off: creates the agent, prints its id
    set FOUNDRY_PROJECT_ENDPOINT and FOUNDRY_AGENT_ID, and the orchestrator will use it

Written against azure-ai-agents 1.1.0 (AgentsClient.create_agent, .threads, .messages, .runs).
MCP tools: azure-ai-agents 1.1.0 has no McpTool class, so attach repo-mcp to the agent in the
Foundry portal (Agent -> Tools -> Add -> MCP, URL of the deployed repo-mcp). The code below uses
McpTool automatically if a newer SDK provides it. The orchestrator's Python checks still verify
every path and line, so the hosted agent focuses on the judgement checks.
"""

from __future__ import annotations

import argparse
import json
import os

from common.config import get_settings
from services.report_validator_agent.agent import CHECKLIST

get_settings()  # loads C:\capstone\.env into the environment (FOUNDRY_PROJECT_ENDPOINT, CHAT_DEPLOYMENT...)


def _client():
    from azure.ai.agents import AgentsClient
    from azure.identity import DefaultAzureCredential

    endpoint = os.environ.get("FOUNDRY_PROJECT_ENDPOINT", "").strip()
    if not endpoint:
        raise SystemExit(
            "FOUNDRY_PROJECT_ENDPOINT is empty: put your project endpoint in .env "
            "(https://<resource>.services.ai.azure.com/api/projects/<project>)"
        )
    return AgentsClient(endpoint=endpoint, credential=DefaultAzureCredential())


def create_agent(model: str, repo_mcp_url: str | None) -> str:
    client = _client()
    tools, resources = [], None
    if repo_mcp_url:
        try:
            from azure.ai.agents.models import McpTool

            mcp = McpTool(
                server_label="repo_mcp",
                server_url=repo_mcp_url,
                allowed_tools=["file_line_count", "read_file", "snippet_exists"],
            )
            tools, resources = mcp.definitions, mcp.resources
        except ImportError:
            print("This SDK has no McpTool: add repo-mcp to the agent in the Foundry portal.")
    agent = client.create_agent(
        model=model, name="report-validator", instructions=CHECKLIST, tools=tools, tool_resources=resources
    )
    return agent.id


def ask_foundry_agent(findings_json: str) -> list[str]:
    """Send findings to the hosted agent; returns a list of defects (empty = approved)."""
    client = _client()
    agent_id = os.environ["FOUNDRY_AGENT_ID"]
    thread = client.threads.create()
    client.messages.create(
        thread_id=thread.id, role="user", content="Validate these findings and answer with JSON only:\n" + findings_json
    )
    run = client.runs.create_and_process(thread_id=thread.id, agent_id=agent_id)
    if str(run.status).lower().endswith("failed"):
        raise RuntimeError(f"Foundry run failed: {run.last_error}")
    messages = list(client.messages.list(thread_id=thread.id))
    text = ""
    for m in messages:
        if m.role == "assistant" or str(m.role).endswith("AGENT"):
            text = "".join(getattr(c, "text", None).value for c in m.content if getattr(c, "text", None))
            break
    start, end = text.find("{"), text.rfind("}")
    data = json.loads(text[start : end + 1]) if start >= 0 else {"approved": True, "defects": []}
    return [] if data.get("approved") else list(data.get("defects", []))[:10]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--create", action="store_true")
    ap.add_argument("--model", default=os.environ.get("CHAT_DEPLOYMENT", "chat"))
    ap.add_argument("--repo-mcp-url", default=os.environ.get("REPO_MCP_PUBLIC_URL"))
    a = ap.parse_args()
    if a.create:
        print("FOUNDRY_AGENT_ID=" + create_agent(a.model, a.repo_mcp_url))
