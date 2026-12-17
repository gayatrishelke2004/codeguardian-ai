"""ToolClient: how agents reach MCP tools.

TOOL_TRANSPORT=inproc  -> call the tool functions directly (fast local dev/tests)
TOOL_TRANSPORT=mcp     -> call the MCP servers over streamable HTTP (compose / Azure)

Agents only ever call `tools.call("repo", "read_file", {...})`, so switching
transport needs no agent changes.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import time

from common import telemetry
from common.config import get_settings

_MODULES = {
    "repo": "mcp_servers.repo_mcp.tools",
    "analysis": "mcp_servers.analysis_mcp.tools",
    "github": "mcp_servers.github_mcp.tools",
}


def _url(server: str) -> str:
    s = get_settings()
    return {"repo": s.repo_mcp_url, "analysis": s.analysis_mcp_url, "github": s.github_mcp_url}[server]


async def _call_mcp(url: str, tool: str, args: dict):
    from mcp import ClientSession

    try:  # mcp >= 2
        from mcp.client.streamable_http import streamable_http_client as _client
    except ImportError:  # mcp 1.x
        from mcp.client.streamable_http import streamablehttp_client as _client

    async with _client(url) as streams:
        read, write = streams[0], streams[1]
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(tool, args)
            if getattr(result, "isError", False) or getattr(result, "is_error", False):
                raise RuntimeError(f"MCP tool {tool} failed: {result.content}")
            structured = getattr(result, "structuredContent", None) or getattr(result, "structured_content", None)
            if structured is not None:
                return structured.get("result", structured)
            texts = [c.text for c in result.content if getattr(c, "type", "") == "text"]
            joined = "\n".join(texts)
            try:
                return json.loads(joined)
            except json.JSONDecodeError:
                return joined


class ToolClient:
    def __init__(self, transport: str | None = None):
        self.transport = transport or get_settings().tool_transport

    def call(self, server: str, tool: str, args: dict | None = None):
        t0 = time.perf_counter()
        try:
            out = self._call(server, tool, args or {})
        except Exception:
            telemetry.record_tool_call(server, tool, time.perf_counter() - t0, "error")
            raise
        telemetry.record_tool_call(server, tool, time.perf_counter() - t0, "ok")
        return out

    def _call(self, server: str, tool: str, args: dict):
        if self.transport == "mcp":
            return (
                asyncio.run(_call_mcp(_url(server), tool, args))
                if not _in_loop()
                else _run_in_thread(_call_mcp(_url(server), tool, args))
            )
        module = importlib.import_module(_MODULES[server])
        return getattr(module, tool)(**args)


def _in_loop() -> bool:
    try:
        asyncio.get_running_loop()
        return True
    except RuntimeError:
        return False


def _run_in_thread(coro):
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(1) as ex:
        return ex.submit(asyncio.run, coro).result()
