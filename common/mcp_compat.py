"""Create an MCP server that works with both mcp 2.x (MCPServer) and mcp 1.x (FastMCP)."""

from __future__ import annotations

import os

# Containers must listen on all interfaces; Container Apps internal ingress limits who can connect.
HOST = os.environ.get("HOST", "0.0.0.0")  # nosec B104


def create_server(name: str):
    from common.logging import setup

    setup(name)  # JSON logs, App Insights (cloud_RoleName = OTEL_SERVICE_NAME) and /metrics on $METRICS_PORT
    try:  # mcp >= 2.0
        from mcp.server.mcpserver import MCPServer

        return MCPServer(name)
    except ImportError:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP

        return FastMCP(name, host=HOST, port=int(os.environ.get("PORT", 8000)))


def run_http(server) -> None:
    """Serve over streamable HTTP at http://$HOST:$PORT/mcp (HOST defaults to all interfaces)."""
    port = int(os.environ.get("PORT", 8000))
    try:
        server.run(transport="streamable-http", host=HOST, port=port)
    except TypeError:  # mcp 1.x takes host/port in the constructor
        server.run(transport="streamable-http")
