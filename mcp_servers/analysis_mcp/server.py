"""analysis-mcp: static analysers exposed as MCP tools returning normalised Finding JSON."""

from common.mcp_compat import create_server, run_http
from mcp_servers.analysis_mcp import tools as t

mcp = create_server("analysis-mcp")

for fn in (
    t.run_all,
    t.run_custom_rules,
    t.run_bandit,
    t.run_semgrep,
    t.run_linter,
    t.run_secret_scan,
    t.run_dependency_audit,
    t.tools_status,
):
    mcp.tool()(fn)

if __name__ == "__main__":
    run_http(mcp)
