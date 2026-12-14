"""github-mcp: GitHub PR, Checks and Review APIs as MCP tools."""

from common.mcp_compat import create_server, run_http
from mcp_servers.github_mcp import tools as t

mcp = create_server("github-mcp")

for fn in (t.get_pr_files, t.get_pr_diff, t.create_check_run, t.update_check_run, t.submit_review, t.post_comment):
    mcp.tool()(fn)

if __name__ == "__main__":
    run_http(mcp)
