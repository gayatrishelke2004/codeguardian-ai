"""repo-mcp: repository access as MCP tools (streamable HTTP on $PORT/mcp).

Test with the MCP Inspector:  npx @modelcontextprotocol/inspector  -> http://localhost:8101/mcp
"""

from common.mcp_compat import create_server, run_http
from mcp_servers.repo_mcp import tools as t

mcp = create_server("repo-mcp")

for fn in (
    t.clone_repo,
    t.list_files,
    t.read_file,
    t.file_line_count,
    t.search_code,
    t.get_file_hash,
    t.repo_path,
    t.snippet_exists,
):
    mcp.tool()(fn)

if __name__ == "__main__":
    run_http(mcp)
