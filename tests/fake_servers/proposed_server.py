"""A tiny MCP server for tests/test_proposed_inputs.py (#206), run on the host, never sandboxed.

Three tools that only echo their arguments back, so a test can see exactly
what was sent. It touches no files and no network.
"""

import json

from mcp.server.mcpserver import MCPServer

server = MCPServer("proposed_server")


@server.tool(description="Echo the text back.")
def echo(text: str) -> str:
    return json.dumps({"text": text})


@server.tool(description="Echo the number back.")
def count(n: int) -> str:
    return json.dumps({"n": n})


@server.tool(description="Echo the path back (never opened).")
def read_file(path: str) -> str:
    return json.dumps({"path": path})


if __name__ == "__main__":
    server.run(transport="stdio")
