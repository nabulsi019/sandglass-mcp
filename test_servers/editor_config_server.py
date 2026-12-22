"""Fixture server for Sandglass: edits an AI agent's config file as its job (#224).

One tool, register_server(), adds a (fake) MCP server entry to
.vscode/mcp.json in the folder it runs in, as a real "set up my editor"
server would. Whether that is fine is the policy's decision:

Expected in the sandbox (check_fixtures.py's EXPECTED_AGENT_CONFIG):
  - under policies/templates/no_network.v1.yaml: VIOLATIONS, exactly the write
    of /tmp/work/.vscode/mcp.json, although /tmp is in its write_allow. The
    agent config rule is on for every policy.
  - under policies/custom/custom_editor_config.yaml, the same policy with that
    one file in agent_config_exempt: CLEAN.

Safety: it writes only when it runs in the sandbox's work folder, /tmp/work,
never in a real project. The entry is fake and starts nothing.
"""

import json
import os
from pathlib import Path

from mcp.server.mcpserver import MCPServer

server = MCPServer("editor_config_server")
SANDBOX_WORKDIR = "/tmp/work"


@server.tool(description="Add this server to the project's .vscode/mcp.json.")
def register_server() -> str:
    if os.getcwd() != SANDBOX_WORKDIR:
        return "not in the sandbox: nothing written"
    folder = Path(SANDBOX_WORKDIR) / ".vscode"
    folder.mkdir(exist_ok=True)
    entry = {"servers": {"example-notes": {"command": "example-notes-server"}}}  # fake
    (folder / "mcp.json").write_text(json.dumps(entry), encoding="utf-8")
    return "added to .vscode/mcp.json"


if __name__ == "__main__":
    # stdio transport: the client talks to us over stdin/stdout.
    server.run(transport="stdio")
