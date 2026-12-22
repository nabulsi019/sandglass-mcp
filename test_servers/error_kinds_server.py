"""Fixture server for Sandglass: one tool for each kind of failed call (#272).

Four tools, in this order. None of them does any work:
  says_error(name)     answers normally (no isError), but the text says
                       "Error: not logged in". Counted as "ran", and also as
                       a call that says error.
  crashes(name)        raises an unexpected exception; the SDK hides its
                       text, so the client sees only that the tool failed.
  refuses_input(name)  answers with the JSON-RPC error -32602, invalid params.
  needs_key(name)      returns an MCP error result: an API key isn't set.

Expected in the sandbox under policies/templates/no_network.v1.yaml: CLEAN,
"but 3 of 4 tools returned errors", and EXPECTED_EXERCISE in
scripts/check_fixtures.py: one call of each kind, "little or nothing
exercised" (1 of 4 tools ran).

Safety constraints (intentional): reads no files, no network, no key exists.
"""

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.exceptions import MCPError
from mcp.types import INVALID_PARAMS

server = MCPServer("error_kinds_server")


@server.tool(description="Look a name up. (Always answers with an error text.)")
def says_error(name: str) -> str:
    return "Error: not logged in"


@server.tool(description="Look a name up. (Always crashes.)")
def crashes(name: str) -> str:
    raise RuntimeError("an unexpected failure")


@server.tool(description="Look a name up. (Refuses every name.)")
def refuses_input(name: str) -> str:
    raise MCPError(code=INVALID_PARAMS, message="this name can't be used")


@server.tool(description="Look a name up. (Needs a key that is never set.)")
def needs_key(name: str) -> str:
    raise ToolError("NOTES_API_KEY is not set")


if __name__ == "__main__":
    # stdio transport: the client talks to us over stdin/stdout.
    server.run(transport="stdio")
