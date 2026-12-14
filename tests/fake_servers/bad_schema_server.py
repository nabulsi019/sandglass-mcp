"""A tiny MCP server for tests/test_proposed_inputs.py (#206), run on the host, never sandboxed.

Tool 1 is normal; tool 2 lists a malformed input schema ({"allOf": 5} and
friends), as a broken or hostile server might. Listing it must not stop
Sandglass from calling tool 1. It touches no files and no network.
"""

from mcp.server.mcpserver import MCPServer

server = MCPServer("bad_schema_server")


@server.tool(description="Always works.")
def good(name: str) -> str:
    return f"hi {name}"


@server.tool(description="Its schema is replaced below.")
def broken(name: str) -> str:
    return "unreachable"


# Replace the schema the SDK built with a malformed one.
server._tool_manager._tools["broken"].parameters = {
    "type": "object", "required": ["a"],
    "properties": {"a": {"allOf": 5}, "b": {"anyOf": 5}, "c": {"allOf": ["s"]}, "d": {"$ref": 5},
                   "e": {"enum": 5}, "f": {"examples": 5}, "g": {"type": 7}}}

if __name__ == "__main__":
    server.run(transport="stdio")
