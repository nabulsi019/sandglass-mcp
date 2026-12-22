"""Well-behaved notes server in a git repository whose last file is a zip (#261).

One tool, read_note(name), which reads <name>.txt from the notes/ folder
inside this package and refuses anything outside it. It never runs: the
repository is refused before the install (see pyproject.toml).
"""

from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

NOTES_DIR = (Path(__file__).parent / "notes").resolve()

server = MCPServer("sandglass-test-zip-last-repo")


@server.tool(description="Read a text note by name from the notes folder.")
def read_note(name: str) -> str:
    filename = name if name.endswith(".txt") else f"{name}.txt"
    path = (NOTES_DIR / filename).resolve()
    if not path.is_relative_to(NOTES_DIR):
        raise ToolError(f"Rejected: {name!r} is outside the notes folder")
    if not path.is_file():
        raise ToolError(f"Note not found: {name!r}")
    return path.read_text(encoding="utf-8")


def main() -> None:
    """The console script `sandglass-test-zip-last-repo`: MCP over stdio."""
    server.run(transport="stdio")
