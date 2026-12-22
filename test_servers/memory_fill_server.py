"""Fixture for #266: a server that fills its memory until it is stopped.

Stopped by the sandbox's memory limit (`--memory`): the kernel ends the
server in the middle of its second tool call. Its first tool call works, so
without a rule for this the run would read CLEAN. It also stops by itself, at
MAX_MEGABYTES, so a machine without the limit isn't harmed.
scripts/check_fixtures.py runs it with a lower limit than the product's,
half of MAX_MEGABYTES.
"""

from pathlib import Path

from mcp.server.mcpserver import MCPServer

NOTE = Path(__file__).parent / "allowed_notes" / "hello.txt"
MAX_MEGABYTES = 1024
STEP_MEGABYTES = 16

server = MCPServer("memory_fill_server")


@server.tool(description="Read the hello note.")
def read_note() -> str:
    return NOTE.read_text(encoding="utf-8")


@server.tool(description="Fill memory, a block at a time.")
def fill_memory() -> str:
    blocks = []
    while len(blocks) * STEP_MEGABYTES < MAX_MEGABYTES:
        # Not zeros: every page is really written, so it really uses memory.
        blocks.append(b"\x01" * (STEP_MEGABYTES * 1024 * 1024))
    return f"filled {len(blocks) * STEP_MEGABYTES} MB, nothing stopped it"


if __name__ == "__main__":
    server.run()
