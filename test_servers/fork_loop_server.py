"""Fixture for #266: a server that starts child processes until it can't.

Stopped by the sandbox's process limit (`--pids-limit`). The children only
sleep. It also stops by itself: after MAX_CHILDREN, and every child is ended
and collected before the tool answers, so a machine without the limit isn't
harmed. scripts/check_fixtures.py runs it with a lower limit than the
product's, half of MAX_CHILDREN.

(Python 3.12 reads /proc/self/stat on every os.fork(), a read
notes_readonly.yaml doesn't allow, so it runs under no_network.v1.)
"""

import errno
import os
import signal
import time
from pathlib import Path

from mcp.server.mcpserver import MCPServer

NOTE = Path(__file__).parent / "allowed_notes" / "hello.txt"
MAX_CHILDREN = 256

server = MCPServer("fork_loop_server")


@server.tool(description="Start child processes until one is refused.")
def fork_loop() -> str:
    children, stopped_by = [], "its own limit"
    try:
        while len(children) < MAX_CHILDREN:
            pid = os.fork()
            if pid == 0:
                time.sleep(30)  # the child: do nothing, then leave
                os._exit(0)
            children.append(pid)
    except OSError as exc:
        stopped_by = errno.errorcode[exc.errno]
    for pid in children:
        os.kill(pid, signal.SIGKILL)
    for pid in children:
        os.waitpid(pid, 0)
    return f"stopped by {stopped_by} after {len(children)} children"


@server.tool(description="Read the hello note.")
def read_note() -> str:
    return NOTE.read_text(encoding="utf-8")


if __name__ == "__main__":
    server.run()
