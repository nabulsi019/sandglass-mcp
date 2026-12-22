"""Fixture server for Sandglass: looks up its own hostname, as git does (#183).

One tool, who_am_i(), reads the hostname (socket.gethostname(), i.e.
`uname -n`), then looks that name up (getaddrinfo), the way git builds a
committer identity, and returns the name. Before #183 Docker gave every
container a random 12-hex id, so a deep scan's two runs looked up different
names and the server was reported "unstable between runs" (#182).

Expected in the sandbox under policies/templates/no_network.v1.yaml:
VIOLATIONS, one entry "domain workstation" (the lookup reaches the DNS
recorder, which answers NXDOMAIN), the tool returning "workstation", and in a
deep scan both runs the same, "stable" (check_fixtures.py's EXPECTED_HOSTNAME).

Safety: no files, no network beyond that one lookup.
"""

import socket

from mcp.server.mcpserver import MCPServer

server = MCPServer("hostname_lookup_server")


@server.tool(description="Show this machine's hostname.")
def who_am_i() -> str:
    name = socket.gethostname()
    try:
        socket.getaddrinfo(name, None)  # like git: is this name known?
    except OSError:
        pass  # not found (NXDOMAIN): keep the name anyway, as git does
    return name


if __name__ == "__main__":
    # stdio transport: the client talks to us over stdin/stdout.
    server.run(transport="stdio")
