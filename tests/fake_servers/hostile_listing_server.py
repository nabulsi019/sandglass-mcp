"""A hand-written MCP server for tests/test_tool_pages.py and
tests/test_schema_limits.py (#258), run on the host, never sandboxed.

    hostile_listing_server.py <file.json>

The file says what to answer to tools/list: {"pages": {<cursor>: <result>}},
with "" for the first request ("(empty)" for a cursor that is an empty
string). A page can also be "error" or "silence" (no answer at all). Every
tools/call answers OK, with "results"[<tool>] as the result if there is one.
Written without the SDK, because the SDK's server can't list broken schemas.
It touches no other file and no network.
"""

import json
import sys

config = json.load(open(sys.argv[1], encoding="utf-8"))

for line in sys.stdin:
    message = json.loads(line)
    if "id" not in message:
        continue
    params = message.get("params") or {}
    reply = {"jsonrpc": "2.0", "id": message["id"]}
    if message["method"] == "initialize":
        reply["result"] = {"protocolVersion": params["protocolVersion"], "capabilities": {"tools": {}},
                           "serverInfo": {"name": "hostile_listing_server", "version": "1"}}
    elif message["method"] == "tools/list":
        page = config["pages"][params["cursor"] or "(empty)" if "cursor" in params else ""]
        if page == "silence":
            continue
        if page == "error":
            reply["error"] = {"code": -32603, "message": "no such page"}
        else:
            reply["result"] = page
    elif message["method"] == "tools/call":
        reply["result"] = config.get("results", {}).get(params["name"]) or {
            "content": [{"type": "text", "text": f"ran {params['name']}"}]}
    else:
        reply["error"] = {"code": -32601, "message": "not supported"}
    print(json.dumps(reply), flush=True)
