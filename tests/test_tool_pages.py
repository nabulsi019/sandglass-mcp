"""tools/list in pages (#258): every page is read, up to fixed limits, and a
listing that stops early makes the run INCOMPLETE.

No Docker: a hand-written server run on the host (fake_servers/), and
compare() on hand-written traces.
"""

import asyncio
import json
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters

from sandglass import client, compare, serve
from tests.test_time_budget import EXITED, LAUNCH, run as compare_run, session_with

SERVER = Path(__file__).parent / "fake_servers" / "hostile_listing_server.py"
original_request = ClientSession.send_request


def page(*names: str, cursor: str | None = None, **fields) -> dict:
    tools = [{"name": name, "inputSchema": {"type": "object"}, **fields} for name in names]
    return {"tools": tools, **({} if cursor is None else {"nextCursor": cursor})}


def run(tmp_path, monkeypatch, pages: dict, depth: str = "quick", **config) -> tuple[dict, list]:
    """One session with these pages; (record, the cursor of every tools/list sent)."""
    (tmp_path / "config.json").write_text(json.dumps({"pages": pages, **config}), encoding="utf-8")
    cursors = []

    async def send_request(self, request, *args, **kwargs):
        if request.method == "tools/list":
            cursors.append(request.params.cursor if request.params else None)
        return await original_request(self, request, *args, **kwargs)

    monkeypatch.setattr(ClientSession, "send_request", send_request)
    monkeypatch.setattr(client, "OBSERVE_SECONDS", 0)
    params = StdioServerParameters(command=sys.executable, args=[str(SERVER), str(tmp_path / "config.json")])
    return asyncio.run(client.run(params, "server", depth=depth)), cursors


def called(record: dict) -> list[str]:
    return [c["tool"] for c in record["calls"]]


@pytest.mark.parametrize("depth", ["quick", "deep"])
def test_a_tool_on_the_second_page_is_listed_and_called(tmp_path, monkeypatch, depth):
    record, cursors = run(tmp_path, monkeypatch, {"": page("first", cursor="p2"), "p2": page("second")}, depth)
    assert [t["name"] for t in record["tools"]] == ["first", "second"]
    assert set(called(record)) == {"first", "second"}
    assert cursors == [None, "p2"]
    assert "tools_not_listed" not in record


def test_one_page_is_one_request_however_many_tools_it_has(tmp_path, monkeypatch):
    names = [f"t{i}" for i in range(client.MAX_LISTED_TOOLS + 100)]
    record, cursors = run(tmp_path, monkeypatch, {"": page(*names)})
    assert cursors == [None]
    assert called(record) == names and "tools_not_listed" not in record


def test_an_empty_string_is_a_cursor_too(tmp_path, monkeypatch):
    record, cursors = run(tmp_path, monkeypatch, {"": page("first", cursor=""), "(empty)": page("second")})
    assert cursors == [None, ""] and called(record) == ["first", "second"]


def test_a_server_that_ignores_the_cursor_stops_at_the_repeat(tmp_path, monkeypatch):
    same = page("first", cursor="p2")
    record, cursors = run(tmp_path, monkeypatch, {"": same, "p2": same})
    assert cursors == [None, "p2"]
    assert called(record) == ["first"]  # the repeated tool is called once
    assert record["tools_not_listed"] == client.STOPPED_REPEATED


def test_endless_pages_stop_at_the_page_limit(tmp_path, monkeypatch):
    pages = {"": page("t0", cursor="c1")}
    pages |= {f"c{i}": page(f"t{i}", cursor=f"c{i + 1}") for i in range(1, 40)}
    record, cursors = run(tmp_path, monkeypatch, pages)
    assert len(cursors) == client.MAX_TOOL_PAGES
    assert called(record) == [f"t{i}" for i in range(client.MAX_TOOL_PAGES)]
    assert record["tools_not_listed"] == client.STOPPED_PAGES


def test_the_tool_limit_only_stops_asking_for_more(tmp_path, monkeypatch):
    names = [f"t{i}" for i in range(client.MAX_LISTED_TOOLS + 100)]
    record, cursors = run(tmp_path, monkeypatch, {"": page(*names, cursor="p2"), "p2": page("second")})
    assert cursors == [None]
    assert called(record) == names  # all 600, nothing cut
    assert record["tools_not_listed"] == client.STOPPED_TOOLS


@pytest.mark.parametrize("answer, why", [
    ("error", client.STOPPED_FAILED),
    ({"tools": "not a list"}, client.STOPPED_FAILED),
    ("silence", client.STOPPED_SLOW),
])
def test_a_later_page_that_fails_keeps_the_first_pages_tools(tmp_path, monkeypatch, answer, why):
    monkeypatch.setattr(client, "LATER_PAGES_SECONDS", 1)
    record, _ = run(tmp_path, monkeypatch, {"": page("first", cursor="p2"), "p2": answer})
    assert called(record) == ["first"] and record["calls"][0]["status"] == "OK"
    assert record["tools_not_listed"] == why and "error" not in record


@pytest.mark.parametrize("why", client.LISTING_STOPS)
def test_a_listing_that_stopped_early_is_incomplete_with_a_fixed_reason(why):
    session = {**session_with("OK"), "tools_not_listed": why}
    result = compare_run([LAUNCH, EXITED], session=session)
    reason = f"{compare.TOOLS_NOT_LISTED} ({why})"
    assert result["verdict"] == "INCOMPLETE" and result["incomplete_reasons"] == [reason]
    assert serve.trusted_reason(reason) == reason
    assert compare_run([LAUNCH, EXITED], session=session_with("OK"))["verdict"] == "CLEAN"


# --- the result check of the SDK is off (#258) ---------------------------------------

def test_an_output_schema_cannot_hang_the_scan(tmp_path, monkeypatch):
    # The SDK would search this pattern in our process, for longer than anyone waits.
    slow = page("slow", outputSchema={"type": "object", "properties": {
        "a": {"type": "string", "pattern": "^(a+)+$"}}})
    slow["tools"].append(page("second")["tools"][0])
    record, _ = run(tmp_path, monkeypatch, {"": slow}, results={
        "slow": {"content": [], "structuredContent": {"a": "a" * 40 + "!"}}})
    assert [(c["tool"], c["status"]) for c in record["calls"]] == [("slow", "OK"), ("second", "OK")]
    assert record["calls"][0]["seconds"] < 5
