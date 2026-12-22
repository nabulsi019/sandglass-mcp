"""(#275) The full tool list, tools.json next to the trace: what it holds, its
limit, and that nothing else depends on it. No Docker: the servers here run on the host."""

import json
import sys
from pathlib import Path

import pytest
from mcp import StdioServerParameters
from mcp.types import Tool

from sandglass import client, inputs

FAKE_SERVER = Path(__file__).parent / "fake_servers" / "proposed_server.py"


def tool(name: str, schema=None, description="d") -> dict:
    return {"name": name, "description": description, "input_schema": schema if schema is not None else {}}


def test_fit_tools_keeps_everything_that_fits():
    tools = [tool("a", {"type": "object"}), tool("b", description=None)]
    assert inputs.fit_tools(tools, 1000) == {"version": 1, "schemas_left_out": 0, "tools_left_out": 0, "tools": tools}


def test_fit_tools_leaves_out_schemas_then_tools_and_counts_both():
    tools = [tool("small"), tool("big", {"x": "y" * 500}), tool("small-2"), tool("n" * 500), tool("last")]
    fitted = inputs.fit_tools(tools, 300)
    assert [(t["name"], t["description"], t["input_schema"]) for t in fitted["tools"]] == [
        ("small", "d", {}), ("big", None, None), ("small-2", "d", {})]
    assert (fitted["schemas_left_out"], fitted["tools_left_out"]) == (1, 2)


def nested(depth: int) -> dict:
    schema = {}
    for _ in range(depth):
        schema = {"a": schema}
    return schema


@pytest.mark.parametrize("schema", [{"maximum": float("nan")}, nested(200_000)])
def test_a_schema_that_is_not_json_is_left_out(schema):
    assert inputs.fit_tools([tool("a", schema)], 10**9)["tools"] == [
        {"name": "a", "description": None, "input_schema": None}]
    while schema:  # taken apart level by level: freeing 200,000 at once can overflow the stack
        schema = schema.pop("a", None)


def test_the_file_never_passes_the_limit_whatever_the_server_sends(tmp_path, monkeypatch):
    monkeypatch.setattr(client, "MAX_TOOLS_JSON", 5000)
    tools = [Tool(name=f"t{i}", description="é\u202e" * 50, input_schema={"type": "object", "x": "\ud800" * i})
             for i in range(200)]
    client.write_tool_list(tmp_path / "tools.json", tools)
    data = (tmp_path / "tools.json").read_bytes()
    assert len(data) < 5100 and data.isascii()
    listed = json.loads(data)
    assert len(listed["tools"]) + listed["tools_left_out"] == 200 and listed["schemas_left_out"] > 0


def session(tmp_path, monkeypatch, **kwargs) -> dict:
    params = StdioServerParameters(command=sys.executable, args=[str(FAKE_SERVER)])
    return client._traced_session(params, "x", tmp_path / "trace.txt", "described", "quick", **kwargs)


def test_only_the_normal_run_writes_it(tmp_path, monkeypatch):
    record = session(tmp_path, monkeypatch, proposed=inputs.load_proposals({"version": 1, "tools": {}}))
    assert "error" not in record and not (tmp_path / "tools.json").exists()
    record = session(tmp_path, monkeypatch)
    listed = json.loads((tmp_path / "tools.json").read_text(encoding="utf-8"))["tools"]
    assert [t["name"] for t in listed] == [t["name"] for t in record["tools"]]
    count = next(t for t in listed if t["name"] == "count")
    assert count["input_schema"]["properties"]["n"]["type"] == "integer"
    assert all("input_schema" not in t for t in record["tools"])  # #206: not in the report


def test_a_file_that_cannot_be_written_changes_nothing(tmp_path, monkeypatch, capsys):
    want = session(tmp_path, monkeypatch)
    (tmp_path / "tools.json").unlink()
    (tmp_path / "tools.json").mkdir()
    got = session(tmp_path, monkeypatch)
    assert "Tool list not written: " in capsys.readouterr().out
    assert [(c["tool"], c["status"]) for c in got["calls"]] == [(c["tool"], c["status"]) for c in want["calls"]]
    assert "error" not in got
