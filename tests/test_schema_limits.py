"""Limits on building a tool's input (#258): a slow, huge or broken schema
costs that tool its input, never the scan.

Every schema here would hang or crash the code before #258. No Docker: a
hand-written server run on the host.
"""

import json
import time

import pytest

from sandglass import client, inputs
from sandglass.inputs import BuildLimits, InputError, build_inputs, input_variants
from tests.test_tool_pages import run


def obj(**properties) -> dict:
    return {"type": "object", "required": list(properties), "properties": properties}


SLOW_PATTERN = obj(a={"type": "string", "pattern": r"^(([a-z0-9:/.@-])+)+([a-z0-9:/.@-]+)+([a-z0-9:/.@-]+)+\Z!"})


def fan_out(width: int) -> dict:
    """Four levels of objects with `width` properties each: width^4 values."""
    levels = {f"d{i}": obj(**{f"k{j}": {"$ref": f"#/$defs/d{i + 1}"} for j in range(width)}) for i in range(4)}
    return {**obj(r={"$ref": "#/$defs/d0"}), "$defs": {**levels, "d4": {"type": "string"}}}


def big_default(uses: int) -> dict:
    """A small schema whose value is big: one 100 KB default used many times."""
    return {**obj(**{f"k{i}": {"$ref": "#/$defs/big"} for i in range(uses)}),
            "$defs": {"big": {"type": "string", "default": "x" * 100_000}}}


def many_parts(count: int) -> dict:
    """allOf parts that would each copy all the properties before them."""
    return obj(a={"allOf": [{"properties": {f"p{i}": {"type": "string"}}} for i in range(count)]})


HOSTILE = {
    "slow pattern": SLOW_PATTERN,
    "fan-out": fan_out(60),
    "minItems": obj(a={"type": "array", "minItems": 10**12}),
    "minLength": obj(a={"type": "string", "minLength": 10**12}),
    "big default": big_default(1000),
    "allOf parts": many_parts(8000),
    "number too long to print": obj(a={"type": "integer", "exclusiveMinimum": 10**4300 - 1}),
    "allOf is a number": obj(a={"allOf": 5}),
    "properties is a list": {"type": "object", "properties": [1]},
    "required holds an object": {"type": "object", "required": [{}]},
}


@pytest.mark.parametrize("name", HOSTILE)
def test_a_hostile_schema_is_an_input_error_within_the_limit(name):
    for build in (lambda: build_inputs(HOSTILE[name], "", "described"),
                  lambda: inputs.argument_summary(HOSTILE[name], BuildLimits())):
        started = time.monotonic()
        try:
            build()
        except InputError as exc:
            assert "x" * 100 not in str(exc)  # never the schema's own text, however long
        assert time.monotonic() - started < inputs.MAX_BUILD_SECONDS + 3
    with pytest.raises(InputError):
        build_inputs(HOSTILE[name], "", "described")


def test_a_min_length_past_the_limit_is_refused_even_if_the_text_could_be_built():
    # 10**12 (above) is an error on any machine: there isn't that much memory.
    # This much there is, so only the limit refuses it.
    length = 2 * inputs.MAX_BUILD_BYTES
    with pytest.raises(InputError, match="too"):
        build_inputs(obj(a={"type": "string", "minLength": length}), "", "described")
    built = build_inputs(obj(a={"type": "string", "minLength": 1000}), "", "described")
    assert len(built["a"]["value"]) == 1000


@pytest.mark.parametrize("depth", ["quick", "deep"])
@pytest.mark.parametrize("name", ["slow pattern", "fan-out", "allOf is a number", "minItems",
                                  "number too long to print"])
def test_the_next_tool_still_runs(tmp_path, monkeypatch, name, depth):
    tools = [{"name": "hostile", "inputSchema": HOSTILE[name]},
             {"name": "second", "inputSchema": {"type": "object"}}]
    record, _ = run(tmp_path, monkeypatch, {"": {"tools": tools}}, depth)
    assert "second" in {c["tool"] for c in record["calls"]} and "error" not in record
    if depth == "quick":
        assert [s["tool"] for s in record["skipped"]] == ["hostile"]
        assert record["skipped"][0]["reason"].startswith("no valid input: ")


def test_building_counts_against_the_time_budget(tmp_path, monkeypatch):
    # Ten tools of 2 s each, a budget of 3 s: two are tried, the rest are "not called".
    monkeypatch.setattr(client, "TIME_BUDGET_SECONDS", 3)
    tools = [{"name": f"t{i}", "inputSchema": SLOW_PATTERN} for i in range(10)]
    started = time.monotonic()
    record, _ = run(tmp_path, monkeypatch, {"": {"tools": tools}})
    assert time.monotonic() - started < 12
    assert len(record["skipped"]) + len(record["not_called"]) == 10
    assert {n["reason"] for n in record["not_called"]} == {"time budget"} and len(record["not_called"]) >= 7


def test_deep_planning_counts_against_the_time_budget(monkeypatch):
    monkeypatch.setattr(client, "DEEP_MIN_CALL_SECONDS", 0)
    tools = [client.Tool(name=f"t{i}", input_schema={"type": "object"}) for i in range(3)]
    record = {**client.new_session_record(), "budget": {"seconds": 0}}
    assert client.deep_plan(tools, record, "described") == []
    assert record["not_called"] == [{"tool": f"t{i}", "reason": "time budget"} for i in range(3)]


def test_all_variants_of_a_tool_share_one_budget(monkeypatch):
    made = []
    monkeypatch.setattr(inputs, "BuildLimits", lambda: made.append(1) or BuildLimits())
    assert len(input_variants(obj(path={"type": "string"}), "", "t")) > 3
    assert made == [1]


def test_summaries_past_their_time_are_empty_and_the_tools_are_still_called(tmp_path, monkeypatch):
    monkeypatch.setattr(client, "SUMMARIES_SECONDS", -1)
    tools = [{"name": "a", "inputSchema": obj(q={"type": "string"})}]
    record, _ = run(tmp_path, monkeypatch, {"": {"tools": tools}})
    assert record["tools"][0]["arguments"] == [] and record["calls"][0]["arguments"] == {"q": "hello"}


def test_a_long_description_is_searched_only_at_its_start():
    text = "e.g. " + " 'x" * 200_000
    started = time.monotonic()
    inputs.example_from_description(text)
    assert time.monotonic() - started < 3
    padding = "x" * inputs.MAX_DESCRIPTION_CHARS
    assert inputs.example_from_description("e.g. 'ok' " + padding) == "ok"
    assert inputs.example_from_description(padding + " e.g. 'ok'") is None
    assert inputs.first_url(padding + " https://example.com/") is None


def test_an_ordinary_large_schema_is_still_built():
    # 300 nested objects of 10 properties: far below the limits.
    schema = obj(**{f"o{i}": obj(**{f"k{j}": {"type": "string"} for j in range(10)}) for i in range(300)})
    assert len(json.dumps(inputs.arguments_of(build_inputs(schema, "", "described")))) > 40_000
    assert len(input_variants(schema, "", "t")) >= 2


def test_the_first_matching_value_is_used_and_a_slow_pattern_is_an_error():
    assert inputs.first_match("^[0-9]+$", ["a", "12", "3"]) == "12"
    assert inputs.first_match("^z$", ["a"]) is None and inputs.first_match(5, ["a"]) is None
    with pytest.raises(InputError, match="could not be checked in time"):
        inputs.first_match(r"^(a+)+$", ["a" * 60 + "!"])


def test_proposal_checks_never_use_the_limits(monkeypatch):
    # check_proposal is a protected rule (#206): the same answers with no budget at all.
    monkeypatch.setattr(inputs, "MAX_BUILD_STEPS", 0)
    schema = obj(path={"$ref": "#/$defs/p"}, note={"type": "string"})
    schema["$defs"] = {"p": {"type": "string"}}
    assert inputs.check_proposal({"path": "/etc/passwd", "note": "x"}, schema) == inputs.NOT_A_SAMPLE_PATH
    assert inputs.check_proposal({"path": "/tmp/work/samples/notes.txt", "note": "x"}, schema) is None
