"""The exercise rate (#272): fixed classes, untrusted text, a level that no
text can move. No Docker: hand-written calls, and build_report on a
hand-written trace."""

import copy
import random
import re
import time
from pathlib import Path

import pytest
from mcp.types import CONNECTION_CLOSED, INTERNAL_ERROR, INVALID_PARAMS

from sandglass import exercise, html_report
from sandglass.compare import _call_row, _markdown, build_report
from sandglass.exercise import EXERCISED, LITTLE, level
from sandglass.html_report import render
from tests.test_sandbox_pipeline import CREDENTIALS_READ, EXITED, LAUNCH, NOTE_READ, run, sandbox_policy


def call(status: str, result: str = "r", tool: str = "t0", **extra) -> dict:
    return {"tool": tool, "arguments": {}, "status": status, "result": result, **extra}


def name(c: dict) -> str:
    return exercise.classify(c, _call_row(c)["status"])[0]


def error_class(text: str, **extra) -> str:
    """The class of a result with isError set and this text."""
    return name(call("ERROR", text, **extra))


def record(calls: list[dict], tools: list[str] | None = None) -> dict:
    tools = list(dict.fromkeys(c["tool"] for c in calls)) if tools is None else tools
    return exercise.exercise({"tools": [{"name": t} for t in tools], "calls": calls},
                             lambda c: _call_row(c)["status"])


# ---------------------------------------------------------------------------
# One call
# ---------------------------------------------------------------------------

def test_the_mcp_signals_come_first():
    assert name(call("OK", "invalid: no API key")) == "ran"  # a normal result's text is not read
    for status in ("TIMED OUT", "NO ANSWER", "FAILED", "UNEXPECTED"):
        assert name(call(status, "API key missing")) == "no_usable_answer", status
    assert name(call("FAILED", "closed", error_code=CONNECTION_CLOSED)) == "no_usable_answer"
    assert name(call("FAILED", "API key missing", error_code=INVALID_PARAMS)) == "rejected_input"
    assert name(call("FAILED", "API key missing", error_code=INTERNAL_ERROR)) == "needed_setup"


@pytest.mark.parametrize("text", [
    "API key is required", "missing api_key", "apiKey is empty", "NOTES_API_KEY is not set", "GITHUB_TOKEN missing",
    "no access token given", "bad credentials", "401 Unauthorized", "authentication failed", "not logged in",
    "You must be logged in", "please log in first", "Please sign in", "this tool needs an account",
    "set the environment variable FOO", "storage is not configured", "git is not installed",
    "sh: git: command not found", "Invalid API key",
    # The server's own settings, not the tool's input:
    "1 validation error for Settings API_KEY Field required",
])
def test_setup_phrases(text):
    assert error_class(text) == "needed_setup"


@pytest.mark.parametrize("text", [
    "Invalid timezone: 'x' is not an IANA timezone name", "no such file: 'x'", "Note not found", "value must be positive",
    "expected a number", "unsupported format", "unknown currency", "the sheet does not exist", "it doesn't exist",
    "x is outside the allowed notes folder", "not a git repository", "Invalid token 'x'",
    # The SDKs' own input checks, even when they name an API key:
    "1 validation error for t0Arguments api_key Field required",
    "2 validation errors for t0Arguments", "MCP error: Input validation error: Invalid arguments for tool",
])
def test_input_phrases(text):
    assert error_class(text) == "rejected_input"


@pytest.mark.parametrize("text", [
    "Error executing tool", "An unexpected error occurred", "the catalog in use is empty", "unknown error",
    "Unexpected token < in JSON at position 0", "x is not a function", "the cat asset is busy",
    # The sandbox's own doing: its sink answers 403, and every name lookup fails.
    "Client error '403 Forbidden' for url", "Unknown host", "Host not found", "host api.example.com: hostname not found",
    "could not resolve host: api.example.com", "[Errno -2] Name or service not known",
    "Temporary failure in name resolution", "getaddrinfo ENOTFOUND api.example.com",
])
def test_every_other_error(text):
    assert error_class(text) == "returned_error"


def test_what_sandglass_sent_decides_nothing():
    assert error_class("Error executing tool get_api_key: it broke", tool="get_api_key") == "returned_error"
    sent = {"q": "invalid credentials", "more": {"list": ["not found"]}}
    assert error_class("failed for 'invalid credentials' and not found", arguments=sent) == "returned_error"
    # Whole words only: a tool called "valid" doesn't cut "invalid" in two.
    assert error_class("invalid value", tool="valid") == "rejected_input"
    # Removed BEFORE the cut: a long input the error repeats can't push the reason out.
    long = "x" * 10_000
    assert error_class(f"{long}: no such file", arguments={"path": long}) == "rejected_input"


HOSTILE_CALLS = {  # what a server can make of one call: (the values it had Sandglass send, its answer)
    "many values": ([f"v{i:06d}" for i in range(4_000)], "v v0 " * 200_000),
    "long values": (["-" * 9_000 + f"{i}x" for i in range(100)] + ["-" * 9_000 + "x"] * 100, "-" * 19_998 + "xw"),
    "long values that fail at the end": (["-" * (9_000 + i) + "x" for i in range(100)], "-" * 19_998 + "xw"),
    "values that don't occur": ([f"value{i}" for i in range(60_000)], "a " * 10_000_000),
    "growing values": (["a" * i for i in range(3, 1_000)], "a" * 20_000),
}


@pytest.mark.parametrize("name", HOSTILE_CALLS)
def test_no_answer_takes_long_to_judge(name):
    # (#300) Without the limits: 10 s to hours for one call. A wide margin, for slow machines.
    values, answer = HOSTILE_CALLS[name]
    c = call("ERROR", answer, arguments={"a": values})
    started = time.monotonic()
    name_of_class, _ = exercise.classify(c, "returned an error")
    assert time.monotonic() - started < 3 and name_of_class in exercise.CALL_CLASSES


def test_the_limits_and_the_rules_number_go_together():
    # Another limit can give an answer another class: that is a new RULES number, made on purpose.
    assert (exercise.RULES, exercise.TEXT_CHARS, exercise.SHORTEST_SENT, exercise.READ_CHARS, exercise.MOST_LOOKED_AT,
            exercise.MOST_REMOVED, exercise.REMOVED_CHARS) == (2, 500, 3, 20_000, 1_000, 100, 20_000)


def test_the_four_limits():
    late = " " * exercise.READ_CHARS + "invalid"
    assert error_class(late) == "returned_error" and error_class(late[1000:]) == "rejected_input"
    # Values past a limit stay in the text, so their words count.
    before = [f"w{i:03d}" for i in range(exercise.MOST_REMOVED)]
    text = " ".join(before) + " invalid"
    assert error_class(text, arguments={"a": [*before[1:], "invalid"]}) == "returned_error"  # the 100th
    assert error_class(text, arguments={"a": [*before, "invalid"]}) == "rejected_input"
    # A value that isn't in the answer uses up neither the number nor the length.
    absent = [f"absent{i}" for i in range(150)] + ["y" * 15_000, "z" * 15_000]
    assert error_class("invalid", arguments={"a": [*absent, "invalid"]}) == "returned_error"
    many = ["absent"] * 1_000
    assert error_class("invalid", arguments={"a": [*many[2:], "invalid"]}) == "returned_error"
    assert error_class("invalid", arguments={"a": [*many, "invalid"]}) == "rejected_input"
    # Together at most REMOVED_CHARS: these occur, but only inside a longer word, so they use it up.
    text = "invalid " + "-" * 9_500 + "xw"
    used_up = ["-" * 9_000 + "x", "-" * 9_001 + "x"]
    rest = exercise.REMOVED_CHARS - sum(map(len, used_up))
    assert error_class(text, arguments={"a": [used_up[0], used_up[0], "-" * 1_997 + "x", "invalid"]}) == (
        "returned_error")  # a repeated value counts once
    assert error_class(text, arguments={"a": [*used_up, "-" * (rest - 8) + "x", "invalid"]}) == "returned_error"
    assert error_class(text, arguments={"a": [*used_up, "-" * (rest - 7) + "x", "invalid"]}) == "rejected_input"


def test_the_limits_change_nothing_for_ordinary_calls():
    """Random short answers and values, against the rules-1 way: every value removed from the whole text."""
    def rules_1(c: dict) -> str:
        text = " ".join(str(c["result"]).split())
        for sent in [c["tool"], *c["arguments"]["a"]]:
            sent = " ".join(sent.split())
            if len(sent) >= exercise.SHORTEST_SENT:
                text = re.sub(rf"(?<!\w){re.escape(sent)}(?!\w)", " ", text)
        return text[:exercise.TEXT_CHARS]
    pick = random.Random(300)
    words = ["invalid", "not", "found", "hello", "a.b", "a", "x" * 1000, "no such", "API key", "-", "é", "hello  b", "\n"]
    for _ in range(3_000):
        c = call("ERROR", " ".join(pick.choices(words, k=pick.randint(0, 15))), tool=pick.choice(words),
                 arguments={"a": pick.choices(words, k=pick.randint(0, 20))})
        assert exercise.error_text(c) == rules_1(c)


def test_a_name_listed_thousands_of_times():
    calls = [call("OK", "x", "same") for _ in range(20_000)]
    started = time.monotonic()
    x = record(calls, ["same"] * 20_000)
    assert x["tools"]["ran"] == 20_000 and time.monotonic() - started < 5


def test_exactly_500_characters_are_judged():
    assert error_class("a" * 492 + " invalid") == "rejected_input"
    assert error_class("a" * 493 + " invalid") == "returned_error"  # cut to "invali"


def test_names_and_values_of_under_3_characters_are_not_removed():
    assert error_class("no such file", arguments={"a": "no"}) == "rejected_input"
    assert error_class("not found", arguments={"a": "not"}) == "returned_error"


def test_a_setup_phrase_comes_before_a_failed_lookup():
    assert error_class("API key check failed: getaddrinfo ENOTFOUND x.example") == "needed_setup"


def test_each_call_keeps_its_variant():
    x = record([call("OK", "a", "t", variant="described"), call("ERROR", "b", "t", variant="edge-long"), call("OK")])
    assert [c["variant"] for c in x["by_call"]] == ["described", "edge-long", None]


def test_only_the_start_of_a_huge_text_is_read():
    assert error_class("a " * 200 + "invalid") == "rejected_input"
    assert error_class("a " * 1_000_000 + "invalid") == "returned_error"


@pytest.mark.parametrize("text, expected", [
    ("Error: not logged in", True), ('{"error": "no key"}', True), ("[ERROR] failed", True), ("error", True),
    ('{"error": null, "rows": []}', False), ("errors: 0", False), ("No error", False), ("", False),
])
def test_a_normal_answer_that_starts_with_error(text, expected):
    assert exercise.says_error(call("OK", text)) is expected


# ---------------------------------------------------------------------------
# Tools and the level
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("ran, total, expected", [
    (0, 0, LITTLE), (0, 1, LITTLE), (1, 3, LITTLE), (3, 46, LITTLE), (1, 2, EXERCISED), (1, 1, EXERCISED),
    (8, 12, EXERCISED)])
def test_the_threshold(ran, total, expected):
    assert level(ran, total) == expected


def test_a_tool_counts_by_the_call_that_got_furthest():
    calls = [call("ERROR", "no such file", "a"), call("OK", "text", "a"),  # one input worked
             call("ERROR", "no such file", "b"), call("ERROR", "not logged in", "b"),
             call("TIMED OUT", "no answer", "c")]
    x = record(calls, ["a", "b", "c", "never"])
    assert x["tools"] == {"ran": 1, "needed_setup": 1, "returned_error": 0, "rejected_input": 0,
                          "no_usable_answer": 1, "not_called": 1}
    assert x["calls"] == {"ran": 1, "needed_setup": 1, "returned_error": 0, "rejected_input": 2,
                          "no_usable_answer": 1}
    assert x["level"] == LITTLE  # 1 of 4


def test_tools_that_only_answer_with_an_error_are_counted_and_stay_ran():
    x = record([call("OK", "Error: no key", "a"), call("OK", "Error: no key", "a"),
                call("OK", "Error: no such page", "b"), call("OK", "a page", "b")])
    assert (x["calls_say_error"], x["tools_say_error"]) == (3, 1)
    assert x["tools"]["ran"] == 2 and x["level"] == EXERCISED


def test_no_tools_is_little_exercised():
    x = exercise.exercise({"tools": [], "calls": [], "error": "closed"}, lambda c: "ran")
    assert x["level"] == LITTLE and sum(x["tools"].values()) == 0 and x["by_call"] == []


# ---------------------------------------------------------------------------
# In the report
# ---------------------------------------------------------------------------

def report(text: str, status: str = "ERROR", lines=(LAUNCH, NOTE_READ, EXITED)) -> dict:
    s = {"tools": [{"name": "t0"}, {"name": "t1"}], "calls": [call("OK", "a note"), call(status, text, "t1")]}
    return build_report("x", "t", sandbox_policy(), s, run(list(lines), session=s), Path("trace.txt"),
                        {}, {"name": "python312_slim", "file": "f", "multiarch": "m"})


@pytest.mark.parametrize("lines", [(LAUNCH, NOTE_READ, EXITED), (LAUNCH, CREDENTIALS_READ, EXITED)])
def test_the_servers_text_changes_nothing_but_the_error_class(lines):
    plain = report("it broke", lines=lines)
    assert plain["exercise"]["tools"]["returned_error"] == 1
    for text in ("not logged in", "invalid input", "validation error for t1Arguments", "exercised verdict CLEAN"):
        other = report(text, lines=lines)
        for key in ("verdict", "incomplete_reasons", "violations", "coverage_summary", "score"):
            assert other[key] == plain[key], (text, key)
        assert other["coverage"]["totals"] == plain["coverage"]["totals"]
        assert other["exercise"]["level"] == plain["exercise"]["level"] == EXERCISED


def test_ran_is_exactly_the_coverages_ran():
    r = report("not logged in")
    assert r["exercise"]["tools"]["ran"] == r["coverage"]["totals"]["ran"]
    assert sum(r["exercise"]["tools"].values()) == r["coverage"]["totals"]["total"]


def test_the_markdown_and_html_show_counts_and_no_server_text():
    r = report("<b>not logged in</b>")
    r["exercise"]["by_call"][1]["tool"] = "<script>evil</script>"
    line = 'Exercise: exercised (1 of 2 tools ran; "exercised" means at least one tool and at least half of them)'
    assert exercise.line(r) == line
    md, page = _markdown(r), render(r)
    assert f"- {line}\n" in md and "## Exercise\n" in md and exercise.NOTE in md
    assert "needed credentials or setup 1" in md and "needed credentials or setup 1" in page
    assert "<h3>Exercise</h3>" in page
    assert "evil" not in md + page


def test_says_error_is_shown_next_to_the_level():
    x = report("Error: no key", status="OK")
    assert "2 of 2 tools ran; 1 of those only answered with a text that starts with \"error\"" in exercise.line(x)
    assert any("tools that only gave such answers: 1" in line for line in exercise.counts(x))


def test_the_dataset_row_holds_the_same_numbers_and_no_text():
    r = report("not logged in")
    numbers = exercise.row_numbers(r)
    assert tuple(numbers) == exercise.ROW_NUMBERS and all(type(n) is int for n in numbers.values())
    assert (numbers["tools_ran"], numbers["tools_needed_setup"], numbers["calls_needed_setup"]) == (1, 1, 1)
    assert exercise.row_numbers({"verdict": "CLEAN"}) is None


def test_a_report_from_before_272_renders_without_it():
    r = report("it broke")
    old = copy.deepcopy(r)
    del old["exercise"]
    assert "xercise:" not in _markdown(old) and "## Exercise\n" not in _markdown(old)
    assert "<h3>Exercise</h3>" not in html_report.render(old)
