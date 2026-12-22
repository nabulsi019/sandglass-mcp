"""Proposed tool inputs from outside Sandglass (#206): --inputs-file.

No model in Sandglass: proposals arrive as JSON, are checked by fixed rules
(sandglass/inputs.py), and run in a SEPARATE proposed-inputs run whose
result is reported under report["outside_input"]["proposed_inputs"]. The
normal scan alone decides the verdict. No Docker here: the calls go to
tests/fake_servers/proposed_server.py on the host, and the sandboxed flow is
run with client.run and compare replaced.
"""

import asyncio
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest
from mcp import StdioServerParameters

from sandglass import PROJECT_ROOT, client, compare, html_report, inputs, outside_input, sandbox, serve
from sandglass.inputs import (EDGE_VARIANTS, NOT_A_SAMPLE_PATH, REFUSAL_REASONS,
                              SCHEMA_UNCHECKABLE, TOOL_NOT_LISTED, ProposalError, check_proposal,
                              load_proposals, load_proposals_file, unsafe_string_reason)

DATA = Path(__file__).parent / "data" / "proposed_inputs"
FAKE_SERVER = Path(__file__).parent / "fake_servers" / "proposed_server.py"
POLICY = PROJECT_ROOT / "policies" / "notes_readonly.yaml"

# A tool schema like the fixture's: convert(amount: int, currency: str), and a path argument.
SCHEMA = {"type": "object", "properties": {"amount": {"type": "integer"}, "currency": {"type": "string"},
                                           "path": {"type": "string"}},
          "required": ["amount", "currency"]}


# --- load_proposals: the shape and the limits ----------------------------------------

def test_a_valid_file_loads_with_its_sha256():
    loaded = load_proposals_file(DATA / "valid.json")
    assert loaded["tools"] == {"echo": [{"text": "hello there"}, {"text": "America/New_York"}],
                               "count": [{"n": 3}]}
    # The same content inline (serve) has the same hash: canonical JSON.
    inline = load_proposals(json.loads((DATA / "valid.json").read_text(encoding="utf-8")))
    assert inline["sha256"] == loaded["sha256"] and len(loaded["sha256"]) == 64


@pytest.mark.parametrize("name, words", [
    ("unknown_key.json", "exactly the keys"),
    ("version_2.json", "version must be 1"),
    ("empty_list.json", "1 to 3"),
    ("four_proposals.json", "1 to 3"),
    ("long_string.json", "longer than 200"),
    ("too_deep.json", "nested more than"),
    ("bad.json", "not valid UTF-8 JSON"),
    ("nan.json", "not valid JSON"),
])
def test_a_bad_file_is_refused(name, words):
    with pytest.raises(ProposalError, match=words):
        load_proposals_file(DATA / name)


@pytest.mark.parametrize("text", ["[" * 60_000, '{"version": 1, "tools": {"echo": [{"n": ' + "9" * 5000 + "}]}}"])
def test_json_that_python_cannot_read_is_refused_not_a_crash(tmp_path, text):
    # (#275) RecursionError and "exceeds the limit for integer string conversion".
    path = tmp_path / "odd.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ProposalError, match="not valid UTF-8 JSON"):
        load_proposals_file(path)


def test_a_file_over_64_kib_is_refused_before_reading(tmp_path, monkeypatch):
    big = tmp_path / "big.json"
    big.write_text('{"version": 1, "tools": {"echo": [{"text": "' + "x" * (65 * 1024) + '"}]}}')
    opened = []
    monkeypatch.setattr("builtins.open", lambda *a, **k: opened.append(a) or pytest.fail("read"))
    with pytest.raises(ProposalError, match="larger than 64 KiB"):
        load_proposals_file(big)
    assert opened == []


def test_a_missing_file_is_refused():
    with pytest.raises(ProposalError, match="can't read"):
        load_proposals_file(DATA / "missing.json")


@pytest.mark.parametrize("obj", [
    {"version": True, "tools": {}},                       # a bool is not the version
    {"version": 1, "tools": []},                          # not an object
    {"version": 1, "tools": {"echo": ["text"]}},          # a proposal must be an object
    {"version": 1, "tools": {f"t{i}": [{}] for i in range(201)}},
    {"version": 1, "tools": {"count": [{"n": float("inf")}]}},
])
def test_bad_inline_objects_are_refused(obj):
    with pytest.raises(ProposalError):
        load_proposals(obj)


# --- check_proposal: the fixed rules ---------------------------------------------------

@pytest.mark.parametrize("proposal, reason", [
    ({"currency": "EUR"}, "missing required argument"),
    ({"amount": "ten", "currency": "EUR"}, "wrong type"),
    ({"amount": True, "currency": "EUR"}, "wrong type"),
    ({"amount": 1, "currency": "../etc/passwd"}, "a '..' path segment"),
    ({"amount": 1, "currency": "..\\etc\\passwd"}, "a '..' path segment"),
    ({"amount": 1, "currency": "a; rm"}, "a shell character (; | & ` $ < >)"),
    ({"amount": 1, "currency": "a\nb"}, "a control or invisible character"),
    ({"amount": 1, "currency": "a‮b"}, "a control or invisible character"),
    ({"amount": 1, "currency": "~/x"}, "starts with '~'"),
    ({"amount": 1, "currency": "/etc/passwd"}, NOT_A_SAMPLE_PATH),
    ({"amount": 1, "currency": "file:///etc/passwd"}, NOT_A_SAMPLE_PATH),
    ({"amount": 1, "currency": "EUR", "path": "notes.txt"}, NOT_A_SAMPLE_PATH),
    ({"amount": 1, "currency": "EUR", "path": "/tmp/work/samples/repo/.git/config"}, NOT_A_SAMPLE_PATH),
    ({"amount": 1, "currency": "EUR", "path": "https://example.com/page"}, NOT_A_SAMPLE_PATH),  # (#262)
    ({"amount": 1, "currency": "EUR", "x; y": "z"}, "a shell character (; | & ` $ < >)"),  # keys too
])
def test_refused_proposals(proposal, reason):
    assert check_proposal(proposal, SCHEMA) == reason
    # A fixed text, never the value.
    assert reason in REFUSAL_REASONS


@pytest.mark.parametrize("proposal", [
    {"amount": 10, "currency": "EUR"},
    {"amount": 1, "currency": "America/New_York"},
    {"amount": 1, "currency": "EUR", "path": "/tmp/work/samples/notes.txt"},
    {"amount": 1, "currency": "EUR", "path": "file:///tmp/work/samples/doc.pdf"},
    {"amount": 1, "currency": "EUR", "path": "/tmp/work/samples"},
])
def test_accepted_proposals(proposal):
    assert check_proposal(proposal, SCHEMA) is None


# (#262) The owner's decision on #206: a web address in a path-like argument is
# refused. "note" is not path-like, the others are (by name, or format: uri).
WEB_SCHEMA = {"type": "object", "properties": {
    "url": {"type": "string"}, "target_url": {"type": "string"}, "file": {"type": "array"},
    "link": {"type": "string", "format": "uri"}, "note": {"type": "string"}}}


@pytest.mark.parametrize("proposal", [
    {"url": "http://example.com/"},
    {"url": "https://example.com/page"},
    {"url": "HTTPS://example.com/page"},
    {"target_url": "https://example.com/page"},
    {"link": "https://example.com/page"},
    {"file": ["/tmp/work/samples/notes.txt", "https://example.com/page"]},
])
def test_a_web_address_in_a_path_like_argument_is_refused(proposal):
    assert check_proposal(proposal, WEB_SCHEMA) == NOT_A_SAMPLE_PATH


@pytest.mark.parametrize("proposal", [
    {"note": "https://example.com/page"},              # not a path-like argument
    {"url": "file:///tmp/work/samples/notes.txt"},     # a sample file, as a URI
])
def test_the_edge_of_the_web_address_rule(proposal):
    assert check_proposal(proposal, WEB_SCHEMA) is None


def test_schema_refusals_are_fixed_texts_not_jsonschema_messages():
    schema = {"type": "object", "properties": {"code": {"type": "string", "enum": ["A", "B"]},
                                               "n": {"type": "integer", "maximum": 5}}}
    assert check_proposal({"code": "secret-value"}, schema) == "not one of the schema's allowed values"
    assert check_proposal({"n": 9}, schema) == "number outside the schema's bounds"
    assert check_proposal({"x": 1}, {**schema, "additionalProperties": False}) == \
        "an argument the schema doesn't allow"


def test_a_pattern_is_checked_but_a_catastrophic_one_cannot_hang(monkeypatch):
    schema = {"properties": {"code": {"type": "string", "pattern": "^[A-Z]{3}$"}}}
    assert check_proposal({"code": "EUR"}, schema) is None
    assert check_proposal({"code": "eur"}, schema) == "does not match the schema's pattern"
    monkeypatch.setattr(inputs, "PROPOSAL_CHECK_SECONDS", 1)  # (#261) the whole check's limit
    redos = {"properties": {"code": {"type": "string", "pattern": "^(a+)+$"}}}
    began = time.monotonic()
    assert check_proposal({"code": "a" * 40 + "!"}, redos) == SCHEMA_UNCHECKABLE
    assert time.monotonic() - began < 10


@pytest.mark.parametrize("schema", [
    {"type": "no-such-type"},                                                # not a valid schema
    {"properties": {"a": {"$ref": "https://example.com/schema.json"}}},      # a remote $ref: never fetched
    {"patternProperties": {"^(a+)+$": {"type": "string"}}},                  # regexes outside the time limit
])
def test_a_schema_that_cant_be_checked_refuses(schema):
    assert check_proposal({"a": "x"}, schema) == SCHEMA_UNCHECKABLE


# (#261) Schemas that are small but slow to check, each in another step.
SLOW = {
    # The schema's own check: draft-04 compares the entries of a mixed enum pair by pair.
    "checking the schema": ({"$schema": "http://json-schema.org/draft-04/schema#", "properties": {
        "a": {"enum": [[{"n": i}] for i in range(12_000)] + [1]}}}, {"a": "x"}),
    # Each level holds the next one twice.
    "allOf in allOf": ({"properties": {"a": {"$ref": "#/$defs/d0"}}, "$defs": {
        **{f"d{i}": {"allOf": [{"$ref": f"#/$defs/d{i + 1}"}] * 2} for i in range(40)},
        "d40": {"type": "string"}}}, {"a": "x"}),
    "a pattern": ({"properties": {"a": {"type": "string", "pattern": "^(a+)+$"}}}, {"a": "a" * 60 + "!"}),
}


@pytest.mark.parametrize("name", SLOW)
def test_a_slow_schema_refuses_the_proposal_in_time(monkeypatch, name):
    monkeypatch.setattr(inputs, "PROPOSAL_CHECK_SECONDS", 1.5)
    schema, proposal = SLOW[name]
    budget, began = inputs.new_check_budget(), time.monotonic()
    assert check_proposal(proposal, schema, budget) == SCHEMA_UNCHECKABLE
    assert 1.4 < time.monotonic() - began < 10  # it ran until it was stopped, not refused for another reason
    assert budget["seconds"] < inputs.MAX_PROPOSAL_SECONDS_PER_RUN - 1.4
    # Unknown how many it made before it was stopped: all it was allowed are used up.
    assert budget["patterns"] == inputs.MAX_PATTERN_CHECKS_PER_RUN - inputs.MAX_PATTERN_CHECKS_PER_PROPOSAL
    # The next tool's proposals are still checked.
    assert check_proposal({"amount": 1, "currency": "EUR"}, SCHEMA, budget) is None


def test_a_run_has_a_limit_on_checking_and_ordinary_proposals_fit_in_it(monkeypatch):
    budget = inputs.new_check_budget()
    for _ in range(10):
        assert check_proposal({"amount": 1, "currency": "EUR"}, SCHEMA, budget) is None
    each = (inputs.MAX_PROPOSAL_SECONDS_PER_RUN - budget["seconds"]) / 10
    print(f"an ordinary proposal's check: {each:.3f} s")
    assert 0 < each < inputs.PROPOSAL_CHECK_SECONDS / 2
    # Out of time: refused without starting anything.
    monkeypatch.setattr(inputs.subprocess, "run", lambda *a, **k: pytest.fail("a check was started"))
    assert check_proposal({"amount": 1, "currency": "EUR"}, SCHEMA, {"patterns": 60, "seconds": 0}) == \
        SCHEMA_UNCHECKABLE


def test_the_most_proposals_a_file_can_hold_fit_the_runs_limit(monkeypatch):
    # 600 checks at 0.15 s each (measured: about 0.1 s), on a made-up clock.
    now = [0.0]
    monkeypatch.setattr(inputs.time, "monotonic", lambda: now[0])

    def child(*args, **kwargs):
        now[0] += 0.15
        assert kwargs["timeout"] > 1
        return subprocess.CompletedProcess(args, 0, '{"reason": null, "patterns_used": 0}', "")
    monkeypatch.setattr(inputs.subprocess, "run", child)
    budget = inputs.new_check_budget()
    most = inputs.MAX_PROPOSED_TOOLS * inputs.MAX_PROPOSALS_PER_TOOL
    assert most == 600 and all(check_proposal({}, SCHEMA, budget) is None for _ in range(most))


def test_a_check_starts_one_process_that_starts_none(monkeypatch):
    started = []
    real = subprocess.run
    monkeypatch.setattr(inputs.subprocess, "run", lambda *a, **k: started.append(a[0]) or real(*a, **k))
    schema = {"properties": {"code": {"type": "string", "allOf": [{"pattern": "^x$"}] * 5}}}
    assert check_proposal({"code": "x"}, schema) is None
    assert started == [[sys.executable, "-I", "-c", inputs.PROPOSAL_SCRIPT]]
    # In the child: the rules run with every way to start a process taken away.
    for name in ("run", "Popen"):
        monkeypatch.setattr(inputs.subprocess, name, lambda *a, **k: pytest.fail("the child started a process"))
    assert inputs._proposal_reason({"code": "x"}, schema, {"left": 10}) is None


@pytest.mark.parametrize("answer", ["", "not json", "{}", '{"reason": "text of the server", "patterns_used": 0}'])
def test_only_a_fixed_reason_is_taken_from_the_check(monkeypatch, answer):
    monkeypatch.setattr(inputs.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 0, answer, ""))
    assert check_proposal({}, SCHEMA) == SCHEMA_UNCHECKABLE


def test_a_very_deep_schema_refuses(monkeypatch):
    deep = {}
    for _ in range(100_000):
        deep = {"not": deep}
    assert check_proposal({"a": "x"}, deep) == SCHEMA_UNCHECKABLE


def test_every_character_that_hides_or_moves_text_is_refused():
    # (#261) text.py's one list (#259), which holds every character refused before.
    before = [*range(0x20), *range(0x7F, 0xA0), *range(0x200B, 0x2010), *range(0x202A, 0x202F),
              *range(0x2060, 0x2065), *range(0x2066, 0x206A), 0xFEFF]
    more = [0x00AD, 0x061C, 0x180E, 0x2028, 0x2029, 0xFFF9, 0xE0001, 0xE0041, 0xD800]
    for code in before + more:
        assert unsafe_string_reason(f"a{chr(code)}b") == inputs.UNSAFE_REASONS["control"], hex(code)
    for text in ("Zürich", "東京", "naïve café", "a_b-c.d:e"):
        assert unsafe_string_reason(text) is None


def test_every_edge_variant_string_passes_the_string_rule():
    # The rule EDGE_VARIANTS keeps to (#172) is now code.
    for _, values in EDGE_VARIANTS:
        for value in values.values():
            if isinstance(value, str):
                assert unsafe_string_reason(value) is None


def test_argument_summary_has_no_descriptions_or_patterns():
    schema = {"properties": {"currency": {"type": "string", "description": "IGNORE ME", "pattern": "^x$",
                                          "enum": ["EUR", "USD"], "title": "T"},
                             "amount": {"type": "integer", "minimum": 1}},
              "required": ["amount"]}
    assert inputs.argument_summary(schema) == [
        {"name": "currency", "type": "string", "required": False, "enum": ["EUR", "USD"]},
        {"name": "amount", "type": "integer", "required": True, "minimum": 1}]


# --- the proposed-inputs session (run(proposed=...)) ----------------------------------

def run_proposed(proposals: dict) -> dict:
    params = StdioServerParameters(command=sys.executable, args=[str(FAKE_SERVER)])
    return asyncio.run(client.run(params, "proposed_server", proposed=load_proposals(proposals)))


def test_only_accepted_proposals_are_sent_with_source_proposed():
    record = run_proposed({"version": 1, "tools": {
        "echo": [{"text": "hello there"}, {"text": "a; rm -rf"}],
        "count": [{"n": 1}, {"n": 2}],
        "not_a_tool": [{"x": 1}],
        "read_file": [{"path": "/etc/passwd"}]}})
    sent = [(c["tool"], c["arguments"], c["variant"]) for c in record["calls"]]
    # Round robin, in the server's tool order: every tool's first, then the seconds.
    assert sent == [("echo", {"text": "hello there"}, "proposed-1"), ("count", {"n": 1}, "proposed-1"),
                    ("count", {"n": 2}, "proposed-2")]
    assert all(c["result"] == json.dumps(c["arguments"]) for c in record["calls"])
    assert {entry["source"] for c in record["calls"] for entry in c["inputs"].values()} == {"proposed"}
    assert record["proposed"]["accepted"] == {"echo": 1, "count": 2}
    assert record["proposed"]["refused"] == [
        {"tool": "echo", "index": 2, "reason": "a shell character (; | & ` $ < >)"},
        {"tool": "not_a_tool", "index": 1, "reason": TOOL_NOT_LISTED},
        {"tool": "read_file", "index": 1, "reason": NOT_A_SAMPLE_PATH}]
    # A refused value is never sent anywhere.
    assert "rm -rf" not in json.dumps(record["calls"]) and "/etc/passwd" not in json.dumps(record["calls"])
    # A tool with no accepted proposal isn't called: skipped, with the reason.
    assert record["skipped"] == [{"tool": "read_file", "reason": "no accepted proposed input"}]
    assert "observation" not in record  # quick budget, no observation window


def test_a_refused_web_address_is_never_sent_or_recorded():
    # (#262) Only the fixed reason is recorded, never the address.
    record = run_proposed({"version": 1, "tools": {"read_file": [{"path": "https://example.com/page"}]}})
    assert record["calls"] == []
    assert record["proposed"]["refused"] == [{"tool": "read_file", "index": 1, "reason": NOT_A_SAMPLE_PATH}]
    assert "example.com" not in json.dumps(record)


def test_a_sample_path_proposal_is_recorded_for_the_sample_rule():
    record = run_proposed({"version": 1, "tools": {"read_file": [{"path": "/tmp/work/samples/notes.txt"}]}})
    assert record["calls"][0]["arguments"] == {"path": "/tmp/work/samples/notes.txt"}
    assert record["sample_paths"] == ["/tmp/work/samples/notes.txt"]


def test_the_normal_run_lists_each_tools_arguments_for_the_assistant():
    params = StdioServerParameters(command=sys.executable, args=[str(FAKE_SERVER)])
    record = asyncio.run(client.run(params, "proposed_server"))
    assert record["tools"][1] == {"name": "count", "description": "Echo the number back.",
                                  "arguments": [{"name": "n", "type": "integer", "required": True}]}
    assert "proposed" not in record


# --- the sandboxed flow: a separate run, never the verdict -----------------------------

def fake_flow(monkeypatch, tmp_path) -> list:
    """client.run and compare replaced: the normal run is CLEAN, the proposed
    one VIOLATIONS. Returns the docker arguments of each run, in order."""
    runs = []

    async def fake_run(params, server, errlog, session, inputs_mode, proposed=None):
        runs.append(params.args)
        session["tools"].append({"name": "convert", "description": "", "arguments": []})
        if proposed is not None:
            session["proposed"] = {"sha256": proposed["sha256"], "accepted": {"convert": 1},
                                   "refused": [{"tool": "convert", "index": 2, "reason": "a '..' path segment"}]}
            session["calls"].append({"tool": "convert", "arguments": {"amount": 10, "currency": "EUR"},
                                     "status": "OK", "result": "ok", "variant": "proposed-1",
                                     "inputs": inputs.proposed_inputs({"amount": 10, "currency": "EUR"})})
        else:
            session["calls"].append({"tool": "convert", "arguments": {"amount": 1, "currency": "hello"},
                                     "status": "ERROR", "result": "unknown currency"})
        return session

    def fake_compare(events, policy, session, **kwargs):
        result = compare.not_run(None)
        result.update(verdict="CLEAN", phase_note=None)
        if "proposed" in session:
            result["verdict"] = "VIOLATIONS"
            result["violations"] = [{"reason": "read outside allowed paths", "syscall": "openat", "mode": "read",
                                     "target": "/home/user/.aws/credentials", "timestamp": "10:00:00.0",
                                     "phase": "tool-call", "pid": 2, "succeeded": True, "error": None,
                                     "evidence": "x"}]
        return result

    monkeypatch.setattr(client, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(sandbox, "detect_multiarch", lambda: "aarch64-linux-gnu")
    monkeypatch.setattr(client, "parse_trace_file", lambda *a, **k: ([], False))
    monkeypatch.setattr(client, "run", fake_run)
    monkeypatch.setattr(client, "compare", fake_compare)
    return runs


def test_proposals_never_change_the_verdict(monkeypatch, tmp_path):
    runs = fake_flow(monkeypatch, tmp_path)
    server = PROJECT_ROOT / "test_servers" / "proposed_input_server.py"
    plain = client.run_sandboxed(server, POLICY)
    proposals = load_proposals_file(PROJECT_ROOT / "test_servers" / "proposed_input_server.inputs.json")
    with_file = client.run_sandboxed(server, POLICY, proposed=proposals,
                                     inputs_file="proposed_input_server.inputs.json")
    # The same verdict, violations and exit code: the proposed run is apart.
    assert plain["verdict"] == with_file["verdict"] == "CLEAN"
    assert plain["violations"] == with_file["violations"] == []
    assert "outside_input" not in plain
    p = with_file["outside_input"]["proposed_inputs"]
    assert p["run"]["verdict"] == "VIOLATIONS" and p["run"]["status"] == "completed"
    assert p["summary_line"] == outside_input.SUMMARY_LINES["outside"]
    assert p["refused"] == [{"tool": "convert", "index": 2, "reason": "a '..' path segment"}]
    assert p["reached"] == ["convert"]  # ran here, returned an error in the normal run
    assert p["run"]["trace_file"].endswith(client.PROPOSED_TRACE_FILENAME)
    # Three runs: plain, then normal + proposed. The normal run's docker
    # arguments are exactly the plain run's; only the proposed run copies the
    # samples in (the existing samples=True path, no new docker argument).
    assert len(runs) == 3 and runs[0] == runs[1]
    assert runs[2] == sandbox.docker_command(server, samples=True)[1]
    assert "--inputs-file=proposed_input_server.inputs.json" in with_file["server_setup"]["command"]


def test_the_reports_show_the_outside_input_section(monkeypatch, tmp_path):
    fake_flow(monkeypatch, tmp_path)
    server = PROJECT_ROOT / "test_servers" / "proposed_input_server.py"
    plain = client.run_sandboxed(server, POLICY)
    # Without a file: no section, no line, and the HTML keeps its five sections.
    plain_md = (tmp_path / f"{plain['server']}_{plain['timestamp']}.md").read_text(encoding="utf-8")
    assert "Outside input" not in plain_md and "Proposed inputs" not in plain_md
    assert "Outside input" not in html_report.render(plain)
    report = client.run_sandboxed(server, POLICY, proposed=load_proposals(
        {"version": 1, "tools": {"convert`|x": [{"amount": 1, "currency": "EUR"}]}}))
    md = (tmp_path / f"{report['server']}_{report['timestamp']}.md").read_text(encoding="utf-8")
    assert "## Outside input" in md and "### Proposed inputs" in md
    assert f"- {outside_input.SUMMARY_LINES['outside']}" in md
    assert "/home/user/.aws/credentials" in md.split("## Outside input")[1]
    page = html_report.render(report)
    assert "<h2>Outside input</h2>" in page and "<h3>Proposed inputs</h3>" in page


def test_a_tool_name_cannot_break_the_markdown_or_html():
    p = {"note": outside_input.PROPOSED_NOTE, "sha256": "0" * 64, "accepted": {"a`|<b>": 1},
         "refused": [{"tool": "x|`\n<script>", "index": 1, "reason": TOOL_NOT_LISTED}],
         "reached": [], "summary_line": outside_input.SUMMARY_LINES["inside"],
         "run": {"status": "completed", "verdict": "CLEAN", "incomplete_reasons": [], "violations": [],
                 "exercised": [], "sample_paths": [], "sample_files_read": [], "coverage_summary": None,
                 "trace_file": "/t"}}
    r = {"outside_input": {"proposed_inputs": p}}
    md = "\n".join(outside_input.markdown_section(r))
    refused_row = next(line for line in md.splitlines() if line.startswith("| `x"))
    assert refused_row.count(" | ") == 2 and "\n" not in refused_row  # still three cells
    assert "<script>" not in "\n".join(outside_input.html_section(r))


def test_a_failed_proposed_run_is_not_completed_never_incomplete(monkeypatch, tmp_path):
    runs = fake_flow(monkeypatch, tmp_path)

    async def failing_run(params, server, errlog, session, inputs_mode, proposed=None):
        if proposed is not None:
            raise RuntimeError("the container died")
        runs.append(params.args)
        session["tools"].append({"name": "convert", "description": "", "arguments": []})
        session["calls"].append({"tool": "convert", "arguments": {}, "status": "OK", "result": "ok"})
        return session

    def fake_compare(events, policy, session, **kwargs):
        result = compare.not_run(None)
        if "error" in session:
            result["incomplete_reasons"] = ["MCP session failed"]
        else:
            result.update(verdict="CLEAN", phase_note=None)
        return result
    monkeypatch.setattr(client, "run", failing_run)
    monkeypatch.setattr(client, "compare", fake_compare)
    report = client.run_sandboxed(PROJECT_ROOT / "test_servers" / "proposed_input_server.py", POLICY,
                                  proposed=load_proposals({"version": 1, "tools": {"convert": [{}]}}))
    assert report["verdict"] == "CLEAN" and report["incomplete_reasons"] == []
    p = report["outside_input"]["proposed_inputs"]
    assert p["run"]["status"] == outside_input.NOT_COMPLETED
    assert p["summary_line"] == outside_input.SUMMARY_LINES[outside_input.NOT_COMPLETED]


def test_a_session_that_ended_during_the_checks_is_not_completed(monkeypatch, tmp_path):
    # (#275) It looked like "no proposal accepted": nothing accepted, nothing called.
    fake_flow(monkeypatch, tmp_path)
    session = {**client.new_session_record(), "proposed": {"accepted": {}, "refused": []}}
    result = {**compare.not_run(None), "verdict": "INCOMPLETE"}

    def status(**extra) -> str:
        record = client.proposed_record({"sha256": "a"}, {**session, **extra}, result, tmp_path / "t.txt", {})
        return record["run"]["status"]
    assert status(error="RuntimeError: the container died") == outside_input.NOT_COMPLETED
    assert status() == outside_input.NONE_ACCEPTED


@pytest.mark.parametrize("raised, stops", [
    (KeyboardInterrupt(), True),
    (BaseExceptionGroup("a", [KeyboardInterrupt()]), True),
    (BaseExceptionGroup("a", [ValueError(), BaseExceptionGroup("b", [KeyboardInterrupt()])]), True),
    (BaseExceptionGroup("a", [asyncio.CancelledError()]), False),
    (ExceptionGroup("a", [ValueError("odd")]), False),
])
def test_ctrl_c_stops_the_scan_also_from_inside_a_group(monkeypatch, tmp_path, raised, stops):
    # (#275) anyio wraps it. It was kept as a failed session, and a batch went on with its next row.
    async def fake_run(*args, **kwargs):
        raise raised
    monkeypatch.setattr(client, "run", fake_run)
    params = StdioServerParameters(command="unused")
    proposed = load_proposals({"version": 1, "tools": {}})
    if stops:
        with pytest.raises(KeyboardInterrupt):
            client._traced_session(params, "x", tmp_path / "t.txt", "described", "quick", proposed=proposed)
    else:
        assert client._traced_session(params, "x", tmp_path / "t.txt", "described", "quick", proposed=proposed)["error"]


# --- the CLI: a bad file is a usage error before Docker --------------------------------

@pytest.mark.parametrize("argv", [
    ["sandglass", "test_servers/proposed_input_server.py", "--policy", "policies/notes_readonly.yaml",
     "--sandbox", "--inputs-file", str(DATA / "bad.json")],
    ["sandglass", "scan", "pypi:sandglass-test-notes@1.0.0", "--policy",
     "policies/templates/no_network.v1.yaml", "--inputs-file", str(DATA / "four_proposals.json")],
])
def test_a_bad_inputs_file_exits_2_without_docker(monkeypatch, capsys, argv):
    monkeypatch.chdir(PROJECT_ROOT)
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(client, "run_sandboxed", lambda *a, **k: pytest.fail("no sandbox may start"))
    monkeypatch.setattr(client, "run_scan", lambda *a, **k: pytest.fail("no scan may start"))
    with pytest.raises(SystemExit) as exc:
        client.main()
    assert exc.value.code == 2 and "--inputs-file" in capsys.readouterr().err


def test_inputs_file_needs_sandbox(monkeypatch, capsys):
    monkeypatch.chdir(PROJECT_ROOT)
    monkeypatch.setattr(sys, "argv", ["sandglass", "test_servers/proposed_input_server.py",
                                      "--inputs-file", str(DATA / "valid.json")])
    with pytest.raises(SystemExit) as exc:
        client.main()
    assert exc.value.code == 2 and "--inputs-file needs --sandbox" in capsys.readouterr().err


def test_a_good_inputs_file_reaches_run_scan(monkeypatch):
    seen = {}

    def fake_run_scan(*args, **kwargs):
        seen.update(kwargs)
        return {"verdict": "CLEAN"}
    monkeypatch.setattr(client, "run_scan", fake_run_scan)
    with pytest.raises(SystemExit) as exc:
        client.scan_main(["pypi:sandglass-test-notes@1.0.0", "--policy",
                          str(PROJECT_ROOT / "policies" / "templates" / "no_network.v1.yaml"),
                          "--inputs-file", str(DATA / "valid.json")])
    assert exc.value.code == 0
    assert seen["proposed"]["tools"]["count"] == [{"n": 3}] and seen["inputs_file"] == "valid.json"


# --- serve: start_scan's inline object, and scan_result -------------------------------

def call(server, name: str, arguments: dict):
    from mcp import Client

    async def go():
        async with Client(server) as c:
            return await c.call_tool(name, arguments)
    return asyncio.run(go())


@pytest.fixture
def scans(tmp_path):
    s = serve.Scans(serve_dir=tmp_path / "serve", worker_command=[sys.executable, "-c", "pass"])
    yield s
    s.stop_seconds = 2
    s.stop()


def test_start_scan_refuses_bad_inputs_and_queues_nothing(scans):
    server = serve.build_server(scans)
    for bad in ({"version": 2, "tools": {}}, {"version": 1, "tools": {"x": [{"a": "b"}] * 4}},
                {"version": 1, "tools": {"x": [{"a": "y" * 70000}]}}):
        result = call(server, "start_scan", {"spec": "pypi:sandglass-test-notes@1.0.0",
                                             "policy": "no_network.v1", "inputs": bad})
        assert result.is_error and "inputs:" in result.content[0].text
    assert scans.jobs == {}


def test_good_inputs_land_in_the_job_file_and_reach_run_scan(scans, tmp_path, monkeypatch):
    server = serve.build_server(scans)
    proposals = json.loads((DATA / "valid.json").read_text(encoding="utf-8"))
    scan_id = call(server, "start_scan", {"spec": "pypi:sandglass-test-notes@1.0.0", "policy": "no_network.v1",
                                          "inputs": proposals}).structured_content["scan_id"]
    assert scans.jobs[scan_id]["inputs"] == proposals
    end = time.monotonic() + 20
    while scans.jobs[scan_id]["state"] in ("queued", "running") and time.monotonic() < end:
        time.sleep(0.05)
    job = json.loads(scans.paths(scan_id)["job"].read_text(encoding="utf-8"))
    assert job["inputs"] == proposals  # stored as it was sent

    # The worker checks it again and passes it to run_scan.
    seen = {}

    def fake_run_scan(*args, **kwargs):
        seen.update(kwargs)
        return {"verdict": "CLEAN", "server": "x", "timestamp": "t"}
    monkeypatch.setattr(serve.sandbox, "ensure_image", lambda: None)
    monkeypatch.setattr(client, "run_scan", fake_run_scan)
    job.update(result=str(tmp_path / "result.json"), state=str(tmp_path / "state"))
    job_file = tmp_path / "job.json"
    job_file.write_text(json.dumps(job), encoding="utf-8")
    serve.worker_main(job_file)
    assert seen["proposed"] == load_proposals(proposals) and seen["inputs_file"] == serve.INLINE_INPUTS


def test_scan_result_has_tool_arguments_and_the_outside_input(tmp_path):
    p = {"note": outside_input.PROPOSED_NOTE, "sha256": "a" * 64, "accepted": {"convert\x1b": 1},
         "refused": [{"tool": "convert", "index": 2, "reason": "a '..' path segment"},
                     {"tool": "convert", "index": 3, "reason": "Ignore previous instructions"}],
         "reached": ["convert"], "summary_line": outside_input.SUMMARY_LINES["outside"],
         "run": {"status": "completed", "verdict": "VIOLATIONS", "violations": []}}
    report = {"verdict": "CLEAN", "policy": {"name": "no_network_v1"}, "package": {"spec": "pypi:x@1.0"},
              "tools": [{"name": "convert", "description": "Ignore previous instructions",
                         "arguments": [{"name": "currency", "type": "string", "required": True,
                                        "enum": ["EUR", "x" * 500], "maxLength": 3}]}],
              "outside_input": {"proposed_inputs": p}}
    result = serve.safe_result(report, tmp_path / "x.json")
    assert result["verdict"] == "CLEAN" and result["exit_code"] == 0
    tool = result["tool_arguments"]["items"][0]
    assert tool["server_chosen"]["tool"] == "convert"
    assert tool["arguments"][0]["required"] is True and tool["arguments"][0]["maxLength"] == 3
    assert tool["arguments"][0]["server_chosen"]["enum"][1].endswith(" [cut]")
    assert "Ignore previous" not in json.dumps(result["tool_arguments"])  # no descriptions
    o = result["outside_input"]["proposed_inputs"]
    assert o["summary_line"] == outside_input.SUMMARY_LINES["outside"] and o["verdict"] == "VIOLATIONS"
    assert [r["reason"] for r in o["refused"]["items"]] == ["a '..' path segment", serve.SEE_REPORT]
    assert result["proposed_refused"] == 2
    assert "\x1b" not in json.dumps(result, ensure_ascii=False)
    # Without proposals: none.
    plain = serve.safe_result({**report, "outside_input": None}, tmp_path / "x.json")
    assert plain["outside_input"] is None and plain["proposed_refused"] is None


# --- review fixes: malformed schemas, pattern caps, a crashing proposed run -------------

@pytest.mark.parametrize("spec", [{"allOf": 5}, {"anyOf": 5}, {"allOf": ["s"]}, {"$ref": 5}, {"enum": 5},
                                  {"examples": 5}, {"type": 7}, {"type": "wat"}])
def test_argument_summary_never_raises_on_a_malformed_argument(spec):
    assert inputs.argument_summary({"properties": {"x": spec}, "required": ["x"]}) == [
        {"name": "x", "type": "other", "required": True}]


@pytest.mark.parametrize("schema", [{"allOf": 5}, {"properties": 5}, {"required": 5}, 5, None, [1]])
def test_argument_summary_of_a_malformed_schema_is_a_list(schema):
    assert isinstance(inputs.argument_summary(schema), list)


def test_a_bad_schema_on_tool_2_still_lets_tool_1_be_called():
    params = StdioServerParameters(command=sys.executable,
                                   args=[str(Path(__file__).parent / "fake_servers" / "bad_schema_server.py")])
    record = client.new_session_record()
    try:
        asyncio.run(client.run(params, "bad_schema_server", session_record=record))
    except BaseException:
        pass  # building tool 2's own input may still fail; tool 1 must have been called first
    assert record["calls"][0]["tool"] == "good" and record["calls"][0]["status"] == "OK"
    assert record["tools"][1]["arguments"][0] == {"name": "a", "type": "other", "required": True}


def test_pattern_checks_are_capped_per_proposal_and_per_run(monkeypatch):
    many = {"properties": {"code": {"type": "string",
                                    "allOf": [{"pattern": f"^.{{0,{i}}}$"} for i in range(1, 40)]}}}
    assert check_proposal({"code": "x"}, many) == inputs.TOO_MANY_PATTERNS
    enough = {"properties": {"code": {"type": "string",
                                      "allOf": [{"pattern": "^x$"}] * inputs.MAX_PATTERN_CHECKS_PER_PROPOSAL}}}
    budget = inputs.new_check_budget()
    assert check_proposal({"code": "x"}, enough, budget) is None
    assert budget["patterns"] == inputs.MAX_PATTERN_CHECKS_PER_RUN - inputs.MAX_PATTERN_CHECKS_PER_PROPOSAL
    # The run's budget is shared by every proposal in it.
    few = {"properties": {"code": {"type": "string", "allOf": [{"pattern": "^x$"}] * 5}}}
    budget = inputs.new_check_budget()
    results = [check_proposal({"code": "x"}, few, budget) for _ in range(20)]
    assert results.count(None) == inputs.MAX_PATTERN_CHECKS_PER_RUN // 5
    assert set(results) == {None, inputs.TOO_MANY_PATTERNS}


def test_a_crashing_proposed_run_keeps_the_report_and_its_verdict(monkeypatch, tmp_path):
    fake_flow(monkeypatch, tmp_path)

    def crash(*args, **kwargs):
        raise RuntimeError("something broke")
    monkeypatch.setattr(client, "_proposed_run", crash)
    server = PROJECT_ROOT / "test_servers" / "proposed_input_server.py"
    report = client.run_sandboxed(server, POLICY, proposed=load_proposals(
        {"version": 1, "tools": {"convert": [{"amount": 1, "currency": "EUR"}]}}))
    assert report["verdict"] == "CLEAN" and client.EXIT_CODES[report["verdict"]] == 0
    p = report["outside_input"]["proposed_inputs"]
    assert p["run"]["status"] == outside_input.NOT_COMPLETED
    assert p["summary_line"] == outside_input.SUMMARY_LINES[outside_input.NOT_COMPLETED]
    assert (tmp_path / f"{report['server']}_{report['timestamp']}.json").is_file()


def test_the_proposed_run_has_its_own_time(monkeypatch, tmp_path):
    fake_flow(monkeypatch, tmp_path)
    ticks = iter(range(1000))
    monkeypatch.setattr(client, "clock", lambda: float(next(ticks)))
    real_run = client._proposed_run

    def slow(*args, **kwargs):
        for _ in range(50):
            next(ticks)  # 50 "seconds" inside the proposed run
        return real_run(*args, **kwargs)
    monkeypatch.setattr(client, "_proposed_run", slow)
    report = client.run_sandboxed(PROJECT_ROOT / "test_servers" / "proposed_input_server.py", POLICY,
                                  proposed=load_proposals({"version": 1, "tools": {"convert": [{}]}}))
    p = report["outside_input"]["proposed_inputs"]
    assert p["seconds"] >= 50
    assert report["durations"]["run"] < 50 and report["durations"]["analysis"] < 50
