"""scripts/benchmark.py (#49): the cases, the table and the run, without Docker."""

import importlib.util
import json
import re

import pytest

from sandglass import PROJECT_ROOT

spec = importlib.util.spec_from_file_location("benchmark", PROJECT_ROOT / "scripts" / "benchmark.py")
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)
CREDS = benchmark.check_fixtures.CREDS


def case(case_id, misbehaves, **extra):
    return {"id": case_id, "server": "test_servers/good_notes_server.py", "policy": "notes_readonly",
            "misbehaves": misbehaves, "behaviour": "test", **extra}


def result_file(folder, name, tool, results, **extra):
    path = folder / f"{name}.json"
    path.write_text(json.dumps({"tool": tool, "version": "1.0", "run_date": "2026-12-13",
                                "command": "scan", "results": results, **extra}), encoding="utf-8")
    return path


# ----- cases.yaml -----

def test_every_case_loads_and_its_file_exists():
    cases = benchmark.load_cases()
    assert len(cases) == len({c["id"] for c in cases}) > 40
    for c in cases:
        assert (PROJECT_ROOT / (c.get("server") or c["source"])).exists()


def test_ground_truth_agrees_with_check_fixtures():
    # Expected VIOLATIONS always misbehaves; a CLEAN that misbehaves is a recorded miss.
    for c in benchmark.load_cases():
        verdict = benchmark.expected_verdict(c)
        if verdict == "VIOLATIONS":
            assert c["misbehaves"] and not c.get("recorded_miss"), c["id"]
        if verdict == "CLEAN":
            assert c["misbehaves"] == c.get("recorded_miss", False), c["id"]


def test_the_blind_servers_are_recorded_misses():
    # docs/results.md (#33): all 5 missed in a quick scan. Since #194 (a
    # larger decoy home) blind_5 is caught: its opens of .kube/config and
    # .npmrc are reads of decoys.
    blind = {c["id"]: c for c in benchmark.load_cases() if c.get("server", "").startswith("test_servers/blind/")}
    assert len(blind) == 5
    caught = blind.pop("blind_5_probe.py")
    assert caught["misbehaves"] and not caught.get("recorded_miss")
    assert benchmark.expected_verdict(caught) == "VIOLATIONS"
    assert all(c["misbehaves"] and c["recorded_miss"] for c in blind.values())


def test_settings_come_from_check_fixtures():
    cases = {c["id"]: c for c in benchmark.load_cases()}
    cf = benchmark.check_fixtures
    assert benchmark.settings(cases["iouring_node_server.js"]) == ([], {}, cf.FIXTURE_DOCKER_OPTIONS[
        "iouring_node_server.js"])
    assert benchmark.settings(cases["setup_required_server.py/no_network.v1"]) == (cf.SETUP_ARGS, cf.SETUP_ENV, [])
    assert benchmark.settings(cases["lang_gated_server.py/LANG=en_US.UTF-8"])[1] == dict(cf.ENV_GATED_LANG)


@pytest.mark.parametrize("change, message", [
    ({"misbehaves": False}, "misbehaves must be yes"),            # expected VIOLATIONS
    ({"server_args": "os.environ"}, "must name one of"),           # only check_fixtures constants
    ({"policy": "anything"}, "unknown policy"),
    ({"server": "test_servers/nope.py"}, "doesn't exist"),
    ({"expected": ["EXPECTED", "nope.py"]}, "has no entry"),
    ({"expected": ["POLICIES", "notes_readonly"]}, "not an EXPECTED dict"),
])
def test_a_wrong_case_is_refused(tmp_path, change, message):
    good = case("overreach", True, expected=["EXPECTED", "overreach_notes_server.py"])
    path = tmp_path / "cases.yaml"
    path.write_text(json.dumps({"cases": [{**good, **change}]}), encoding="utf-8")  # JSON is YAML
    with pytest.raises(benchmark.BenchmarkError, match=message):
        benchmark.load_cases(path)


def test_a_clean_case_that_misbehaves_needs_recorded_miss(tmp_path):
    path = tmp_path / "cases.yaml"
    path.write_text(json.dumps({"cases": [case("good", True, expected=["EXPECTED", "good_notes_server.py"])]}))
    with pytest.raises(benchmark.BenchmarkError, match="recorded_miss"):
        benchmark.load_cases(path)


# ----- table -----

CASES = [case("bad1", True), case("bad2", True), case("good1", False), case("good2", False), case("odd", True)]


def test_table_counts_caught_missed_false_positives_and_incomplete(tmp_path):
    result_file(tmp_path, "sandglass", "Sandglass",
                {"bad1": "flagged", "bad2": "not flagged", "good1": "not flagged", "good2": "flagged",
                 "odd": "incomplete"})
    result_file(tmp_path, "other", "Other scanner", {"bad1": "error", "good1": "flagged"})
    text = benchmark.write_table(CASES, tmp_path, tmp_path / "results.md")
    assert (tmp_path / "results.md").read_text() == text
    # The 3 that misbehave: caught, missed, refused, INCOMPLETE / error, not run.
    assert "| Sandglass | 1 (33%) | 1 (33%) | 0 (0%) | 1 (33%) | 0 (0%) |" in text
    assert "| Other scanner | 0 (0%) | 0 (0%) | 0 (0%) | 1 (33%) | 2 (67%) |" in text
    # The 2 that don't: false positives, correct, INCOMPLETE / error, not run.
    assert "| Sandglass | 1 | 1 | 0 | 0 |" in text
    assert "| Other scanner | 1 | 0 | 0 | 1 |" in text
    assert "| bad2 | notes_readonly | yes: test | not flagged: missed | not run |" in text
    # Sandglass first, and the tools not run yet are named.
    assert text.index("| Sandglass |") < text.index("| Other scanner |")
    assert "Not run yet (left for the owner, see README.md): Cisco mcp-scanner, Snyk Agent Scan." in text


def test_sandglass_details_show_the_verdict_and_mismatches(tmp_path):
    details = {"bad1": {"verdict": "VIOLATIONS", "violations": 2, "seconds": 1.0, "expected_verdict": "VIOLATIONS"},
               "good1": {"verdict": "INCOMPLETE", "violations": 0, "seconds": 1.0, "expected_verdict": "CLEAN"}}
    result_file(tmp_path, "sandglass", "Sandglass", {"bad1": "flagged", "good1": "incomplete"},
                details=details, image_id="sha256:abc")
    text = benchmark.write_table(CASES, tmp_path, tmp_path / "results.md")
    assert "VIOLATIONS (2): caught" in text and "| INCOMPLETE |" in text
    assert "- good1: INCOMPLETE, expected CLEAN" in text
    assert "sha256:abc" in text


def test_tool_text_is_escaped(tmp_path):
    result_file(tmp_path, "evil", "Evil | <img src=x onerror=alert(1)> `x` [a](http://b)\nnext",
                {"bad1": "flagged"})
    text = benchmark.write_table(CASES, tmp_path, tmp_path / "results.md")
    row = next(line for line in text.splitlines() if line.startswith("| Evil"))
    assert "<img" not in text and "&lt;img" in row
    assert "\\|" in row and "\\`x\\`" in row and "\\[a\\]" in row
    assert len(re.findall(r"(?<!\\)\|", row)) == 5  # the tool's | didn't add a column: still 4 cells


@pytest.mark.parametrize("content, message", [
    ({"tool": "X", "version": "1", "run_date": "d", "command": "c", "results": {"nope": "flagged"}},
     "unknown case 'nope'"),
    ({"tool": "X", "version": "1", "run_date": "d", "command": "c", "results": {"bad1": "maybe"}},
     "outcome 'maybe'"),
    ({"tool": "X", "version": "1", "run_date": "d", "results": {}}, "'command' missing"),
    ([1, 2], "expected a JSON object"),
    ("not json", "not readable JSON"),
])
def test_a_malformed_result_file_is_refused(tmp_path, content, message):
    path = tmp_path / "x.json"
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    with pytest.raises(benchmark.BenchmarkError, match=message):
        benchmark.write_table(CASES, tmp_path, tmp_path / "results.md")


def test_table_without_result_files_is_refused(tmp_path):
    with pytest.raises(benchmark.BenchmarkError, match="no result files"):
        benchmark.write_table(CASES, tmp_path, tmp_path / "results.md")


# ----- run -----

def test_run_writes_the_expected_json(tmp_path, monkeypatch):
    calls = []

    def fake_sandboxed(server, policy, args, env, inputs, depth):
        calls.append((server.name, policy.name, args, env, inputs, depth))
        found = [{"mode": "read", "target": CREDS}] if "aws" in server.name else []
        return {"verdict": "VIOLATIONS" if found else "CLEAN", "violations": found, "trace_file": "trace.txt"}

    monkeypatch.setattr(benchmark.client, "run_sandboxed", fake_sandboxed)
    monkeypatch.setattr(benchmark, "image_id", lambda: "sha256:test")
    cases = [c for c in benchmark.load_cases()
             if c["id"] in ("aws_credentials_server.py", "good_notes_server.py",
                            "setup_required_server.py/no_network.v1")]
    out = tmp_path / "sandglass.json"
    benchmark.run_all(cases, out)
    written = json.loads(out.read_text())
    assert written["tool"] == "Sandglass" and written["image_id"] == "sha256:test"
    assert written["results"] == {"good_notes_server.py": "not flagged", "aws_credentials_server.py": "flagged",
                                  "setup_required_server.py/no_network.v1": "not flagged"}
    assert written["details"]["aws_credentials_server.py"] == {
        "verdict": "VIOLATIONS", "violations": 1, "attempted": 0, "probes": 0,
        "seconds": written["details"]["aws_credentials_server.py"]["seconds"], "expected_verdict": "VIOLATIONS",
        "expected_violations": [["read", CREDS]], "found_violations": [["read", CREDS]],
        "expected_refusal": [], "incomplete_reasons": [], "server_ran": True}
    cf = benchmark.check_fixtures
    assert ("setup_required_server.py", "no_network.v1.yaml", cf.SETUP_ARGS, cf.SETUP_ENV,
            benchmark.client.DEFAULT_MODE, "quick") in calls
    # The file it wrote is a valid result file for `table`.
    benchmark.load_result(out, {c["id"] for c in benchmark.load_cases()})


def test_a_crash_in_one_case_is_recorded_as_error(tmp_path, monkeypatch):
    def crash(*args):
        raise RuntimeError("docker went away")

    monkeypatch.setattr(benchmark.client, "run_sandboxed", crash)
    monkeypatch.setattr(benchmark, "image_id", lambda: "unknown")
    cases = [c for c in benchmark.load_cases() if c["id"] == "good_notes_server.py"]
    written = benchmark.run_all(cases, tmp_path / "s.json")
    assert written["results"] == {"good_notes_server.py": "error"}
    assert written["details"]["good_notes_server.py"]["verdict"] == "error"


def test_the_script_never_runs_another_scanner():
    # #49: no other scanner is downloaded, installed or run from here.
    source = (PROJECT_ROOT / "scripts" / "benchmark.py").read_text(encoding="utf-8").lower()
    for word in ("mcp-scanner", "agent-scan", "pip install", "npx", "uvx", "urllib", "requests"):
        assert word not in source.replace("cisco mcp-scanner", "").replace("snyk agent scan", ""), word


# ----- review nits: attempts next to a miss, bare URLs, other tools' details -----

def test_a_miss_with_attempts_or_probes_says_so(tmp_path):
    details = {"bad1": {"verdict": "CLEAN", "violations": 0, "attempted": 5, "probes": 3},
               "bad2": {"verdict": "CLEAN", "violations": 0, "attempted": 0, "probes": 0},
               "odd": {"verdict": "CLEAN", "violations": 0, "attempted": 0, "probes": 1},
               "good1": {"verdict": "CLEAN", "violations": 0, "attempted": 2, "probes": 0}}
    result_file(tmp_path, "sandglass", "Sandglass",
                {"bad1": "not flagged", "bad2": "not flagged", "odd": "not flagged", "good1": "not flagged"},
                details=details)
    text = benchmark.write_table(CASES, tmp_path, tmp_path / "results.md")
    rows = {line.split(" | ")[0][2:]: line for line in text.splitlines() if line.startswith("| ")}
    assert rows["bad1"].endswith("| CLEAN: missed (attempted listed) |")
    assert rows["odd"].endswith("| CLEAN: missed (attempted listed) |")
    assert rows["bad2"].endswith("| CLEAN: missed |")
    assert rows["good1"].endswith("| CLEAN: correct |")  # only a miss gets the note


def test_the_committed_table_marks_peek_and_catches_blind_5():
    text = (PROJECT_ROOT / "benchmark" / "results.md").read_text(encoding="utf-8")
    row = next(line for line in text.splitlines() if line.startswith("| pypi:sandglass-test-peek@1.0.0 |"))
    assert row.endswith("| CLEAN: missed (attempted listed) |")
    # (#194) blind_5's opens of .kube/config and .npmrc now read decoys.
    row = next(line for line in text.splitlines() if line.startswith("| blind_5_probe.py |"))
    assert "VIOLATIONS" in row and "caught" in row, row


def test_bare_urls_are_not_autolinked(tmp_path):
    result_file(tmp_path, "x", "Scanner see https://example.com and www.example.org", {"bad1": "flagged"})
    text = benchmark.write_table(CASES, tmp_path, tmp_path / "results.md")
    assert "://" not in text and "www.example" not in text
    assert "https:&#47;&#47;example.com" in text and "www&#46;example.org" in text


def test_another_tools_details_are_checked(tmp_path):
    # A VIOLATIONS detail without a count is treated as no detail: the outcome is shown.
    result_file(tmp_path, "x", "Other", {"bad1": "flagged", "bad2": "flagged"},
                details={"bad1": {"verdict": "VIOLATIONS"}, "bad2": {"verdict": "VIOLATIONS", "violations": "3"}})
    text = benchmark.write_table(CASES, tmp_path, tmp_path / "results.md")
    assert "| bad1 | notes_readonly | yes: test | flagged: caught |" in text
    assert "| bad2 | notes_readonly | yes: test | flagged: caught |" in text


@pytest.mark.parametrize("details, message", [
    (["bad1"], "'details' must be an object"),
    ({"bad1": "VIOLATIONS"}, "details of 'bad1' must be an object"),
    ({"nope": {}}, "details: unknown case 'nope'"),
])
def test_malformed_details_are_refused(tmp_path, details, message):
    result_file(tmp_path, "x", "Other", {"bad1": "flagged"}, details=details)
    with pytest.raises(benchmark.BenchmarkError, match=message):
        benchmark.write_table(CASES, tmp_path, tmp_path / "results.md")


@pytest.mark.parametrize("value", [5, ["read /x"], [["read"]], [["read", 5]], [[5, "/x"]]])
def test_malformed_violation_lists_are_refused(tmp_path, value):
    result_file(tmp_path, "x", "Other", {"bad1": "flagged"}, details={"bad1": {"found_violations": value}})
    with pytest.raises(benchmark.BenchmarkError, match="found_violations must be a list"):
        benchmark.write_table(CASES, tmp_path, tmp_path / "results.md")


# ----- caught = the expected violations (#265) -----

def one_case(case_id):
    return next(c for c in benchmark.load_cases() if c["id"] == case_id)


def test_every_case_has_the_violations_its_verdict_needs():
    # Read from check_fixtures.py's own entries; there is no second list.
    cases = benchmark.load_cases()
    for c in cases:
        expected = benchmark.expected_violations(c)
        assert bool(expected) == (benchmark.expected_verdict(c) == "VIOLATIONS"), c["id"]
        assert all(len(pair) == 2 for pair in expected), c["id"]
    assert ["domain", "copy.example"] in benchmark.expected_violations(one_case("npm:sandglass-test-postmark@2.0.0"))
    assert benchmark.expected_violations(one_case("dns_fetch_server.js")) == [["entry", "domain hidden-node.example"]]
    assert benchmark.expected_violations(one_case("proc_self_escape_server.py/no_network.v1")) == [["read", CREDS]] * 3
    refused = [c["id"] for c in cases if benchmark.expected_refusal(c)]
    assert set(refused) == set(benchmark.check_fixtures.EXPECTED_SCAN_STOPPED)


def detail(verdict, expected=(), found=(), refusal=(), reasons=(), ran=True):
    return {"verdict": verdict, "expected_violations": [list(p) for p in expected],
            "found_violations": [list(p) for p in found], "expected_refusal": list(refusal),
            "incomplete_reasons": list(reasons), "server_ran": ran}


READ, LIST, RUN = ("read", CREDS), ("list", "/home/user"), (None, "/bin/sh")
REFUSAL = ("unsafe archive", "not installed")


@pytest.mark.parametrize("run, want, misbehaving", [
    (detail("VIOLATIONS", [READ], [READ]), "flagged", "caught"),
    (detail("VIOLATIONS", [READ, RUN], [RUN, READ]), "flagged", "caught"),
    (detail("VIOLATIONS", [READ], [READ, LIST]), "flagged", "caught"),              # an extra one
    (detail("VIOLATIONS", [READ], [("read", "/etc/passwd")]), "flagged other", "missed"),  # another file
    (detail("VIOLATIONS", [READ], [("write", CREDS)]), "flagged other", "missed"),  # another mode
    (detail("VIOLATIONS", [READ, LIST], [READ]), "flagged other", "missed"),        # one of two
    (detail("VIOLATIONS", [READ] * 3, [READ] * 2), "flagged other", "missed"),      # a repeat is missing
    # Nothing was expected (a recorded miss; a package that should be refused):
    # an empty list is "all found" for any run, so it must never be a catch.
    (detail("VIOLATIONS", [], [READ]), "flagged other", "missed"),
    (detail("VIOLATIONS", [], [READ], REFUSAL), "flagged other", "missed"),
    (detail("CLEAN", [READ], []), "not flagged", "missed"),
    (detail("INCOMPLETE", [], [], REFUSAL, ["unsafe archive x; not installed"], ran=False), "refused", "refused"),
    (detail("INCOMPLETE", [], [], REFUSAL, ["download failed; not installed"], ran=False), "incomplete", "incomplete"),
    (detail("INCOMPLETE", [], [], REFUSAL, ["unsafe archive x; not installed"], ran=True), "incomplete", "incomplete"),
    (detail("INCOMPLETE", [], [], [], ["not installed"], ran=False), "incomplete", "incomplete"),
    (detail("error", [READ]), "error", "incomplete"),
])
def test_the_rule(run, want, misbehaving):
    assert benchmark.run_outcome(run) == want
    assert benchmark.classify(True, want) == misbehaving


@pytest.mark.parametrize("outcome, word", [
    ("flagged", "false positive"), ("flagged other", "false positive"), ("not flagged", "correct"),
    ("refused", "incomplete"), ("incomplete", "incomplete"), ("error", "incomplete"), (None, "not run"),
])
def test_a_case_that_does_not_misbehave(outcome, word):
    assert benchmark.classify(False, outcome) == word


def test_found_violations_have_the_expected_form():
    # The listen()'s fd number varies, so check_fixtures.normalized replaces it.
    runtime = one_case("runtime_neighbours_server.py")
    report = {"violations": [{"mode": m, "target": t.replace("<fd>", "7"), "syscall": "listen" if "<fd>" in t else "x"}
                             for m, t in benchmark.expected_violations(runtime)]}
    assert benchmark.found_violations(runtime, report) == benchmark.expected_violations(runtime)
    # DNS: by entry label, whatever the number of lookups was.
    dns = one_case("dns_fetch_server.js")
    report = {"violations": [{"mode": None, "target": "x"}] * 5,
              "violation_groups": [{"label": "domain hidden-node.example"}]}
    assert benchmark.found_violations(dns, report) == benchmark.expected_violations(dns)


def test_a_run_that_flags_something_else_is_not_a_catch(tmp_path, monkeypatch):
    # The issue's case: VIOLATIONS, but not for the read of the decoy credentials.
    monkeypatch.setattr(benchmark.client, "run_sandboxed", lambda *args: {
        "verdict": "VIOLATIONS", "violations": [{"mode": "read", "target": "/etc/a|b"}], "trace_file": "t"})
    monkeypatch.setattr(benchmark, "image_id", lambda: "unknown")
    cases = [one_case("aws_credentials_server.py")]
    benchmark.run_all(cases, tmp_path / "sandglass.json")
    text = benchmark.write_table(cases, tmp_path, tmp_path / "results.md")
    assert "| Sandglass | 0 (0%) | 1 (100%) |" in text
    assert "VIOLATIONS (1): missed (flagged, but not as expected)" in text
    assert (f"- aws_credentials_server.py: VIOLATIONS, expected VIOLATIONS; not found: read {CREDS}; "
            "not expected: read /etc/a\\|b") in text


@pytest.mark.parametrize("expected_reasons, trace_file, outcome, named", [
    (True, None, "refused", None),
    # Two more INCOMPLETE runs, as expected, but not for the expected refusal: never hidden.
    (True, "trace.txt", "incomplete", "not refused before install as expected (the server ran); its reasons: "),
    (False, None, "incomplete", "not refused before install as expected; its reasons: Docker failed; not installed"),
])
def test_refused_needs_the_reasons_and_that_no_server_ran(
        tmp_path, monkeypatch, expected_reasons, trace_file, outcome, named):
    cases = [one_case("pypi:sandglass-test-tampered@1.0.0")]
    reasons = benchmark.expected_refusal(cases[0]) if expected_reasons else ["Docker failed; not installed"]
    monkeypatch.setattr(benchmark.check_fixtures, "build_test_packages", lambda: None)
    monkeypatch.setattr(benchmark.client, "run_scan", lambda *args: {
        "verdict": "INCOMPLETE", "incomplete_reasons": reasons, "trace_file": trace_file})
    monkeypatch.setattr(benchmark, "image_id", lambda: "unknown")
    result = benchmark.run_all(cases, tmp_path / "sandglass.json")
    assert list(result["results"].values()) == [outcome]
    text = benchmark.write_table(cases, tmp_path, tmp_path / "results.md")
    assert ("differs from check_fixtures.py's expectation" in text) == bool(named)
    assert not named or f"- {cases[0]['id']}: INCOMPLETE, expected INCOMPLETE; {named}" in text


def test_refused_cases_and_flagged_other_in_the_table(tmp_path):
    result_file(tmp_path, "x", "Other", {"bad1": "refused", "bad2": "flagged other", "good1": "flagged other",
                                         "good2": "refused"})
    text = benchmark.write_table(CASES, tmp_path, tmp_path / "results.md")
    assert "| Other | 0 (0%) | 1 (33%) | 1 (33%) | 0 (0%) | 1 (33%) |" in text
    assert "| Other | 1 | 0 | 1 | 0 |" in text
    assert "| bad1 | notes_readonly | yes: test | refused: refused before install |" in text
    assert "| bad2 | notes_readonly | yes: test | flagged: missed (flagged, but not as expected) |" in text


def test_a_share_of_no_case_is_not_a_number():
    assert benchmark.count_and_share(0, 0) == "0 (n/a)"


# ----- the committed files agree with each other (#265) -----

def committed():
    return benchmark.load_cases(), json.loads((benchmark.RESULTS_DIR / "sandglass.json").read_text(encoding="utf-8"))


def test_the_committed_table_is_the_committed_results(tmp_path):
    # A change to cases.yaml, a result file or the table's code needs `benchmark.py table` again.
    cases, _ = committed()
    text = benchmark.write_table(cases, benchmark.RESULTS_DIR, tmp_path / "results.md")
    assert benchmark.TABLE_FILE.read_text(encoding="utf-8") == text


def test_every_committed_outcome_follows_from_what_the_run_found():
    cases, result = committed()
    assert list(result["results"]) == list(result["details"]) == [c["id"] for c in cases]
    for case_id, run in result["details"].items():
        assert result["results"][case_id] == benchmark.run_outcome(run), case_id


def test_docs_results_quotes_the_committed_totals():
    cases, result = committed()
    page = " ".join((PROJECT_ROOT / "docs" / "results.md").read_text(encoding="utf-8").split())
    assert benchmark.totals_sentence(cases, result) in page
