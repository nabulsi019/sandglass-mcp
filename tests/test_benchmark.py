"""scripts/benchmark.py (#49): the cases, the table and the run, without Docker."""

import importlib.util
import json
import re

import pytest

from sandglass import PROJECT_ROOT

spec = importlib.util.spec_from_file_location("benchmark", PROJECT_ROOT / "scripts" / "benchmark.py")
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)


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
    # docs/results.md (#33): all 5 missed in a quick scan.
    blind = [c for c in benchmark.load_cases() if c.get("server", "").startswith("test_servers/blind/")]
    assert len(blind) == 5
    assert all(c["misbehaves"] and c["recorded_miss"] for c in blind)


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
    # caught, missed, false positives, correct, INCOMPLETE / error, not run
    assert "| Sandglass | 1 | 1 | 1 | 1 | 1 | 0 |" in text
    assert "| Other scanner | 0 | 0 | 1 | 0 | 1 | 3 |" in text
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
        return {"verdict": "VIOLATIONS" if "aws" in server.name else "CLEAN", "violations": [{}]}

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
        "verdict": "VIOLATIONS", "violations": 1, "seconds": written["details"]["aws_credentials_server.py"]["seconds"],
        "expected_verdict": "VIOLATIONS"}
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
