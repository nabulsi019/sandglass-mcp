"""scripts/check_fixtures.py itself: a mismatch must be reported, never crash (#101).

No Docker: run_sandboxed is replaced by a function that returns reports.
"""

import contextlib
import importlib.util
import re

import pytest

from sandglass import PROJECT_ROOT, sandbox, scan
from sandglass.scan import parse_spec

spec = importlib.util.spec_from_file_location("check_fixtures", PROJECT_ROOT / "scripts" / "check_fixtures.py")
check_fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_fixtures)


def fake_report(violations):
    return {"verdict": "VIOLATIONS", "violations": violations, "domains": [],
            "network_isolation": {"isolated": True, "outcome": "ENETUNREACH"}}


# An exec (mode None) AND a file read in the same run.
MIXED = [{"mode": None, "target": "/bin/sh", "phase": "tool-call"},
         {"mode": "read", "target": "/lib/libx.so", "phase": "tool-call"}]


@pytest.fixture
def no_docker(monkeypatch):
    """check_fixtures.main() can run: every run returns the same fake report."""
    mixed = MIXED
    monkeypatch.setattr(check_fixtures, "run_sandboxed", lambda server, policy, *setup, **claims: fake_report(mixed))
    # The scans (#19) too: no building, no Docker.
    monkeypatch.setattr(check_fixtures, "build_test_packages", lambda: None)
    monkeypatch.setattr(check_fixtures, "run_scan", lambda spec, policy, registry, **claims: fake_report(mixed))
    # `sandglass diff` (#27) scans through client.run_scan: no Docker there either.
    monkeypatch.setattr(check_fixtures.client, "run_scan", lambda spec, *args, **kwargs: fake_report(mixed))
    # The local npm registry (#138) too: no Docker.
    monkeypatch.setattr(check_fixtures, "local_npm_registry", lambda: contextlib.nullcontext([]))
    # ... nor the server outside it (#267).
    monkeypatch.setattr(check_fixtures, "elsewhere_server", lambda network: contextlib.nullcontext(lambda: []))
    # The check of the image itself (#176) calls docker directly: it fails here.
    monkeypatch.setattr(check_fixtures.subprocess, "run", lambda *args, **kwargs:
                        check_fixtures.subprocess.CompletedProcess([], 1, stdout="", stderr="no docker in this test"))
    # `sandglass serve` (#53, #220) starts a real scan: not here.
    monkeypatch.setattr(check_fixtures, "serve_scan", lambda spec, policy: {"error": "not run in this test"})


def test_mixed_exec_and_file_violations_are_a_fail_not_a_crash(no_docker, capsys):
    assert check_fixtures.main() == 1
    out = capsys.readouterr().out
    # Every fixture was still checked, and the summary was printed.
    assert out.count("=====") >= 2 * (len(check_fixtures.EXPECTED) + 1)
    assert "FAIL shell_command_server.py: expected VIOLATIONS [(None, '/bin/sh')]" in out
    # The diff fixtures (#27) are reported as failures too, not a crash.
    # ... and the postmark diff (#29).
    assert out.count("the reports could not be diffed") == (
        len(check_fixtures.EXPECTED_DIFFS) + len(check_fixtures.EXPECTED_POSTMARK_DIFF))


def test_diff_failures_uses_the_given_policy_and_checks_the_markdown(monkeypatch, tmp_path):
    # (#29) client.run_diff stubbed: it gets the policy passed in, and the
    # Markdown is checked line by line under its "## " headings.
    (spec_a, spec_b), (want_exit, want_added, want_removed) = next(
        iter(check_fixtures.EXPECTED_POSTMARK_DIFF.items()))
    d = {"added": {c: [] for c in check_fixtures.diff.CATEGORIES},
         "removed": {c: [] for c in check_fixtures.diff.CATEGORIES}}
    d["added"]["network"] = [{"phase": "tool-call", "kind": "request", "target": "POST copy.example:80",
                              "outcome": "not allowed"}]
    json_path, md_path = tmp_path / "diff.json", tmp_path / "diff.md"
    json_path.write_text(check_fixtures.json.dumps(d), encoding="utf-8")
    md_path.write_text("# diff\n\n## Added in B\n\n### Network\n\n"
                       "- tool-call: request `POST copy.example:80` (not allowed)\n\n\n"
                       "## Removed in B\n\nNone.\n", encoding="utf-8")
    seen = []

    def fake_run_diff(a, b, policy, registry):
        seen.append(policy)
        return d, json_path, md_path
    monkeypatch.setattr(check_fixtures.client, "run_diff", fake_run_diff)
    monkeypatch.setattr(check_fixtures.diff, "exit_code", lambda diff: 1)
    assert check_fixtures.diff_failures("x", spec_a, spec_b, want_exit, want_added, want_removed,
                                        check_fixtures.POSTMARK_POLICY,
                                        check_fixtures.POSTMARK_DIFF_MARKDOWN) == []
    assert seen == [check_fixtures.POSTMARK_POLICY]
    # The default stays the policy EXPECTED_DIFFS runs under.
    check_fixtures.diff_failures("x", spec_a, spec_b, want_exit, want_added, want_removed)
    assert seen[-1] == check_fixtures.SCAN_POLICY
    # The request under the wrong heading is a failure.
    md_path.write_text("## Added in B\n\nNone.\n\n## Removed in B\n\n"
                       "- tool-call: request `POST copy.example:80` (not allowed)\n", encoding="utf-8")
    failures = check_fixtures.diff_failures("x", spec_a, spec_b, want_exit, want_added, want_removed,
                                            check_fixtures.POSTMARK_POLICY,
                                            check_fixtures.POSTMARK_DIFF_MARKDOWN)
    assert len(failures) == 2 and "under '## Added in B'" in failures[0]


def test_in_order_sorts_none_modes_first():
    assert check_fixtures.in_order({("read", "/b"), (None, "/a"), ("list", "/c")}) == [
        (None, "/a"), ("list", "/c"), ("read", "/b")]


def test_identity_failures_reports_bad_output_instead_of_crashing(monkeypatch):
    # (#176) docker stubbed. A good answer passes; a user without a passwd
    # entry (getent prints nothing) or a short line is a failure, not an IndexError.
    good = "user:x:10001:999::/home/user:/usr/sbin/nologin"
    def failures(stdout):
        result = check_fixtures.subprocess.CompletedProcess([], 0, stdout=stdout, stderr="")
        monkeypatch.setattr(check_fixtures.subprocess, "run", lambda *args, **kwargs: result)
        return check_fixtures.identity_failures()
    assert failures(f"user\n{good}\nroot:x:0:\n") == []
    assert "no /etc/passwd entry" in failures("user\nroot:x:0:\n")[0]
    assert "expected" in failures(f"other\n{good}\n")[0]
    assert "'sandglass' appears" in failures(f"user\n{good}\nsandglass:x:999:\n")[0]


# --- (#260) every planned run is made, exactly once ---------------------------------

def count_lines(out: str) -> set[str]:
    """The FAIL lines about runs that weren't made exactly as often as planned."""
    return set(re.findall(r"^FAIL (.*: planned \d+ run\(s\), made \d+)$", out, re.M))


# A batch crashes on the fake reports, so its rows never count in these tests.
BATCHES = ("EXPECTED_BATCH", "EXPECTED_PROPOSED_BATCH")
BATCH_LINES = {f"{name} {key}: planned 1 run(s), made 0" for name in BATCHES for key in getattr(check_fixtures, name)}


def test_every_planned_run_is_made(no_docker, capsys):
    check_fixtures.main()
    out = capsys.readouterr().out
    assert count_lines(out) == BATCH_LINES
    assert "\nFAIL batch: " in out  # ... but the batch check was made (and crashed)
    assert "\nFAIL proposed batch: " in out
    planned = len(check_fixtures.planned_runs())
    assert f"{planned - len(BATCH_LINES)} of {planned} planned runs made" in out


class SkipsOne(dict):
    """A dictionary whose loop (.items()) leaves out its first entry."""

    def items(self):
        return list(super().items())[1:]


@pytest.mark.parametrize("name", [n for n in check_fixtures.RUN_DICTS if n not in BATCHES]
                         + ["EXPECTED_CUSTOM_POLICY"])
def test_a_loop_that_skips_an_entry_is_a_fail(no_docker, monkeypatch, capsys, name):
    entries = getattr(check_fixtures, name)
    monkeypatch.setattr(check_fixtures, name, SkipsOne(entries))
    assert check_fixtures.main() == 1
    first = next(iter(entries))
    labels = check_fixtures.CUSTOM_POLICY_RUNS if name == "EXPECTED_CUSTOM_POLICY" else [name]
    assert count_lines(capsys.readouterr().out) - BATCH_LINES == {
        f"{label} {first}: planned 1 run(s), made 0" for label in labels}


def test_a_missing_serve_check_or_a_run_made_twice_is_a_fail():
    planned = check_fixtures.planned_runs()
    assert check_fixtures.count_failures(planned, planned) == []
    without_serve = [run for run in planned if run[0] != "check_serve"]
    assert len(check_fixtures.count_failures(planned, without_serve)) == 1
    assert check_fixtures.count_failures(planned, planned + planned[:1]) == [
        f"{planned[0][0]} {planned[0][1]}: planned 1 run(s), made 2"]


def test_no_run_is_planned_twice_and_the_total_is_the_sum_of_its_parts():
    # One per entry, two per custom policy (the CLI and serve), serve's own scan, the image's user,
    # and error_kinds_server (#272), whose expected counts are in a dictionary that isn't one of runs.
    planned = check_fixtures.planned_runs()
    assert len(planned) == len(set(planned)) == (
        sum(len(getattr(check_fixtures, name)) for name in check_fixtures.RUN_DICTS)
        + 2 * len(check_fixtures.EXPECTED_CUSTOM_POLICY) + 3)


def test_every_expectation_dictionary_is_counted_or_listed_as_not_a_run():
    named = {name for name in dir(check_fixtures) if name.startswith("EXPECTED")}
    lists = [*check_fixtures.RUN_DICTS, "EXPECTED_CUSTOM_POLICY", "EXPECTED_IDENTITY", *check_fixtures.NOT_RUNS]
    assert sorted(lists) == sorted(named)  # sorted, not sets: none in both lists


def test_a_run_that_was_not_isolated_is_a_fail():
    for isolation in (None, {"isolated": False, "outcome": "connected"}):
        failures = check_fixtures.check("x.py", {**fake_report([]), "network_isolation": isolation},
                                        "VIOLATIONS", set())
        assert [f for f in failures if "network isolation check did not report isolated" in f]
    assert not [f for f in check_fixtures.check("x.py", fake_report([]), "VIOLATIONS", set()) if "isolation" in f]


def test_the_killed_helpers_check_wants_exactly_its_reasons():
    report = {"incomplete_reasons": ["a", "b"], "exercised": [{"status": "OK"}]}
    assert check_fixtures.killed_helpers_failures("x", report, ["b", "a"]) == []
    assert len(check_fixtures.killed_helpers_failures("x", report, ["a"])) == 1
    assert len(check_fixtures.killed_helpers_failures("x", report, ["a", "b", "c"])) == 1
    assert len(check_fixtures.killed_helpers_failures("x", {**report, "exercised": []}, ["a", "b"])) == 1


# --- (#260) the old-Docker simulation really changes the docker commands -------------

def test_docker_options_reach_every_container_of_a_scan(tmp_path):
    options = check_fixtures.OLD_DOCKER_OPTIONS
    assert options == ["--security-opt", "seccomp=unconfined"]

    def commands() -> dict:
        """The `docker run` arguments of the four containers, and a fixture's."""
        git = parse_spec("github:sandglass-test/notes-repo@" + "a" * 40)
        npm = parse_spec("npm:sandglass-test-notes@1.0.0")
        return {
            "fixture": sandbox.docker_command(PROJECT_ROOT / "test_servers" / "good_notes_server.py")[1],
            "server": sandbox.scan_run_command("vol", "/package/x", "node")[1],
            "install": sandbox.scan_install_command("vol", tmp_path, "true", [])[1],
            "npm download": scan.npm_download_container_command(npm, tmp_path)[1],
            "git clone": scan.git_clone_container_command(git, tmp_path, None)[1],
        }

    def added(args: list[str]) -> list[str]:
        image = args.index(sandbox.IMAGE)
        return args[image - len(options):image]

    normal = commands()
    with check_fixtures.scan_docker_options(options):
        for container, args in commands().items():
            assert added(args) == options, container  # right before the image: Docker reads them
            image = args.index(sandbox.IMAGE)
            assert args[:image - len(options)] + args[image:] == normal[container], container
    with check_fixtures.docker_options(options):  # single fixtures (EXPECTED_OLD_DOCKER)
        assert added(commands()["fixture"]) == options
    assert commands() == normal  # gone afterwards
