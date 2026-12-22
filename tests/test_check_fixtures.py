"""scripts/check_fixtures.py itself: a mismatch must be reported, never crash (#101).

No Docker: run_sandboxed is replaced by a function that returns reports.
"""

import contextlib
import importlib.util

from sandglass import PROJECT_ROOT

spec = importlib.util.spec_from_file_location("check_fixtures", PROJECT_ROOT / "scripts" / "check_fixtures.py")
check_fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_fixtures)


def fake_report(violations):
    return {"verdict": "VIOLATIONS", "violations": violations, "domains": [],
            "network_isolation": {"isolated": True, "outcome": "ENETUNREACH"}}


def test_mixed_exec_and_file_violations_are_a_fail_not_a_crash(monkeypatch, capsys):
    # A regression: an exec (mode None) AND a file read in the same run.
    mixed = [{"mode": None, "target": "/bin/sh", "phase": "tool-call"},
             {"mode": "read", "target": "/lib/libx.so", "phase": "tool-call"}]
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
    # `sandglass serve` (#53) starts a real scan: not here.
    monkeypatch.setattr(check_fixtures, "check_serve", lambda: [])
    # ... nor the custom policy's run through serve (#220).
    monkeypatch.setattr(check_fixtures, "serve_scan", lambda spec, policy: {"error": "not run in this test"})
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
