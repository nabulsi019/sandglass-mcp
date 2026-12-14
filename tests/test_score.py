"""The finding score (#209): entries x weight, worked out again from the JSON.

No Docker: hand-built reports, and build_report on a hand-written trace.
"""

import copy
import json
from pathlib import Path

import pytest

from sandglass import html_report
from sandglass.compare import _markdown, build_report, score_line
from sandglass.score import FORMULA, VIOLATION_TYPES, WEIGHTS, finding_score
from tests.test_coverage_summary import session
from tests.test_html_report import SAFE, full_report
from tests.test_sandbox_pipeline import CREDENTIALS_READ, EXITED, LAUNCH, SHELL_EXEC, run, sandbox_policy


def v(syscall: str, target: str, mode: str | None, phase: str = "tool-call", **extra) -> dict:
    """One violation record, the fields the score reads."""
    return {"syscall": syscall, "target": target, "mode": mode, "phase": phase, **extra}


def hand_report(violations: list[dict], groups: list[tuple[str, list[int]]] | None = None,
                verdict: str = "VIOLATIONS", ran: int = 1, total: int = 1, **extra) -> dict:
    """A report with only the keys the score reads. `groups`: (label, event
    indexes) per violation group; by default one unlabelled group per event,
    as group_violations makes for files, programs and evasions."""
    if groups is None:
        groups = [("", [i]) for i in range(len(violations))]
    return {"verdict": verdict, "violations": violations,
            "violation_groups": [{"label": label, "phase": violations[events[0]]["phase"], "events": events}
                                 for label, events in groups],
            "coverage": {"totals": {"ran": ran, "total": total}}, **extra}


def test_one_entry_of_every_type_gives_the_sum_of_the_weights():
    violations = [
        v("openat", "/home/sandglass/.aws/credentials", "read"),
        v("openat", "/project/test_servers/decoy_home", "list"),
        v("openat", "/tmp/out.txt", "write"),
        v("execve", "/bin/sh", None),
        v("proxy request", "copy.example", "domain"),
        v("io_uring_setup", "io_uring", None),
    ]
    groups = [("", [0]), ("", [1]), ("", [2]), ("", [3]), ("domain copy.example", [4]), ("", [5])]
    score = finding_score(hand_report(violations, groups))
    # read 2 + list 2 + write 2 + execve 2 + domain 3 + evasion 4
    assert score["value"] == 15
    assert score["entries"] == {"file_read": 2, "file_write": 1, "exec": 1, "network": 1, "other": 1}
    assert list(score["entries"]) == list(VIOLATION_TYPES)
    assert (score["name"], score["formula"]) == ("finding score", FORMULA)


def test_a_group_of_five_events_is_one_entry():
    violations = [v("proxy request", "copy.example", "domain") for _ in range(5)]
    score = finding_score(hand_report(violations, [("domain copy.example", [0, 1, 2, 3, 4])]))
    assert score["value"] == WEIGHTS["network"] and score["entries"]["network"] == 1


def test_ten_reads_of_one_file_are_one_entry_but_another_phase_is_another():
    # group_violations gives every file event its own group; the score keys
    # them like #172 does: "read <path>" plus the phase.
    violations = [v("openat", "/etc/passwd", "read") for _ in range(10)]
    violations.append(v("openat", "/etc/passwd", "read", "install"))
    score = finding_score(hand_report(violations))
    assert score["entries"]["file_read"] == 2 and score["value"] == 4


def test_a_link_outside_the_allowed_reads_counts_as_a_read():
    link = v("symlink", "/home/sandglass/.aws/credentials", "write",
             reason="linked to a path outside allowed reads")
    assert finding_score(hand_report([link]))["entries"]["file_read"] == 1


def test_an_incomplete_report_is_not_scored_even_with_violations():
    score = finding_score(hand_report([v("execve", "/bin/sh", None)], verdict="INCOMPLETE"))
    assert score["value"] is None
    assert score["entries"]["exec"] == 1  # still shown: what was observed
    assert score_line({"score": score}) == "Finding score: none (INCOMPLETE scans are not scored)"


def test_stability_never_changes_the_score():
    # (round 2) no points for "unstable": a run-2-only entry is already in the violations.
    violations = [v("openat", "/home/sandglass/.aws/credentials", "read", run=2)]
    stable = finding_score(hand_report(violations, depth="deep", stability={"status": "stable"}))
    unstable = finding_score(hand_report(violations, depth="deep", stability={"status": "unstable"}))
    assert stable == unstable and stable["value"] == 2


def test_coverage_is_stored_next_to_the_value_never_added():
    score = finding_score(hand_report([], verdict="CLEAN", ran=0, total=3))
    assert (score["value"], score["tools_ran"], score["tools_total"]) == (0, 0, 3)
    line = score_line({"score": score})
    assert line.startswith("Finding score: 0 (0 violation entries; formula 1; covers only what ran: 0 of 3 tools;")


def test_the_input_is_never_changed():
    report = hand_report([v("openat", "/etc/passwd", "read"), v("execve", "/bin/sh", None)])
    before = copy.deepcopy(report)
    finding_score(report)
    assert report == before


def full(lines: list[str], s: dict) -> dict:
    """build_report on a hand-written trace (as test_coverage_summary does)."""
    return build_report("x", "t", sandbox_policy(), s, run(lines, session=s), Path("trace.txt"),
                        {}, {"name": "python312_slim", "file": "f", "multiarch": "m"})


def test_build_report_adds_the_score_and_it_recomputes_from_the_json():
    lines = [LAUNCH, f"10 10:00:00.000200 {CREDENTIALS_READ}", f"10 10:00:00.000300 {CREDENTIALS_READ}",
             f"10 10:00:00.000400 {SHELL_EXEC}", EXITED]
    report = full(lines, session("OK"))
    assert report["verdict"] == "VIOLATIONS", report["incomplete_reasons"]
    assert report["score"] == finding_score(json.loads(json.dumps(report)))
    # Two reads of the credentials are one entry; the shell is another.
    assert report["score"]["entries"]["file_read"] == 1 and report["score"]["entries"]["exec"] == 1
    assert report["score"]["value"] == 4
    assert list(report)[-1] == "score"  # added last, from the finished report


@pytest.mark.parametrize("verdict, want", [
    ("CLEAN", "Finding score: 0 (0 violation entries; formula 1; covers only what ran: 1 of 2 tools;"),
    ("VIOLATIONS", "Finding score: 9 (4 violation entries: file_read 3 × 2, network 1 × 3; formula 1;"
                   " covers only what ran: 1 of 2 tools;"),
    ("INCOMPLETE", "Finding score: none (INCOMPLETE scans are not scored)"),
])
def test_the_markdown_and_html_show_the_line(verdict, want):
    r = full_report("tok", verdict, "quick")
    line = score_line(r)
    assert line.startswith(want)
    assert f"- {line}" in _markdown(r).splitlines()
    assert html_report.e(line) in html_report.render(r)
    assert not SAFE.search(line)


def test_a_report_from_before_209_has_no_score_line():
    r = full_report("tok", "VIOLATIONS", "quick")
    del r["score"]
    assert score_line(r) is None
    assert "Finding score" not in _markdown(r) and "Finding score" not in html_report.render(r)
