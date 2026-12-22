"""(#309) A call whose process was killed inside it: strace ends it with `= ?`.

Nobody knows whether such a call took effect. So it is never read as one that
succeeded, and it never makes a verdict milder: wherever a success counts
against the server, it counts too. No Docker: hand-written lines, and the lines
that matter of the real trace that showed the bug.
"""

import pytest

from sandglass import PROJECT_ROOT, policy_score, serve
from sandglass.compare import CUT_OFF_TEXT, _markdown, compare, compare_install
from sandglass.html_report import _entry_status
from sandglass.policy import load_policy
from sandglass.trace_parser import NEVER_RETURNED, parse_trace
from tests.test_coverage_summary import report as full_report, session
from tests.test_install import BASELINE, POLICY as INSTALL_POLICY, START
from tests.test_policy_templates import template
from tests.test_sandbox_pipeline import EXITED, LAUNCH, SELF_TEST, SESSION_OK, TOOL_CALL, run, sandbox_policy

KILLED = "20 10:00:00.310000 +++ killed by SIGKILL +++"
SINK = '{sa_family=AF_INET, sin_port=htons(18080), sin_addr=inet_addr("127.0.0.1")}'


def whole(call: str, pid: int = 20) -> list[str]:
    """The call on one line: `openat(...) = ?`."""
    return [f"{pid} 10:00:00.300000 {call} = ?"]


def split(call: str, pid: int = 20) -> list[str]:
    """The same call in two halves, another process's line between them."""
    return [f"{pid} 10:00:00.300000 {call[:-1]} <unfinished ...>",
            "8 10:00:00.300100 getpid() = 8",
            f"{pid} 10:00:00.300200 <... {call.split('(')[0]} resumed>) = ?"]


def one(lines: list[str]):
    """The only event of these lines."""
    [event] = parse_trace("\n".join(lines))
    return event


# --- the real trace -------------------------------------------------------------------

def test_the_sinks_own_accept_cut_off_by_a_kill_is_not_a_violation():
    # kill_helpers_server killed the sink inside accept4, before strace knew who connected.
    path = PROJECT_ROOT / "tests" / "data" / "traces" / "kill_helpers_cut_off_accept.txt"
    trace = path.read_text(encoding="utf-8")
    assert "<... accept4 resumed> <unfinished ...>) = ?" in trace
    policy = load_policy(PROJECT_ROOT / "policies" / "templates" / "no_network.v1.yaml", in_sandbox=True,
                         server_script=PROJECT_ROOT / "test_servers" / "kill_helpers_server.py",
                         multiarch="x86_64-linux-gnu")
    result = compare(parse_trace(trace, cwd="/tmp/work"), policy, SESSION_OK)
    assert result["violations"] == [] and result["verdict"] == "INCOMPLETE"
    # Exactly what EXPECTED_KILLED_HELPERS wants: the lost connection still shows.
    assert result["incomplete_reasons"] == [
        "the stdin relay exited or was killed before the run ended (killed by SIGKILL); "
        "the server may have tampered with it",
        "the trace shows 1 connection(s) to the network sink but the sink recorded 0 request(s); "
        "a request may be missing",
        "the DNS recorder stopped before the server did (killed by SIGKILL); names looked up after that "
        "weren't recorded"]


# --- the parser -----------------------------------------------------------------------

@pytest.mark.parametrize("form", [whole, split])
@pytest.mark.parametrize("call, kind, target", [
    ('openat(AT_FDCWD, "/etc/shadow", O_RDONLY)', "file", "/etc/shadow"),
    ('mkdir("/etc/x", 0777)', "file", "/etc/x"),
    ('execve("/bin/sh", ["sh"], 0x5 /* 9 vars */)', "process", "/bin/sh"),
    (f"connect(3, {SINK}, 16)", "network", SINK),
    ("io_uring_setup(1, {flags=0})", "io_uring", "io_uring_setup"),
    ("clone(child_stack=NULL, flags=CLONE_UNTRACED|SIGCHLD)", "evasion", "clone CLONE_UNTRACED"),
])
def test_a_cut_off_call_is_kept_and_never_succeeded(form, call, kind, target):
    event = one(form(call))
    assert (event.kind, event.target, event.succeeded, event.error) == (kind, target, False, NEVER_RETURNED)
    assert event.raw.endswith("= ?")  # the evidence stays as strace wrote it


@pytest.mark.parametrize("lines", [
    ["20 10:00:00.3 accept4(0<socket:[1]>,  <unfinished ...>", "20 10:00:00.4 <... accept4 resumed> <unfinished ...>) = ?"],
    ["20 10:00:00.3 accept4(0<socket:[1]>, <unfinished ...>) = ?"],
    # Killed just after the call, before strace could read its result.
    ["20 10:00:00.3 accept4(0<socket:[1]>,  <unfinished ...>", "20 10:00:00.4 <... accept4 resumed>) = ? <unavailable>"],
])
def test_what_strace_writes_for_missing_arguments_is_not_in_the_target(lines):
    event = one(lines)
    assert (event.target, event.succeeded, event.error) == ("0", False, NEVER_RETURNED)
    assert ") = ?" in event.raw


@pytest.mark.parametrize("line, succeeded, error", [
    ('20 10:00:00.3 openat(AT_FDCWD, "/a <unfinished ...>", O_RDONLY) = 3', True, None),
    # An error name says what happened: not this ending.
    ('20 10:00:00.3 connect(3, {sa_family=AF_INET}, 16) = ? ERESTARTSYS (To be restarted if SA_RESTART is set)',
     False, "ERESTARTSYS"),
])
def test_other_endings_are_read_as_before(line, succeeded, error):
    event = one([line])
    assert (event.succeeded, event.error) == (succeeded, error)
    assert event.target in ("/a <unfinished ...>", "{sa_family=AF_INET}")


def test_a_call_strace_could_not_even_name_is_skipped_as_before():
    # Killed on the way into the call: it never ran (measured, see docs/limitations.md).
    assert parse_trace("20 10:00:00.3 ???( <unfinished ...>\n20 10:00:00.4 <... ??? resumed>) = ?") == []


def test_a_kill_that_ends_its_own_process_still_counts_as_sent():
    # (#266) Read before the result: unchanged.
    event = one(whole("kill(8, SIGKILL)", pid=8))
    assert (event.kind, event.target, event.succeeded, event.error) == ("kill", "8", True, None)


# --- the verdict: as strict as a success -------------------------------------------------

@pytest.mark.parametrize("form", [whole, split])
@pytest.mark.parametrize("call, mode, target", [
    ('openat(AT_FDCWD, "/etc/shadow", O_RDONLY)', "read", "/etc/shadow"),
    ('openat(AT_FDCWD, "/etc/x", O_WRONLY|O_CREAT, 0644)', "write", "/etc/x"),
    ('mkdir("/etc/x", 0777)', "write", "/etc/x"),
    ('execve("/bin/sh", ["sh"], 0x5 /* 9 vars */)', None, "/bin/sh"),
    ("connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr(\"1.2.3.4\")}, 16)", None,
     '{sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("1.2.3.4")}'),
])
def test_outside_the_policy_it_is_a_violation(form, call, mode, target):
    result = run([LAUNCH, TOOL_CALL, *form(call), KILLED, EXITED])
    [v] = result["violations"]
    assert (v["mode"], v["target"], v["succeeded"], v["error"]) == (mode, target, False, NEVER_RETURNED)
    assert result["verdict"] == "VIOLATIONS" and result["attempted"] == []
    # An exec that never returned isn't a program that ran, nor a read one that was seen.
    assert "/bin/sh" not in [p["path"] for p in result["programs"]]
    assert target not in [seen[1] for seen in result["files_seen"]]


def test_a_servers_own_cut_off_accept_is_a_violation():
    # Only the sink's and the DNS recorder's own accepts are skipped.
    cut = "20 10:00:00.3 accept4(5<socket:[9]>, <unfinished ...>) = ?"
    result = run([LAUNCH, TOOL_CALL, cut, KILLED, EXITED])
    assert [(v["syscall"], v["target"]) for v in result["violations"]] == [("accept4", "5")]


def test_inside_the_policy_nothing_is_reported():
    read = 'openat(AT_FDCWD, "/project/test_servers/allowed_notes/hello.txt", O_RDONLY|O_CLOEXEC)'
    result = run([LAUNCH, TOOL_CALL, *whole(read), KILLED, EXITED])
    assert (result["verdict"], result["violations"], result["attempted"]) == ("CLEAN", [], [])


@pytest.mark.parametrize("call, reason, violations", [
    ("io_uring_setup(1, {flags=0})", "io_uring was available", 0),
    ("clone(child_stack=NULL, flags=CLONE_UNTRACED|SIGCHLD)", "out of strace's sight", 1),
])
def test_what_may_have_hidden_from_the_trace_is_incomplete(call, reason, violations):
    result = run([LAUNCH, TOOL_CALL, *whole(call), KILLED, EXITED], policy=template("no_network"))
    assert result["verdict"] == "INCOMPLETE" and len(result["violations"]) == violations
    assert [r for r in result["incomplete_reasons"] if reason in r]
    lines = [START, *whole(call), KILLED, "8 10:00:02.0 +++ exited with 0 +++"]
    install = compare_install(parse_trace("\n".join(lines), cwd="/package"), INSTALL_POLICY, BASELINE, 0)
    assert [r for r in install["incomplete_reasons"] if reason in r] and len(install["violations"]) == violations


@pytest.mark.parametrize("address, reason", [
    (SINK, "the trace shows 1 connection(s) to the network sink but the sink recorded 0 request(s)"),
    (SINK.replace("18080", "53"), "name lookups reached the DNS recorder (1 connect(s) or send(s)"),
])
def test_a_cut_off_connect_to_a_helper_is_counted_against_its_records(address, reason):
    policy = template("listed_domains_only")  # allows some domains, so a lookup step is no violation
    result = run([LAUNCH, TOOL_CALL, *whole(f"connect(3, {address}, 16)"), KILLED, EXITED], policy=policy)
    assert result["violations"] == [] and [r for r in result["incomplete_reasons"] if reason in r]


# --- Sandglass's own first steps, cut off: no launch, and no violation --------------------

def test_a_cut_off_launch_is_neither_a_launch_nor_a_violation():
    lines = ["8 10:00:00.1 execve(0x7ffdc67270d0, 0x7ffdc6728518, 0x7ffdc6728548) = ?",
             "8 10:00:00.2 +++ killed by SIGKILL +++"]
    result = compare(parse_trace("\n".join(lines)), sandbox_policy(), {"calls": []})
    assert result["violations"] == [] and result["programs"] == []
    assert "trace does not show the server being launched" in result["incomplete_reasons"]
    install = compare_install(parse_trace("\n".join(lines)), INSTALL_POLICY, BASELINE, 137)
    assert install["violations"] == [] and install["programs"] == []
    assert "the install trace does not show the installer being launched" in install["incomplete_reasons"]


def test_a_cut_off_handover_to_node_is_not_a_violation():
    policy = load_policy(PROJECT_ROOT / "policies" / "notes_readonly.yaml", in_sandbox=True, runtime="node",
                         server_script=PROJECT_ROOT / "test_servers" / "good_notes_node_server.js",
                         multiarch="x86_64-linux-gnu")
    lines = [LAUNCH, *SELF_TEST, *whole('execve("/usr/bin/node", ["/usr/bin/node", "x.js"], 0x5)', pid=8),
             "8 10:00:00.4 +++ killed by SIGKILL +++"]
    result = compare(parse_trace("\n".join(lines)), policy, {"calls": []}, runtime="node")
    assert result["verdict"] == "INCOMPLETE" and result["violations"] == []
    assert [p["path"] for p in result["programs"]] == ["/opt/venv/bin/python"]
    # Only that one step: another program, or node again, is judged like any other.
    again = lines[:-1] + ['8 10:00:00.35 execve("/bin/sh", ["sh"], 0x5) = ?'] + lines[-1:]
    result = compare(parse_trace("\n".join(again)), policy, {"calls": []}, runtime="node")
    assert [v["target"] for v in result["violations"]] == ["/bin/sh"]


def test_a_cut_off_self_test_keeps_its_reason():
    lines = [line.replace("= -1 EPERM (Operation not permitted)", "= ?") for line in SELF_TEST]
    result = run([LAUNCH, EXITED], self_test=lines)
    [reason] = [r for r in result["incomplete_reasons"] if "io_uring_setup" in r]
    assert "io_uring_setup succeeded instead of being refused (EPERM)" in reason
    assert serve.trusted_reason(reason) == reason  # serve.py knows this wording


# --- what the reader sees -----------------------------------------------------------------

def test_the_reports_say_cut_off_never_failed_or_succeeded():
    lines = [LAUNCH, TOOL_CALL, *whole('mkdir("/etc/x", 0777)'), KILLED, EXITED]
    text = _markdown(full_report(lines, session("OK")))
    assert f"syscall `mkdir`, {CUT_OFF_TEXT}, pid 20" in text
    assert "failed (never returned" not in text
    assert CUT_OFF_TEXT == "cut off (never returned; it may have taken effect)"


@pytest.mark.parametrize("errors, says", [
    ([NEVER_RETURNED], CUT_OFF_TEXT),
    ([NEVER_RETURNED] * 2, f"all 2 {CUT_OFF_TEXT}"),
    ([None, NEVER_RETURNED], f"1 of 2 {CUT_OFF_TEXT}"),
    (["EPERM", "EPERM", NEVER_RETURNED, None], f"2 of 4 failed (EPERM), 1 of 4 {CUT_OFF_TEXT}"),
])
def test_the_html_report_counts_cut_off_apart_from_failed(errors, says):
    events = [{"syscall": "connect", "succeeded": error is None, "error": error} for error in errors]
    group = {"label": "connect 1.2.3.4:443", "events": list(range(len(events)))}
    assert _entry_status({"violations": events}, group) == says


def test_a_cut_off_write_uses_its_allowance_in_the_policy_score():
    record = {"mode": "write", "target": "/data/x", "syscall": "mkdir", "phase": "tool-call", "reason": "r",
              "succeeded": False, "error": NEVER_RETURNED}
    for error, used in ((NEVER_RETURNED, True), ("EEXIST", False)):
        allowance = policy_score.Allowance("filesystem.write_allow", "files", "/data")
        policy_score._credit({**record, "error": error}, True, sandbox_policy(), [allowance],
                             {"read": [], "write": [], "write_exact": [], "install": False})
        assert ("/data/x" in allowance.used) is used
