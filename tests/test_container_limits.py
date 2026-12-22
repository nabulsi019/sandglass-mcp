"""Limits on every container (#266): the docker flags, and the two INCOMPLETE
reasons for a run that may have reached the memory or the process limit.

Hand-written trace lines, in strace's own format (no Docker).
"""

from pathlib import Path

import pytest

from sandglass import client, compare, sandbox, scan, serve, stdin_relay
from sandglass.trace_parser import LIMIT_KINDS, parse_trace
from tests.test_install import judge
from tests.test_sandbox_pipeline import EXITED, LAUNCH, run
from tests.test_time_budget import stat

CPU = ["--cpu-period", "100000", "--cpu-quota", "400000"]
NO_PRIVILEGES = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges"]


# --- the flags ---------------------------------------------------------------------

def container_args(tmp_path: Path) -> dict[str, list[str]]:
    npm = scan.parse_spec("npm:sandglass-test-notes@1.0.0")
    git = scan.parse_spec("github:sandglass-test/notes-repo@" + "a" * 40)
    return {
        "fixture": sandbox.docker_command(sandbox.PROJECT_ROOT / "test_servers" / "good_notes_server.py")[1],
        "scan": sandbox.scan_run_command("v", "/package/x", "python")[1],
        "install": sandbox.scan_install_command("v", tmp_path, "true", [])[1],
        "npm-download": scan.npm_download_container_command(npm, tmp_path)[1],
        "clone": scan.git_clone_container_command(git, tmp_path, None)[1],
    }


@pytest.mark.parametrize("container, memory, tmp", [
    ("fixture", "4g", "/tmp:size=1g"),
    ("scan", "4g", "/tmp:size=1g"),
    ("install", "6g", "/tmp:size=4g"),
    ("npm-download", "6g", "/tmp:rw,noexec,nosuid,size=4g"),
    ("clone", "4g", "/tmp:rw,noexec,nosuid,size=1g"),
])
def test_every_container_has_every_limit(tmp_path, container, memory, tmp):
    args = container_args(tmp_path)[container]
    options = " ".join(args[:args.index(sandbox.IMAGE)])
    limits = ["--pids-limit", "1024", "--memory", memory, "--memory-swap", memory, *CPU, *NO_PRIVILEGES]
    assert " ".join(limits) in options
    assert f"--tmpfs {tmp} " in options
    assert "--cap-add" not in options and "--privileged" not in options and "unconfined" not in options


def test_the_limits_come_from_the_constants(monkeypatch, tmp_path):
    # check_fixtures.py lowers these two for its fixtures.
    monkeypatch.setattr(sandbox, "PIDS_LIMIT", 128)
    monkeypatch.setattr(sandbox, "SERVER_MEMORY", "512m")
    options = " ".join(container_args(tmp_path)["fixture"])
    assert "--pids-limit 128 --memory 512m --memory-swap 512m" in options


# --- the server's run ---------------------------------------------------------------

SERVER_KILLED = "8  10:00:01.000000 +++ killed by SIGKILL +++"
MEMORY_END = ("killed (SIGKILL) and nothing in the trace explains it; the sandbox's memory limit (4g) "
              "or the machine's memory may have run out")
FORKS_END = ("fork or thread call(s) were refused (EAGAIN); the sandbox's process limit (1024) "
             "may have been reached")
RELAY_EOF = stat(7, stdin_relay.EOF_MARKER)
RELAY_STOPPED = stat(7, stdin_relay.SERVER_STOPPED_MARKER)


def died(pid: int) -> str:
    return f"{pid}  10:00:00.500000 +++ killed by SIGKILL +++"


def told(pid: int, parent: int = 8) -> str:
    """What the parent sees when SIGKILL ended its child."""
    return (f"{parent}  10:00:00.500001 --- SIGCHLD {{si_signo=SIGCHLD, si_code=CLD_KILLED, si_pid={pid}, "
            "si_uid=10001, si_status=SIGKILL, si_utime=0, si_stime=0} ---")


def call(text: str, pid: int = 8) -> str:
    return f"{pid}  10:00:00.400000 {text}"


@pytest.mark.parametrize("lines", [
    # The server's own end.
    [RELAY_EOF, RELAY_STOPPED, SERVER_KILLED],                     # the relay's marker alone (#140)
    [RELAY_EOF, call("kill(8, SIGKILL) = 0", 7), SERVER_KILLED],   # the relay's kill alone
    [call("kill(8, SIGKILL) = ?"), SERVER_KILLED],                 # the server kills itself
    [call("kill(8, SIGKILL <unfinished ...>"), SERVER_KILLED],     # ... and never sees the call return
    [SERVER_KILLED, call("kill(8, SIGKILL) = 0", 30)],             # written after the death it caused
    [call("tgkill(8, 12, SIGKILL) = ?", 12), SERVER_KILLED],       # one thread named: the process ends
    [call("rt_tgsigqueueinfo(8, 12, SIGKILL, {si_signo=SIGKILL}) = 0", 30), SERVER_KILLED],
    [call("tkill(12, SIGKILL) = ?", 12), SERVER_KILLED],           # names a thread only
    # A child the server ended.
    [call("kill(20, SIGKILL) = 0"), died(20), told(20), EXITED],
    [call("kill(20, SIGKILL <unfinished ...>"), died(20), call("<... kill resumed>) = 0"), told(20), EXITED],
    [call("kill(-20, SIGKILL) = 0"), died(20), told(20), died(21), told(21), EXITED],   # a process group
    [call("kill(0, SIGKILL) = 0"), died(20), told(20), EXITED],
    [call("tgkill(20, 20, SIGKILL) = 0"), died(20), told(20), EXITED],
    [call("rt_sigqueueinfo(20, SIGKILL, {si_signo=SIGKILL}) = 0"), died(20), told(20), EXITED],
    [call("pidfd_send_signal(9<anon_inode:[pidfd]>, SIGKILL, NULL, 0) = 0"), died(20), told(20), EXITED],
    # PR_SET_PDEATHSIG: the child ends with its parent, which can't be told.
    ["20  10:00:00.300000 +++ exited with 0 +++", died(21), EXITED],
    [EXITED, died(20)],
    [RELAY_EOF, EXITED, died(20)],
    # After the client hung up, children just end with the server.
    [RELAY_EOF, died(20), told(20), EXITED],
    # Not SIGKILL, or not refused for good.
    [died(20).replace("SIGKILL", "SIGTERM"), told(20).replace("SIGKILL", "SIGTERM"), EXITED],
    [call("clone(child_stack=NULL, flags=SIGCHLD) = ? ERESTARTNOINTR (To be restarted)"), EXITED],
    [call("clone(child_stack=NULL, flags=SIGCHLD) = 20"), EXITED],
    [call("clone3({flags=0, exit_signal=SIGCHLD}, 88) = -1 ENOSYS (Function not implemented)"), EXITED],
])
def test_an_explained_death_stays_clean(lines):
    result = run([LAUNCH, *lines])
    assert result["verdict"] == "CLEAN", result["incomplete_reasons"]


@pytest.mark.parametrize("lines, reasons", [
    ([SERVER_KILLED], [f"the server was {MEMORY_END}"]),
    # A kill that failed explains nothing.
    ([call("kill(8, SIGKILL) = -1 ESRCH (No such process)", 30), SERVER_KILLED], [f"the server was {MEMORY_END}"]),
    ([call("kill(8, SIGTERM) = 0", 30), SERVER_KILLED], [f"the server was {MEMORY_END}"]),
    ([died(20), told(20), EXITED], [f"1 child process(es) of the server were {MEMORY_END}"]),
    # One child ended by the server doesn't explain another one's death.
    ([call("kill(20, SIGKILL) = 0"), died(20), told(20), died(21), told(21), EXITED],
     [f"1 child process(es) of the server were {MEMORY_END}"]),
    ([call("clone(child_stack=NULL, flags=SIGCHLD) = -1 EAGAIN (Resource temporarily unavailable)"), EXITED],
     [f"the server: 1 {FORKS_END}"]),
    ([call("vfork() = -1 EAGAIN (Resource temporarily unavailable)"),
      call("clone3({flags=0}, 88 <unfinished ...>"),
      call("<... clone3 resumed>) = -1 EAGAIN (Resource temporarily unavailable)"), EXITED],
     [f"the server: 2 {FORKS_END}"]),
])
def test_a_limit_that_may_have_been_reached_is_incomplete(lines, reasons):
    result = run([LAUNCH, *lines])
    assert result["verdict"] == "INCOMPLETE" and result["violations"] == []
    assert result["incomplete_reasons"] == reasons
    # `sandglass serve` returns these texts, not "see report".
    assert [serve.trusted_reason(r) for r in reasons] == reasons


def test_the_new_events_are_never_counted():
    # They only help the two rules: no report's counts change, and they don't
    # count as something the server did in the observation window (#175).
    lines = [stat(7, stdin_relay.TOOL_CALL_MARKER), stat(7, stdin_relay.OBSERVATION_MARKER)]
    extra = [call("kill(20, SIGKILL) = 0"), told(20),
             call("clone(child_stack=NULL, flags=SIGCHLD) = -1 EAGAIN (Resource temporarily unavailable)")]
    session = {**client.new_session_record(), "calls": [{"tool": "read_note", "status": "OK"}],
               "observation": {"seconds": 60, "ended_early": False}}
    without, with_extra = (run([LAUNCH, *lines, *more, EXITED], session=session) for more in ([], extra))
    assert {e.kind for e in parse_trace("\n".join(extra))} == set(LIMIT_KINDS)
    assert not set(LIMIT_KINDS) & set(compare.EVENT_KINDS)
    assert with_extra["event_counts"] == without["event_counts"]
    assert with_extra["observation_events"] == without["observation_events"]


# --- the install ----------------------------------------------------------------------

def test_a_killed_install_says_why():
    # judge() adds the installer's exit line (pid 8) after these.
    result = judge([SERVER_KILLED], exit_code=137)
    assert result["incomplete_reasons"] == ["the install failed (exit 137); the server was not run",
                                            f"the install was {MEMORY_END.replace('4g', '6g')}"]
    assert [serve.trusted_reason(r) for r in result["incomplete_reasons"]] == result["incomplete_reasons"]


def test_an_install_child_that_was_killed_or_refused_is_incomplete():
    result = judge([died(20), told(20, 9),
                    call("vfork() = -1 EAGAIN (Resource temporarily unavailable)", 9)])
    assert result["incomplete_reasons"] == [
        f"1 child process(es) of the install were {MEMORY_END.replace('4g', '6g')}",
        f"the install: 1 {FORKS_END}"]
    assert [serve.trusted_reason(r) for r in result["incomplete_reasons"]] == result["incomplete_reasons"]


def test_an_install_that_kills_its_own_child_stays_clean():
    assert judge([call("kill(20, SIGKILL) = 0", 9), died(20), told(20, 9)])["incomplete_reasons"] == []
