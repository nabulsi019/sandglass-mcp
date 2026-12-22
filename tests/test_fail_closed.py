"""Fail-closed rules that could once be deleted with every test still green (#260).

Each test here fails if its rule is removed. No Docker: hand-written traces,
and the steps that would run something are replaced. The helpers being killed
for real, and a refused io_uring call during a tool call, run in the sandbox
in scripts/check_fixtures.py (EXPECTED_KILLED_HELPERS, EXPECTED_IOURING_CALL).
"""

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from sandglass import PROJECT_ROOT, client, sandbox, scan
from sandglass.compare import compare, compare_install
from sandglass.scan import ScanError, parse_spec
from sandglass.trace_parser import parse_trace
from tests.test_install import BASELINE, DONE, START
from tests.test_install import POLICY as INSTALL_POLICY
from tests.test_sandbox_pipeline import EXITED, LAUNCH, NOTE_READ, TOOL_CALL, run, sandbox_policy
from tests.test_trace_size import CLEAN_RUN

SERVER = PROJECT_ROOT / "test_servers" / "good_notes_server.py"
NOTES_POLICY = PROJECT_ROOT / "policies" / "notes_readonly.yaml"
SCAN_POLICY = PROJECT_ROOT / "policies" / "templates" / "read_only_folder.v1.yaml"
ANSWERED = {"tool": "read_note", "status": "OK", "result": "hello"}


# --- compare.py: the session and the launch ------------------------------------------

def test_a_session_that_fails_after_an_answered_call_is_incomplete():
    # The trace is complete and a call was answered: only the session's own
    # error says that something went wrong after it.
    session = {"tools": [{"name": "read_note"}], "calls": [ANSWERED]}
    assert run([LAUNCH, TOOL_CALL, EXITED], session=session)["verdict"] == "CLEAN"
    result = run([LAUNCH, TOOL_CALL, EXITED], session={**session, "error": "Connection closed"})
    assert result["verdict"] == "INCOMPLETE"
    assert result["incomplete_reasons"] == ["MCP session failed: Connection closed"]


def test_a_trace_without_the_servers_launch_says_so():
    result = compare(parse_trace("\n".join([NOTE_READ, EXITED])), sandbox_policy(), {"calls": [ANSWERED]})
    assert result["verdict"] == "INCOMPLETE"
    assert "trace does not show the server being launched" in result["incomplete_reasons"]


def test_an_install_trace_without_the_installers_launch_says_so():
    result = compare_install(parse_trace(DONE, cwd="/package"), INSTALL_POLICY, BASELINE, 0)
    assert "the install trace does not show the installer being launched" in result["incomplete_reasons"]


# --- client.py: "the trace was cut short" reaches the verdict of every run -------------

TOO_LARGE = ("the trace is larger than 256 MiB; only the first 256 MiB were checked, "
             "so later events are missing")
INSTALL_TOO_LARGE = "the install trace is larger than 256 MiB; only the first 256 MiB were checked"


@pytest.fixture
def cut(monkeypatch, tmp_path):
    """Every step that needs Docker replaced. Each run's trace is complete and
    clean; add a trace file's name to the returned set and the parser says
    that it was cut short."""
    names = set()

    def fake_parse(path, **kwargs):
        lines = [START, DONE] if path.name == scan.INSTALL_TRACE_FILENAME else CLEAN_RUN_NO_READ
        return parse_trace("\n".join(lines)), path.name in names

    async def fake_run(params, server, errlog, session, inputs_mode, depth="quick", replay=None, proposed=None):
        session["tools"].append({"name": "read_note", "description": "", "arguments": []})
        session["calls"].append({**ANSWERED, "arguments": {}})
        if proposed is not None:
            session["proposed"] = {"sha256": proposed["sha256"], "accepted": {"read_note": 1}, "refused": []}
        return session

    monkeypatch.setattr(client, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(client, "parse_trace_file", fake_parse)
    monkeypatch.setattr(client, "run", fake_run)
    monkeypatch.setattr(client.environment, "image_env", lambda: None)
    monkeypatch.setattr(sandbox, "detect_multiarch", lambda: "x86_64-linux-gnu")
    return names


# The policies differ between fixture and scan mode, so no run reads a note.
CLEAN_RUN_NO_READ = [line for line in CLEAN_RUN if line != NOTE_READ]


@pytest.mark.parametrize("trace_name, reason", [
    (None, None),  # nothing cut short: CLEAN, so the cases below prove something
    (sandbox.TRACE_FILENAME, TOO_LARGE),
    (client.TRACE_2_FILENAME, f"run 2: {TOO_LARGE}"),
])
def test_a_cut_short_trace_makes_either_deep_run_incomplete(cut, trace_name, reason):
    cut |= {trace_name}
    report = client.run_sandboxed(SERVER, NOTES_POLICY, depth="deep")
    assert report["verdict"] == ("INCOMPLETE" if reason else "CLEAN")
    assert report["incomplete_reasons"] == ([reason] if reason else [])


def test_a_cut_short_proposed_inputs_trace_makes_that_run_incomplete(cut):
    proposed = {"sha256": "0" * 64, "tools": {"read_note": [{"name": "hello"}]}}
    for reasons in ([], [TOO_LARGE]):
        if reasons:
            cut.add(client.PROPOSED_TRACE_FILENAME)
        report = client.run_sandboxed(SERVER, NOTES_POLICY, proposed=proposed, inputs_file="x.json")
        assert report["outside_input"]["proposed_inputs"]["run"]["incomplete_reasons"] == reasons
        assert report["verdict"] == "CLEAN"  # the proposed run is never part of the verdict (#206)


@pytest.fixture
def fake_scan(cut, monkeypatch):
    """A whole `sandglass scan` on top of `cut`; returns the volumes created and removed."""
    volumes = {"created": [], "removed": []}
    hash_ok = {"file": "x.whl", "source": "PyPI", "algorithm": "sha256", "ours": "a", "published": "a",
               "match": True}
    monkeypatch.setattr(scan, "download", lambda *args: scan.Prepared(parse_spec("pypi:x@1.0"), Path("unused")))
    monkeypatch.setattr(scan, "describe_files", lambda prepared: [])
    monkeypatch.setattr(scan, "verify_hash", lambda *args: hash_ok)
    monkeypatch.setattr(scan, "choose_entry", lambda prepared, entry: ("x", "/package/site/bin/x"))
    monkeypatch.setattr(scan, "install", lambda *args: 0)
    monkeypatch.setattr(scan, "log_tail", lambda path: "")
    monkeypatch.setattr(sandbox, "create_volume", volumes["created"].append)
    monkeypatch.setattr(sandbox, "remove_volume", volumes["removed"].append)
    return volumes


def test_a_cut_short_install_trace_makes_the_scan_incomplete(cut, fake_scan):
    assert client.run_scan(parse_spec("pypi:x@1.0"), SCAN_POLICY)["verdict"] == "CLEAN"
    cut.add(scan.INSTALL_TRACE_FILENAME)
    report = client.run_scan(parse_spec("pypi:x@1.0"), SCAN_POLICY)
    assert report["verdict"] == "INCOMPLETE" and report["incomplete_reasons"] == [INSTALL_TOO_LARGE]


# --- cleaning up: nothing is left running or on disk ------------------------------------

def _raises(error):
    def step(*args, **kwargs):
        raise error
    return step


@pytest.mark.parametrize("install, verdict", [
    (lambda *args: 0, "CLEAN"),
    (lambda *args: 1, "INCOMPLETE"),                       # the install failed
    (lambda *args: None, "INCOMPLETE"),                    # it took too long
    (_raises(ScanError("no container")), "INCOMPLETE"),
    (_raises(RuntimeError("unexpected")), None),           # not caught: no report, still cleaned up
])
def test_the_install_volume_is_removed_however_the_scan_ends(fake_scan, monkeypatch, install, verdict):
    monkeypatch.setattr(scan, "install", install)
    if verdict is None:
        with pytest.raises(RuntimeError):
            client.run_scan(parse_spec("pypi:x@1.0"), SCAN_POLICY)
    else:
        assert client.run_scan(parse_spec("pypi:x@1.0"), SCAN_POLICY)["verdict"] == verdict
    assert len(fake_scan["created"]) == 1 and fake_scan["removed"] == fake_scan["created"]


@pytest.fixture
def too_long(monkeypatch):
    """`docker run` never ends in time; returns the containers removed."""
    removed = []

    def run_forever(command, **kwargs):
        raise subprocess.TimeoutExpired(command, 1)
    monkeypatch.setattr(scan.subprocess, "run", run_forever)
    monkeypatch.setattr(sandbox, "remove_container", removed.append)
    return removed


# (The npm download container's case is in tests/test_npm_download_container.py.)

def test_an_install_that_runs_too_long_is_removed(too_long, tmp_path):
    prepared = scan.Prepared(parse_spec("pypi:x@1.0"), tmp_path)
    assert scan.install(prepared, "vol", tmp_path / "trace.txt", tmp_path / "log.txt") is None
    assert too_long == ["vol-install"]


def test_a_clone_that_runs_too_long_is_removed(too_long, tmp_path):
    spec = parse_spec("github:sandglass-test/notes-repo@" + "a" * 40)
    with pytest.raises(ScanError, match="git clone container took longer than"):
        scan.download(spec, tmp_path, "x86_64-linux-gnu", None)
    assert len(too_long) == 1 and too_long[0].endswith("-git")


# --- before anything runs --------------------------------------------------------------

@pytest.mark.parametrize("command", [["npm", "install", "x"], ["/usr/bin/npm", "ci"]])
def test_npm_on_the_host_without_ignore_scripts_never_starts(monkeypatch, command):
    monkeypatch.setattr(scan.subprocess, "run", lambda *a, **k: pytest.fail("npm was started"))
    with pytest.raises(ScanError, match="refusing to run npm on the host without --ignore-scripts"):
        scan._run_host(command, "npm")


@pytest.mark.parametrize("changed", list(sandbox.IMAGE_HELPERS))
def test_an_image_with_an_older_helper_is_refused(monkeypatch, changed):
    # The image prints its multiarch triplet, then each helper's sha256.
    hashes = {name: sandbox.hashlib.sha256((PROJECT_ROOT / "sandglass" / name).read_bytes()).hexdigest()
              for name in sandbox.IMAGE_HELPERS}

    def image_with(helper_hashes):
        out = "\n".join(["x86_64-linux-gnu", *helper_hashes.values()]) + "\n"
        monkeypatch.setattr(sandbox.subprocess, "run",
                            lambda *a, **k: SimpleNamespace(returncode=0, stdout=out, stderr=""))

    image_with(hashes)
    assert sandbox.detect_multiarch() == "x86_64-linux-gnu"
    image_with({**hashes, changed: "0" * 64})
    with pytest.raises(sandbox.SandboxError, match=f"older copies of {changed}.*rebuild it"):
        sandbox.detect_multiarch()
