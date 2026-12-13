"""The acceptance test (#195): its workflow, its script and its two helpers.

No Docker: the helpers are checked on hand-made reports and a fake MCP
client. The real run is the `acceptance` job in CI.
"""

import asyncio
import importlib.util
import json
import shutil
import subprocess
from types import SimpleNamespace

import pytest
import yaml

from sandglass import PROJECT_ROOT

WORKFLOW = PROJECT_ROOT / ".github" / "workflows" / "acceptance.yml"
SCRIPT = PROJECT_ROOT / "scripts" / "acceptance.sh"


def load(name):
    spec = importlib.util.spec_from_file_location(name, PROJECT_ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


acceptance_check = load("acceptance_check")
acceptance_mcp = load("acceptance_mcp")
check_fixtures = load("check_fixtures")


# --- the workflow -------------------------------------------------------------

def workflow():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def test_the_workflow_never_runs_on_pull_request_target():
    w = workflow()
    triggers = w.get("on", w.get(True))  # YAML 1.1 reads a bare `on` as True
    assert set(triggers) == {"pull_request", "push"}
    assert "pull_request_target" not in WORKFLOW.read_text(encoding="utf-8")


def test_the_workflow_only_reads_the_repository():
    w = workflow()
    assert w["permissions"] == {"contents": "read"}
    assert all("permissions" not in job for job in w["jobs"].values())


def test_its_one_job_is_acceptance_not_a_required_check_name():
    jobs = workflow()["jobs"]
    assert list(jobs) == ["acceptance"]
    assert not {"pytest", "fixtures"} & set(jobs)
    runs = [step.get("run", "") for step in jobs["acceptance"]["steps"]]
    assert "scripts/acceptance.sh" in runs
    assert "shellcheck scripts/acceptance.sh" in runs


# --- the script ---------------------------------------------------------------

def test_the_script_parses_and_is_shellcheck_clean():
    assert subprocess.run(["bash", "-n", str(SCRIPT)]).returncode == 0
    if shutil.which("shellcheck"):  # CI checks it too, in the acceptance job
        assert subprocess.run(["shellcheck", str(SCRIPT)]).returncode == 0


def test_the_script_never_turns_chromes_sandbox_off_and_never_skips():
    text = SCRIPT.read_text(encoding="utf-8")
    assert "--no-sandbox" not in text
    assert "set -euo pipefail" in text
    for step in ("wheel", "image", "doctor", "package", "pdf", "repo", "diff", "mcp"):
        assert f"\nstep {step} " in text


def test_the_script_resolves_its_work_folder_and_compares_real_paths():
    """(#237) macOS: mktemp gives /var/..., Python reports /private/var/..."""
    lines = SCRIPT.read_text(encoding="utf-8").splitlines()
    work = [line for line in lines if line.startswith("WORK=")]
    assert len(work) == 2 and "mktemp" in work[0] and "pwd -P" in work[1]
    assert not any('case "$TEMPLATES"' in line for line in lines)
    assert any('"${CHECK[@]}" inside "$TEMPLATES" "$VENV"' in line for line in lines)


# --- acceptance_check.py ------------------------------------------------------

def run_check(*args):
    """acceptance_check.py run as the script runs it, as a command."""
    return subprocess.run(["python3", "-I", str(PROJECT_ROOT / "scripts" / "acceptance_check.py"), *map(str, args)],
                          capture_output=True, text=True)


@pytest.fixture
def linked(tmp_path):
    """tmp_path/real/venv/lib/x, and tmp_path/link: a symlink to real
    (like macOS's /var -> /private/var)."""
    (tmp_path / "real" / "venv" / "lib").mkdir(parents=True)
    (tmp_path / "real" / "venv" / "lib" / "x").touch()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    return tmp_path


def test_inside_follows_symlinks(linked):
    # The macOS case: the venv by its symlinked path, the package by its real one.
    path, folder = linked / "real" / "venv" / "lib" / "x", linked / "link" / "venv"
    assert not str(path).startswith(f"{folder}/")  # a text comparison says no
    result = run_check("inside", path, folder)
    assert result.returncode == 0, result.stdout


@pytest.mark.parametrize("path", ["other/x", "real/venv2/x", "real/venv/lib/missing"])
def test_inside_fails_outside_the_folder_or_for_a_missing_path(linked, path):
    (linked / "other").mkdir()
    (linked / "other" / "x").touch()
    (linked / "real" / "venv2").mkdir()
    (linked / "real" / "venv2" / "x").touch()  # shares the text prefix "venv"
    result = run_check("inside", linked / path, linked / "real" / "venv")
    assert result.returncode == 1
    assert "FAIL" in result.stdout


def test_git_key_is_the_clean_notes_repo_key_of_expected_git_scans():
    commit = acceptance_check.git_key(PROJECT_ROOT / "scripts" / "check_fixtures.py", "sandglass-test/notes-repo")
    spec = f"github:sandglass-test/notes-repo@{commit}"
    assert check_fixtures.EXPECTED_GIT_SCANS[spec][0] == "CLEAN"


def test_git_key_fails_for_a_repo_with_no_clean_key():
    with pytest.raises(SystemExit):
        acceptance_check.git_key(PROJECT_ROOT / "scripts" / "check_fixtures.py", "sandglass-test/build-peek-repo")


def test_the_postmark_diff_check_matches_check_fixtures():
    want = check_fixtures.EXPECTED_POSTMARK_DIFF[
        ("npm:sandglass-test-postmark@1.0.0", "npm:sandglass-test-postmark@2.0.0")]
    assert want == (1, acceptance_check.POSTMARK_ADDED, set())


def diff_file(tmp_path, added, removed=()):
    def records(items):
        d = {"files": [], "programs": [], "network": [], "other": []}
        for category, *fields in items:
            d[category].append(dict(zip(acceptance_check.DIFF_FIELDS, fields)))
        return d
    path = tmp_path / "x_diff_a_b.json"
    path.write_text(json.dumps({"added": records(added), "removed": records(removed)}), encoding="utf-8")
    return path


def test_the_diff_check_passes_exactly_one_added_request(tmp_path):
    acceptance_check.diff(diff_file(tmp_path, acceptance_check.POSTMARK_ADDED))


@pytest.mark.parametrize("added, removed", [
    ([], []),
    ([*acceptance_check.POSTMARK_ADDED, ("files", "tool-call", "read", "/etc/x", "not allowed")], []),
    (acceptance_check.POSTMARK_ADDED, [("network", "tool-call", "request", "POST api.example.com:80", "allowed")]),
])
def test_the_diff_check_fails_on_anything_else(tmp_path, added, removed):
    with pytest.raises(SystemExit):
        acceptance_check.diff(diff_file(tmp_path, added, removed))


def test_the_report_and_pdf_checks(tmp_path):
    report = tmp_path / "r.json"
    report.write_text(json.dumps({"verdict": "VIOLATIONS", "violations": [{}]}), encoding="utf-8")
    acceptance_check.report(report, "VIOLATIONS")
    with pytest.raises(SystemExit):
        acceptance_check.report(report, "CLEAN")
    (tmp_path / "ok.pdf").write_bytes(b"%PDF-1.7\n")
    acceptance_check.pdf(tmp_path / "ok.pdf")
    (tmp_path / "bad.pdf").write_bytes(b"<html>")
    for name in ("bad.pdf", "missing.pdf"):
        with pytest.raises(SystemExit):
            acceptance_check.pdf(tmp_path / name)


# --- acceptance_mcp.py, with a fake client ------------------------------------

GOOD_DOCTOR = {"docker_running": True, "image_present": True, "image": "sandglass-sandbox",
               "version": "1.2.3", "checkout": False, "note": None}


def test_doctor_from_the_wheel_passes():
    assert acceptance_mcp.doctor_failures(GOOD_DOCTOR, "1.2.3") == []


@pytest.mark.parametrize("field, value", [
    ("docker_running", False), ("image_present", False), ("version", "9.9.9"), ("checkout", True)])
def test_doctor_fails_on_each_wrong_field(field, value):
    assert len(acceptance_mcp.doctor_failures({**GOOD_DOCTOR, field: value}, "1.2.3")) == 1


def fake_server(states, verdict="CLEAN", exit_code=0):
    """A fake call_tool: scan_status walks through `states`."""
    states = iter(states)
    calls = []

    async def call(tool, arguments):
        calls.append(tool)
        if tool == "scan_status":
            content = {"state": next(states, "done")}
        else:
            content = {"validate_policy": {"valid": True, "sha256": "ab" * 32},
                       "start_scan": {"scan_id": "s1"},
                       "scan_result": {"verdict": verdict, "exit_code": exit_code,
                                       "reports": {"json": "reports/x.json"}}}[tool]
        return SimpleNamespace(is_error=False, structured_content=content, content=[])
    return call, calls


@pytest.fixture(autouse=True)
def no_polling_wait(monkeypatch):
    monkeypatch.setattr(acceptance_mcp, "POLL_SECONDS", 0)


def run_scan(call, cli_exit):
    return asyncio.run(acceptance_mcp.run_scan(call, "pypi:x@1.0.0", "/p.yaml", cli_exit))


def test_the_same_verdict_as_the_cli_passes():
    call, calls = fake_server(["queued", "running", "done"])
    assert run_scan(call, 0) == []
    assert calls == ["validate_policy", "start_scan", "scan_status", "scan_status", "scan_status", "scan_result"]


def test_another_verdict_than_the_cli_fails():
    call, _ = fake_server(["done"], verdict="VIOLATIONS", exit_code=1)
    assert len(run_scan(call, 0)) == 2


def test_a_failed_scan_fails_without_asking_for_a_result():
    call, calls = fake_server(["running", "failed"])
    assert run_scan(call, 0) == ["the scan through sandglass serve is 'failed', not done"]
    assert "scan_result" not in calls
