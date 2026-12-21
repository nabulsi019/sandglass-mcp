"""The report records the server's environment, worked out on the host (#193).

No Docker: environment_record() is pure, and image_env()'s one `docker image
inspect` is replaced by a fake subprocess.run.
"""

import re
import subprocess
from pathlib import Path

import pytest

from sandglass import PROJECT_ROOT, environment, html_report, launcher, sandbox
from sandglass.compare import ENVIRONMENT_NOT_RECORDED, _markdown, build_report, not_run
from tests.test_sandbox_pipeline import EXITED, LAUNCH, run, sandbox_policy

BASELINE = {"name": "b", "file": "f", "multiarch": "m"}
# What `docker image inspect` gives for the sandbox image (python:3.12-slim's
# variables, the Dockerfile's two ENV lines).
IMAGE_ENV = ["PATH=/opt/venv/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8",
             "GPG_KEY=ABC", "PYTHON_VERSION=3.12.12", "PYTHON_SHA256=def", "PYTHONDONTWRITEBYTECODE=1"]
# The names a fixture's server sees (scripts/check_fixtures.py BASE_ENV_NAMES | PROXY_NAMES).
SEEN = {"HOME", "HOSTNAME", "LANG", "PATH", "PWD", "PYTHONDONTWRITEBYTECODE",
        "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"}


def fixture_args(env_names: list[str] = ()) -> list[str]:
    """The frozen fixture `docker run` arguments (tests/test_quick_unchanged.py)."""
    _, args = sandbox.docker_command(PROJECT_ROOT / "test_servers" / "good_notes_server.py", ["--x"], env_names)
    return args


def values(record: dict) -> dict:
    return {v["name"]: v["value"] for v in record["variables"]}


def sources(record: dict) -> dict:
    return {v["name"]: v["source"] for v in record["variables"]}


# --- environment_record -----------------------------------------------------------

def test_the_record_of_a_plain_run_is_what_the_server_sees():
    record = environment.environment_record(fixture_args(), IMAGE_ENV)
    assert set(values(record)) == SEEN
    assert values(record)["HOME"] == "/home/sandglass"
    assert values(record)["LANG"] == "C.UTF-8"
    assert values(record)["PWD"] == "/tmp/work"
    assert values(record)["HOSTNAME"] == "workstation"  # (#183) the fixed --hostname
    assert all(values(record)[name] == launcher.SINK_URL for name in environment.PROXY_NAMES)
    assert record["not_set"] == ["CI", "GITHUB_ACTIONS", "TERM", "USER", "TZ", "LC_ALL"]
    assert record["image_variables"] == "recorded"
    assert [v["name"] for v in record["variables"]] == sorted(SEEN)


def test_the_unset_names_are_left_out_and_the_list_is_untouched():
    assert sandbox.UNSET_BEFORE_TRACING == ("OLDPWD", "GPG_KEY", "PYTHON_VERSION", "PYTHON_SHA256")
    record = environment.environment_record(fixture_args(), IMAGE_ENV + ["OLDPWD=/project"])
    assert not set(sandbox.UNSET_BEFORE_TRACING) & set(values(record))


def test_an_env_name_is_recorded_without_its_value_and_replaces_the_image_entry():
    # --env LANG=en_US.UTF-8 and --env CI=true: Docker gets bare -e names.
    record = environment.environment_record(fixture_args(["LANG", "CI", "FOO"]), IMAGE_ENV)
    assert values(record)["LANG"] is None and sources(record)["LANG"] == environment.FROM_ENV
    assert values(record)["FOO"] is None and sources(record)["FOO"] == environment.FROM_ENV
    assert "CI" in values(record) and "CI" not in record["not_set"]
    assert "C.UTF-8" not in str(record["variables"])


def test_the_scan_arguments_give_the_same_record():
    _, args = sandbox.scan_run_command("vol1", "/package/bin/srv", "python", ["--y"], ["BAR"])
    record = environment.environment_record(args, IMAGE_ENV)
    assert set(values(record)) == SEEN | {"BAR"} and values(record)["BAR"] is None


def test_arguments_after_the_image_are_not_dockers():
    # A server argument "-e X=1" goes to the server, not to Docker.
    _, args = sandbox.docker_command(PROJECT_ROOT / "test_servers" / "good_notes_server.py", ["-e", "X=1"])
    assert "X" not in values(environment.environment_record(args, IMAGE_ENV))


def test_the_hostname_is_read_from_the_docker_arguments():
    # (#183) HOSTNAME is the value after --hostname, before the image name.
    args = fixture_args()
    record = environment.environment_record(args, IMAGE_ENV)
    assert sources(record)["HOSTNAME"] == environment.FROM_HOSTNAME
    at = args.index("--hostname")
    other = args[:at + 1] + ["other-name"] + args[at + 2:]
    assert values(environment.environment_record(other, IMAGE_ENV))["HOSTNAME"] == "other-name"
    # No --hostname for Docker (one after the image goes to the server):
    # Docker's random id, not recorded.
    without = args[:at] + args[at + 2:] + ["--hostname", "late"]
    record = environment.environment_record(without, IMAGE_ENV)
    assert values(record)["HOSTNAME"] is None
    assert sources(record)["HOSTNAME"] == environment.FROM_DOCKER_HOSTNAME


def test_a_failed_inspect_leaves_the_image_variables_unknown():
    record = environment.environment_record(fixture_args(), None)
    assert record["image_variables"] == "unknown"
    assert set(values(record)) == SEEN - {"LANG", "PATH", "PYTHONDONTWRITEBYTECODE"}


def test_no_sandglass_name_and_no_proxy_survive():
    record = environment.environment_record(fixture_args(), IMAGE_ENV + ["SANDGLASS_X=1", "NO_PROXY=*"])
    assert not [name for name in values(record) if name.upper().startswith(("SANDGLASS", "NO_PROXY"))]


def test_launcher_still_sets_the_four_proxy_variables_to_the_sink():
    source = (PROJECT_ROOT / "sandglass" / "launcher.py").read_text(encoding="utf-8")
    line = 'for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):'
    assert line in source and tuple(re.findall(r'"(\w+)"', line)) == environment.PROXY_NAMES
    assert "os.environ[name] = SINK_URL" in source
    assert 'for name in ("NO_PROXY", "no_proxy"):' in source


# --- image_env: one docker image inspect, never a crash ---------------------------------

class Done:
    def __init__(self, returncode: int, stdout: str):
        self.returncode, self.stdout, self.stderr = returncode, stdout, ""


@pytest.mark.parametrize("outcome, want", [
    (Done(0, '["PATH=/bin", "LANG=C.UTF-8"]\n'), ["PATH=/bin", "LANG=C.UTF-8"]),
    (Done(0, "null\n"), []),
    (Done(1, ""), None),
    (Done(0, "not json"), None),
    (Done(0, '{"PATH": "/bin"}'), None),
    (Done(0, "[1, 2]"), None),
    (OSError("no docker"), None),
    (FileNotFoundError("docker"), None),
    (subprocess.TimeoutExpired("docker", 10), None),
])
def test_image_env_never_raises(monkeypatch, outcome, want):
    seen = {}

    def fake_run(argv, **kwargs):
        seen.update(argv=argv, timeout=kwargs.get("timeout"))
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(environment.subprocess, "run", fake_run)
    assert environment.image_env() == want
    assert seen["argv"][1:] == ["image", "inspect", "--format", "{{json .Config.Env}}", sandbox.IMAGE]
    assert seen["timeout"] == environment.INSPECT_TIMEOUT_SECONDS == 10


# --- the report ------------------------------------------------------------------------

def report(record: dict | None, package: dict | None = None) -> dict:
    return build_report("x", "t", sandbox_policy(), {"tools": [], "calls": []}, run([LAUNCH, EXITED]),
                        Path("trace.txt"), {}, BASELINE, package, environment=record)


def test_existing_callers_get_no_record_and_the_not_recorded_line():
    r = build_report("x", "t", sandbox_policy(), {"tools": [], "calls": []}, run([LAUNCH, EXITED]),
                     Path("trace.txt"), {}, BASELINE)
    assert r["environment"] is None
    assert ENVIRONMENT_NOT_RECORDED == "Environment: not recorded for this run"
    assert f"### Environment\n\n{ENVIRONMENT_NOT_RECORDED}" in _markdown(r)
    assert f"<h3>Environment</h3>\n<p>{ENVIRONMENT_NOT_RECORDED}</p>" in html_report.render(r)


def test_a_scan_that_stopped_before_its_server_ran_says_not_recorded():
    r = build_report("pypi_x_1", "t", sandbox_policy(), {"tools": [], "calls": []},
                     not_run("pip download failed"), None, {}, BASELINE,
                     {"spec": "pypi:x@1", "source": "PyPI", "files": [], "entry": None})
    assert ENVIRONMENT_NOT_RECORDED in _markdown(r)
    assert ENVIRONMENT_NOT_RECORDED in html_report.render(r)


def test_the_markdown_lists_every_variable_under_tools_exercised():
    md = _markdown(report(environment.environment_record(fixture_args(["LANG"]), IMAGE_ENV)))
    section = md[md.index("### Environment"):md.index("## Coverage")]
    assert md.index("## Tools exercised") < md.index("### Environment")
    assert "| `HOME` | `/home/sandglass` | Sandglass (docker run -e) |" in section
    assert "| `LANG` | not recorded | --env, value not recorded |" in section
    assert "| `HOSTNAME` | `workstation` | Sandglass (docker run --hostname) |" in section
    assert "Not set: `CI`, `GITHUB_ACTIONS`, `TERM`, `USER`, `TZ`, `LC_ALL`." in section
    assert "C.UTF-8" not in section
    assert "install step" not in section  # fixture mode has no install


def test_a_scan_report_says_the_install_environment_is_not_recorded():
    record = environment.environment_record(fixture_args(), IMAGE_ENV)
    r = report(record, {"spec": "pypi:x@1", "source": "PyPI", "files": [], "entry": None})
    assert "The install step's environment is not recorded here." in _markdown(r)
    assert "The install step&#x27;s environment is not recorded here." in html_report.render(r)


def test_an_unknown_image_is_said_so():
    r = report(environment.environment_record(fixture_args(), None))
    assert "unknown (`docker image inspect` failed)" in _markdown(r)
    assert "failed).</p>" in html_report.render(r)


def test_a_pipe_in_a_value_cannot_break_the_markdown_row():
    r = report(environment.environment_record(fixture_args(), ["WEIRD=a|b\nc"]))
    assert "| `WEIRD` | `a\\|b c` |" in _markdown(r)


def test_the_html_environment_is_escaped_and_inside_what_was_checked():
    r = report(environment.environment_record(fixture_args(), ["X=<script>alert(1)</script>"]))
    page = html_report.render(r)
    assert "<script" not in page.lower()
    assert "&lt;script&gt;" in page
    checked = page[page.index("<h2>What was checked</h2>"):page.index("<h2>Violations with evidence</h2>")]
    assert "<h3>Environment</h3>" in checked and "<code>/home/sandglass</code>" in checked
    assert len(re.findall(r"<h2>", page)) == len(html_report.SECTIONS) == 5


def test_what_was_not_tested_names_other_environments():
    page = html_report.render(report(environment.environment_record(fixture_args(), IMAGE_ENV)))
    not_tested = page[page.index("<h2>What was NOT tested</h2>"):]
    assert "depends on other environment variables (for example CI set, or another LANG)" in not_tested
