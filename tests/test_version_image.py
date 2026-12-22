"""One version number, and the sandbox image by digest (#189).

The version comes from the package metadata, which equals pyproject.toml.
ensure_image() uses the local `sandglass-sandbox` image if there is one, else
pulls the version's published image by digest (and refuses it unless its
digest matches the recorded one), else names the exact build command. Docker
is mocked here: nothing is pulled or built.
"""

import importlib.metadata
import json
import re
import subprocess
import sys
import tomllib
from types import SimpleNamespace

import pytest

from sandglass import PROJECT_ROOT, __version__, client, sandbox

DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
REFERENCE = f"ghcr.io/nabulsi019/sandglass-sandbox@{DIGEST}"


def pyproject_version() -> str:
    with open(PROJECT_ROOT / "pyproject.toml", "rb") as f:
        return tomllib.load(f)["project"]["version"]


def test_metadata_version_equals_pyproject():
    assert importlib.metadata.version("sandglass-mcp") == pyproject_version()
    assert __version__ == pyproject_version()


def test_version_flag_prints_the_version(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["sandglass", "--version"])
    with pytest.raises(SystemExit) as exit_info:
        client.main()
    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"sandglass {pyproject_version()}"


# --- (#264) which image this is: image_identity() --------------------------------------

def fake_inspect(monkeypatch, image_id: str = OTHER, repo_digests=(), returncode: int = 0):
    answer = json.dumps({"id": image_id, "repo_digests": repo_digests})
    monkeypatch.setattr(subprocess, "run", lambda argv, **kwargs: SimpleNamespace(
        returncode=returncode, stdout=answer if returncode == 0 else "", stderr="Cannot connect to Docker"))


def test_the_published_image_is_named_by_its_recorded_digest(monkeypatch, digests):
    fake_inspect(monkeypatch, repo_digests=[REFERENCE])
    assert sandbox.image_identity() == {"digest": DIGEST, "kind": "published"}


@pytest.mark.parametrize("repo_digests", [
    None, [],                                            # built here, classic image store
    [f"sandglass-sandbox@{OTHER}"],                      # built here, containerd store
    [f"ghcr.io/nabulsi019/sandglass-sandbox@{OTHER}"],   # tagged to look published
    [f"ghcr.io/someone-else/sandglass-sandbox@{DIGEST}"],
])
def test_any_other_image_is_named_by_its_local_id(monkeypatch, digests, repo_digests):
    fake_inspect(monkeypatch, repo_digests=repo_digests)
    assert sandbox.image_identity() == {"digest": OTHER, "kind": "local"}


def test_without_a_recorded_digest_every_image_is_local(monkeypatch):
    monkeypatch.setattr(sandbox, "image_digests", lambda: {})
    fake_inspect(monkeypatch, repo_digests=[REFERENCE])
    assert sandbox.image_identity() == {"digest": OTHER, "kind": "local"}


@pytest.mark.parametrize("kwargs, words", [({"returncode": 1}, "Cannot connect"), ({"image_id": "abc"}, "id of the image")])
def test_an_unreadable_image_id_is_a_sandbox_error(monkeypatch, digests, kwargs, words):
    fake_inspect(monkeypatch, **kwargs)
    with pytest.raises(sandbox.SandboxError, match=words):
        sandbox.image_identity()


def test_digest_file_is_valid():
    digests = json.loads(sandbox.IMAGE_DIGESTS.read_text(encoding="utf-8"))
    assert isinstance(digests, dict)
    for version, digest in digests.items():
        assert re.fullmatch(r"\d+\.\d+\.\d+", version), version
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", digest), digest


def test_release_workflow_publishes_only_by_hand():
    # The push job never runs on a tag: dispatched by the owner, on main, in
    # the `release` environment (docs/release.md).
    workflow = (PROJECT_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    publish = workflow[workflow.index("  publish-image:"):]
    assert "github.event_name == 'workflow_dispatch'" in publish
    assert "github.actor == 'nabulsi019'" in publish
    assert "environment: release" in publish
    assert 'git merge-base --is-ancestor "$GITHUB_SHA" origin/main' in publish
    verify = workflow[workflow.index("  verify:"):workflow.index("  publish-image:")]
    assert "--push" not in verify and "packages: write" not in verify


class FakeDocker:
    """Records every docker call and answers it from `answers` (by subcommand)."""

    def __init__(self, local: bool = False, pull_ok: bool = True, repo_digests=(DIGEST,),
                 pull_error: Exception | None = None):
        self.calls = []
        self.local, self.pull_ok, self.pull_error = local, pull_ok, pull_error
        self.repo_digests = [f"ghcr.io/nabulsi019/sandglass-sandbox@{d}" for d in repo_digests]

    def __call__(self, argv, **kwargs):
        self.calls.append(argv[1:])
        if argv[1:3] == ["image", "inspect"] and "--format" not in argv:
            return SimpleNamespace(returncode=0 if self.local else 1, stdout="[]", stderr="No such image")
        if argv[1] == "pull":
            if self.pull_error:
                raise self.pull_error
            return SimpleNamespace(returncode=0 if self.pull_ok else 1, stdout="",
                                   stderr="" if self.pull_ok else "denied: requested access is denied")
        if argv[1:3] == ["image", "inspect"]:
            return SimpleNamespace(returncode=0, stdout=json.dumps(self.repo_digests), stderr="")
        if argv[1] == "tag":
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(f"unexpected docker call: {argv}")


@pytest.fixture
def digests(monkeypatch):
    """Record DIGEST for this version (the real file starts empty)."""
    monkeypatch.setattr(sandbox, "image_digests", lambda: {__version__: DIGEST})


def test_local_image_is_used_without_a_pull(monkeypatch, digests):
    docker = FakeDocker(local=True)
    monkeypatch.setattr(subprocess, "run", docker)
    sandbox.ensure_image()
    assert docker.calls == [["image", "inspect", "sandglass-sandbox"]]


def test_known_digest_is_pulled_by_digest_then_tagged(monkeypatch, digests):
    docker = FakeDocker()
    monkeypatch.setattr(subprocess, "run", docker)
    sandbox.ensure_image()
    assert docker.calls == [
        ["image", "inspect", "sandglass-sandbox"],
        ["pull", REFERENCE],
        ["image", "inspect", "--format", "{{json .RepoDigests}}", REFERENCE],
        ["tag", REFERENCE, "sandglass-sandbox"],
    ]


def test_digest_mismatch_is_refused_with_both_digests(monkeypatch, digests):
    docker = FakeDocker(repo_digests=(OTHER,))
    monkeypatch.setattr(subprocess, "run", docker)
    with pytest.raises(sandbox.SandboxError) as error:
        sandbox.ensure_image()
    assert DIGEST in str(error.value) and OTHER in str(error.value)
    # Never tagged, so nothing ever runs in it.
    assert not any(call[0] in ("tag", "run") for call in docker.calls)


def test_digest_mismatch_stops_detect_multiarch_before_any_docker_run(monkeypatch, digests):
    docker = FakeDocker(repo_digests=(OTHER,))
    monkeypatch.setattr(subprocess, "run", docker)
    with pytest.raises(sandbox.SandboxError):
        sandbox.detect_multiarch()
    assert not any(call[0] == "run" for call in docker.calls)


@pytest.mark.parametrize("docker", [
    FakeDocker(pull_ok=False),                                       # private package, no login
    FakeDocker(pull_error=OSError("docker vanished")),
    FakeDocker(pull_error=subprocess.TimeoutExpired("docker pull", 1800)),  # no network
])
def test_failed_pull_names_the_build_command(monkeypatch, digests, docker):
    monkeypatch.setattr(subprocess, "run", docker)
    with pytest.raises(sandbox.SandboxError) as error:
        sandbox.ensure_image()
    assert "`docker build -t sandglass-sandbox .`" in str(error.value)
    assert not any(call[0] in ("tag", "run") for call in docker.calls)


def test_no_digest_names_the_build_command_in_a_checkout(monkeypatch):
    monkeypatch.setattr(sandbox, "image_digests", lambda: {})
    docker = FakeDocker()
    monkeypatch.setattr(subprocess, "run", docker)
    with pytest.raises(sandbox.SandboxError) as error:
        sandbox.ensure_image()
    assert f"`docker build -t sandglass-sandbox .` in {PROJECT_ROOT}" in str(error.value)
    assert docker.calls == [["image", "inspect", "sandglass-sandbox"]]  # nothing pulled


def test_no_digest_names_the_build_command_outside_a_checkout(monkeypatch, tmp_path):
    monkeypatch.setattr(sandbox, "image_digests", lambda: {})
    monkeypatch.setattr(sandbox, "PROJECT_ROOT", tmp_path)  # no Dockerfile here
    monkeypatch.setattr(subprocess, "run", FakeDocker())
    with pytest.raises(sandbox.SandboxError) as error:
        sandbox.ensure_image()
    assert (f"`docker build -t sandglass-sandbox "
            f"https://github.com/nabulsi019/sandglass-mcp.git#v{__version__}`") in str(error.value)


def test_sandbox_error_from_the_image_is_incomplete(monkeypatch, capsys, digests):
    # A refused image means nothing was observed: exit 3, never CLEAN.
    monkeypatch.setattr(subprocess, "run", FakeDocker(repo_digests=(OTHER,)))
    server = PROJECT_ROOT / "test_servers" / "good_notes_server.py"
    monkeypatch.setattr(sys, "argv", ["sandglass", str(server), "--policy",
                                      str(PROJECT_ROOT / "policies" / "notes_readonly.yaml"), "--sandbox"])
    with pytest.raises(SystemExit) as exit_info:
        client.main()
    assert exit_info.value.code == client.EXIT_CODES["INCOMPLETE"] == 3
    err = capsys.readouterr().err
    assert DIGEST in err and OTHER in err
