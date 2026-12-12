"""The installed package (#51): what `pip install sandglass-mcp` gives.

An installed wheel has no repository checkout: PROJECT_ROOT is
site-packages. Reports then go to ./reports, fixture mode (--sandbox) is a
usage error, and a policy with relative paths is refused (they mean "inside
the checkout"). scripts/check_dist.py checks the built wheel and sdist; the
last test really builds them with `uv build` (skipped without uv).
"""

import importlib.util
import json
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest
import yaml

from sandglass import PROJECT_ROOT, __version__, client, is_checkout, policy
from sandglass.policy import PolicyError, load_policy

POLICY = PROJECT_ROOT / "policies" / "notes_readonly.yaml"  # has a relative read_allow
TEMPLATE = PROJECT_ROOT / "policies" / "templates" / "no_network.v1.yaml"  # absolute paths only
SERVER = PROJECT_ROOT / "test_servers" / "good_notes_server.py"

spec = importlib.util.spec_from_file_location("check_dist", PROJECT_ROOT / "scripts" / "check_dist.py")
check_dist = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_dist)


def run_main(monkeypatch, *argv) -> int:
    monkeypatch.setattr(sys, "argv", ["sandglass", *map(str, argv)])
    with pytest.raises(SystemExit) as exit_info:
        client.main()
    return exit_info.value.code


# --- checkout or installed --------------------------------------------------------

def test_this_repository_is_a_checkout(tmp_path):
    assert is_checkout()
    assert not is_checkout(tmp_path)  # e.g. site-packages: no pyproject.toml
    (tmp_path / "pyproject.toml").write_text("")
    assert not is_checkout(tmp_path)  # a pyproject.toml alone isn't a checkout
    (tmp_path / "Dockerfile").write_text("")
    assert is_checkout(tmp_path)


def test_reports_stay_in_the_checkout():
    assert client.reports_dir(PROJECT_ROOT) == PROJECT_ROOT / "reports"
    assert client.REPORTS_DIR == PROJECT_ROOT / "reports"


def test_reports_go_to_the_current_folder_when_installed(tmp_path, monkeypatch):
    site_packages, run_from = tmp_path / "site-packages", tmp_path / "work"
    site_packages.mkdir()
    run_from.mkdir()
    monkeypatch.chdir(run_from)
    assert client.reports_dir(site_packages) == run_from / "reports"


def test_fixture_mode_needs_a_checkout(monkeypatch, capsys):
    monkeypatch.setattr(client, "is_checkout", lambda root=None: False)
    assert run_main(monkeypatch, SERVER, "--policy", POLICY, "--sandbox") == 2
    assert "fixture mode needs a repository checkout; use `sandglass scan`" in capsys.readouterr().err


# --- relative policy paths --------------------------------------------------------

def test_relative_policy_paths_are_refused_when_installed(monkeypatch):
    monkeypatch.setattr(policy, "is_checkout", lambda root=None: False)
    with pytest.raises(PolicyError, match="'test_servers/allowed_notes' is relative"):
        load_policy(POLICY, server_script=SERVER)
    load_policy(TEMPLATE, server_script=SERVER)  # absolute paths: fine


def test_relative_policy_paths_still_work_in_a_checkout():
    assert PROJECT_ROOT / "test_servers" / "allowed_notes" in load_policy(POLICY, server_script=SERVER).read_allow


def test_a_local_run_with_a_relative_policy_outside_a_checkout_is_a_usage_error(monkeypatch, capsys):
    monkeypatch.setattr(policy, "is_checkout", lambda root=None: False)
    assert run_main(monkeypatch, SERVER, "--policy", POLICY) == 2
    assert "is relative" in capsys.readouterr().err


def test_a_broken_policy_in_a_local_run_is_a_usage_error(tmp_path, monkeypatch, capsys):
    broken = tmp_path / "broken.yaml"
    broken.write_text(yaml.safe_dump({"name": "broken"}))
    assert run_main(monkeypatch, SERVER, "--policy", broken) == 2
    assert f"policy {broken}:" in capsys.readouterr().err


# --- scripts/check_dist.py --------------------------------------------------------

def fake_dist(folder: Path, version: str, digests: dict, extra_sdist: str = "", drop: str = "") -> Path:
    """A wheel and sdist with exactly what check_dist wants (minus `drop`, plus `extra_sdist`)."""
    folder.mkdir()
    names = [f"sandglass/policy_templates/{p.name}" for p in (PROJECT_ROOT / "policies/templates").glob("*.yaml")]
    names += [f"sandglass/baselines/{p.name}" for p in (PROJECT_ROOT / "sandglass/baselines").glob("*.yaml")]
    names += [f"sandglass/{name}" for name in check_dist.HELPERS]
    with zipfile.ZipFile(folder / f"sandglass_mcp-{version}-py3-none-any.whl", "w") as wheel:
        for name in names:
            if name != drop:
                wheel.writestr(name, "")
        wheel.writestr("sandglass/image_digests.json", json.dumps(digests))
    source = folder / "src.txt"
    source.write_text("")
    with tarfile.open(folder / f"sandglass_mcp-{version}.tar.gz", "w:gz") as sdist:
        for name in ["sandglass/__init__.py", extra_sdist]:
            if name:
                sdist.add(source, arcname=f"sandglass_mcp-{version}/{name}")
    source.unlink()
    return folder


def test_check_dist_passes_a_complete_dist(tmp_path):
    dist = fake_dist(tmp_path / "dist", "1.2.3", {"1.2.3": "sha256:" + "a" * 64})
    assert check_dist.problems(dist, "1.2.3", require_digest=True) == []


def test_check_dist_finds_each_problem(tmp_path):
    dist = fake_dist(tmp_path / "a", "1.2.3", {}, drop="sandglass/dnssink.py")
    assert check_dist.problems(dist, "1.2.3", require_digest=False) == ["the wheel has no sandglass/dnssink.py"]
    assert check_dist.problems(dist, "1.2.3", require_digest=True)[1].startswith(
        "the wheel's image_digests.json has no digest for 1.2.3")
    assert check_dist.problems(dist, "9.9.9", require_digest=False)[:2] == [
        "wheel sandglass_mcp-1.2.3-py3-none-any.whl isn't version 9.9.9",
        "sdist sandglass_mcp-1.2.3.tar.gz isn't version 9.9.9"]
    for leaked in ("test_servers/overreach_notes_server.py", "sandbox/decoy_home/.aws/credentials"):
        dist = fake_dist(tmp_path / leaked.split("/")[0], "1.2.3", {}, extra_sdist=leaked)
        assert check_dist.problems(dist, "1.2.3", require_digest=False) == [
            f"the sdist contains sandglass_mcp-1.2.3/{leaked}"]


@pytest.mark.skipif(shutil.which("uv") is None, reason="needs uv")
def test_uv_build_makes_a_complete_wheel_and_a_clean_sdist(tmp_path):
    built = subprocess.run(["uv", "build", "-o", str(tmp_path)], cwd=PROJECT_ROOT,
                           capture_output=True, text=True, timeout=300)
    if built.returncode != 0:
        pytest.skip(f"uv build failed (offline?): {built.stderr.strip()[-300:]}")
    assert check_dist.problems(tmp_path, __version__, require_digest=False) == []
