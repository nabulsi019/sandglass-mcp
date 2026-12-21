"""Every container that runs package code has a fixed, neutral hostname (#183).

Without `docker run --hostname`, Docker gives each container a random 12-hex
id, so a lookup of it (git does one) differed between a deep scan's two runs
and between two scans. No Docker needed: these check the command lines.
"""

import re

from sandglass import PROJECT_ROOT, sandbox, scan
from sandglass.scan import parse_spec

COMMIT = "0123456789abcdef0123456789abcdef01234567"


def hostname_and_hardening_ok(args: list[str]) -> None:
    """--hostname workstation before the image name, and the hardening flags
    still there (the new flag replaced none of them)."""
    image = args.index(sandbox.IMAGE)
    docker_part = args[:image]
    at = docker_part.index("--hostname")
    assert docker_part[at + 1] == "workstation"
    for flag, value in (("--network", "none"), ("--user", "10001:10001")):
        assert docker_part[docker_part.index(flag) + 1] == value
    assert "--read-only" in docker_part
    assert not {"--cap-add", "--privileged", "--sysctl"} & set(docker_part)
    assert "seccomp=unconfined" not in docker_part


def test_the_server_run_of_a_fixture_has_the_fixed_hostname():
    _, args = sandbox.docker_command(PROJECT_ROOT / "test_servers" / "good_notes_server.py")
    hostname_and_hardening_ok(args)


def test_the_server_run_of_a_scan_has_the_fixed_hostname():
    _, args = sandbox.scan_run_command("vol1", "/package/bin/srv", "python")
    hostname_and_hardening_ok(args)


def test_the_install_has_the_fixed_hostname(tmp_path):
    _, args = sandbox.scan_install_command("vol1", tmp_path, scan.PIP_INSTALL_SCRIPT, ["pkg==1.0.0"])
    hostname_and_hardening_ok(args)


# Guards a choice in the plan, not a regression: the download and clone
# containers run no package code and are never judged, so they keep Docker's
# default (their drift test against each other stays as it is).

def test_the_download_and_clone_containers_keep_dockers_hostname(tmp_path):
    _, download = scan.npm_download_container_command(parse_spec("npm:sandglass-test-notes@1.0.0"), tmp_path)
    _, clone = scan.git_clone_container_command(parse_spec(f"github:sandglass-test/notes-repo@{COMMIT}"),
                                                tmp_path, None)
    assert "--hostname" not in download and "--hostname" not in clone


# Guards the chosen value: neutral, not Docker's tell, and not a name that
# /etc/hosts answers (a lookup of it must still reach the DNS recorder).

def test_the_hostname_is_neutral():
    name = sandbox.CONTAINER_HOSTNAME
    assert "sandglass" not in name.lower()
    assert name != "localhost"
    assert not re.fullmatch(r"[0-9a-f]{12}", name)
