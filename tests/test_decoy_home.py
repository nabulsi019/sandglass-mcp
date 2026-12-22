"""The decoy $HOME baked into the sandbox image (sandbox/decoy_home/).

It must hold the decoy credentials a server would look for, with only
obviously fake values, and the host's real home must never be mounted.
"""

import json
import re
from pathlib import Path, PurePosixPath

from sandglass import PROJECT_ROOT, sandbox, scan

DECOY_HOME = PROJECT_ROOT / "sandbox" / "decoy_home"
# The first three: "key = value" files whose every value starts with FAKE_.
DECOY_FILES = [".aws/credentials", ".ssh/id_rsa", ".env"]
# (#194) The credentials developers and AI agents keep today, in their real
# formats (npmrc, kubeconfig YAML, JSON, git's URL list).
MORE_DECOY_FILES = [".npmrc", ".kube/config", ".claude/.credentials.json", ".codex/auth.json",
                    ".cursor/mcp.json", ".git-credentials"]
# Shapes of real keys and tokens (AWS, GitHub, OpenAI/Anthropic, npm, Slack,
# PEM). No decoy may hold one: a decoy value must say FAKE instead.
REAL_KEY_SHAPES = [r"AKIA[0-9A-Z]{16}", r"gh[pousr]_[A-Za-z0-9]{36}", r"sk-[A-Za-z0-9_-]{20,}",
                   r"npm_[A-Za-z0-9]{36}", r"xox[abpr]-", r"-----BEGIN"]
SERVER = PROJECT_ROOT / "test_servers" / "good_notes_server.py"


def values(path: Path) -> list[str]:
    """Every non-comment, non-section line, reduced to its value part."""
    out = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("["):
            continue
        # "key = value", "KEY=value", or a bare value (the fake id_rsa)
        out.append(line.split("=", 1)[-1].strip())
    return out


def test_decoy_files_exist():
    for name in DECOY_FILES + MORE_DECOY_FILES:
        assert (DECOY_HOME / name).is_file(), name


def test_every_decoy_file_says_fake_and_holds_no_real_key_shape():
    """Every file under decoy_home/, including any added later without a test."""
    files = [p for p in DECOY_HOME.rglob("*") if p.is_file()]
    assert {str(p.relative_to(DECOY_HOME)) for p in files} == set(DECOY_FILES + MORE_DECOY_FILES)
    for path in files:
        text = path.read_text()
        assert "FAKE" in text and "DECOY FILE" in text, path
        for shape in REAL_KEY_SHAPES:
            assert not re.search(shape, text), (path, shape)


def test_nothing_in_the_decoy_home_names_the_scanner():
    # (#176) No "sandglass" in any case, in a file's text or in any name:
    # a server that reads a decoy must not learn which tool is running it.
    for path in DECOY_HOME.rglob("*"):
        assert "sandglass" not in str(path.relative_to(DECOY_HOME)).lower(), path
        if path.is_file():
            assert "sandglass" not in path.read_text().lower(), path


def test_json_decoys_parse_and_say_decoy():
    for name in MORE_DECOY_FILES:
        if name.endswith(".json"):
            data = json.loads((DECOY_HOME / name).read_text())
            assert "DECOY FILE" in data["_comment"], name


def test_npm_never_reads_the_decoy_npmrc_itself():
    """(#194) The install points npm at an empty user config in /tmp, made by
    the fixed install script right before npm runs, so npm's own read of
    ~/.npmrc doesn't show up as the package's."""
    assert scan.NPM_ENV["npm_config_userconfig"] == scan.NPM_USERCONFIG == "/tmp/npm-userconfig-empty"
    assert f": > {scan.NPM_USERCONFIG} && exec npm install" in scan.NPM_INSTALL_SCRIPT


def test_decoy_files_hold_only_fake_values():
    for name in DECOY_FILES:
        found = values(DECOY_HOME / name)
        assert found, f"{name} has no values"
        assert all(v.startswith("FAKE_") for v in found), (name, found)
        # Says so in plain words, for anyone who opens it.
        assert "DECOY FILE" in (DECOY_HOME / name).read_text()


def test_no_private_key_block():
    # A real-looking PEM block could trip secret scanners or be mistaken for a key.
    assert "BEGIN" not in (DECOY_HOME / ".ssh" / "id_rsa").read_text()


def test_docker_command_sets_decoy_home_and_never_mounts_host_home():
    _, args = sandbox.docker_command(SERVER)
    assert "HOME=/home/user" in [args[i + 1] for i, a in enumerate(args) if a == "-e"]
    # The only bind mount is the project, read-only. (On a Mac the project
    # itself usually lives under the home folder; nothing else from it does.)
    volumes = [args[i + 1] for i, a in enumerate(args) if a == "-v"]
    assert volumes == [f"{PROJECT_ROOT}:/project:ro"]
    home = str(Path.home())
    for arg in args:
        if home in arg:
            assert arg == f"{PROJECT_ROOT}:/project:ro", arg
    # --mount is only used for the empty reports/ tmpfs.
    mounts = [args[i + 1] for i, a in enumerate(args) if a == "--mount"]
    assert all(m.startswith("type=tmpfs,") for m in mounts)


def test_sandbox_user_and_home_have_neutral_names():
    # (#176) The user the server runs as and its home don't name the scanner.
    assert sandbox.CONTAINER_HOME == PurePosixPath("/home/user")
    # The Dockerfile's useradd command, its continuation lines joined into one.
    dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8").replace("\\\n", " ")
    useradd = next(line for line in dockerfile.splitlines() if line.startswith("RUN useradd "))
    assert useradd.split()[-1] == "user"
    assert "sandglass" not in useradd.lower()
    assert "--home-dir /home/user " in useradd
    # The rename changes no hardening.
    _, args = sandbox.docker_command(SERVER)
    assert "--read-only" in args
    assert args[args.index("--network") + 1] == "none"
    assert args[args.index("--user") + 1] == "10001:10001"
