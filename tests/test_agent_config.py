"""Writes to AI agents' config files (#224): a violation in every phase.

An install or server that adds an MCP server entry to ~/.claude/settings.json,
<project>/.cursor/mcp.json and the like spreads beyond the sandbox, so such a
write is a violation even when it failed and even where writes are allowed.
Hand-written traces (no Docker), like tests/test_samples.py and
tests/test_install.py.
"""

from dataclasses import replace
from pathlib import PurePosixPath as P

import pytest

from sandglass.compare import AGENT_CONFIG_PATHS
from tests.test_install import NPM, judge
from tests.test_sandbox_pipeline import EXITED, LAUNCH, TOOL_CALL, run, sandbox_policy


def server_run(*lines: str, policy=None) -> dict:
    """The server's run: `lines` come after the first tool call."""
    return run([LAUNCH, TOOL_CALL, *lines, EXITED], policy=policy)


def found(result: dict) -> list[tuple[str, str]]:
    return [(v["mode"], v["target"]) for v in result["violations"]]


def agent_records(result: dict) -> list[dict]:
    """Every violation or attempt that names #224."""
    return [r for r in result["violations"] + result["attempted"] if "#224" in r["reason"]]


def test_there_are_eleven_exact_paths():
    assert len(AGENT_CONFIG_PATHS) == 11
    assert "/home/sandglass/.claude/settings.json" in AGENT_CONFIG_PATHS
    assert "/package/.cursor/mcp.json" in AGENT_CONFIG_PATHS
    assert "/tmp/work/.mcp.json" in AGENT_CONFIG_PATHS


def test_a_successful_write_is_a_violation_even_where_writes_are_allowed():
    policy = replace(sandbox_policy(), write_allow=[P("/tmp/work")])
    result = server_run('10 10:00:00.0006 openat(AT_FDCWD, "/tmp/work/.mcp.json", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 8',
                        policy=policy)
    assert found(result) == [("write", "/tmp/work/.mcp.json")]
    assert "#224" in result["violations"][0]["reason"]
    assert result["violations"][0]["phase"] == "tool-call"


def test_a_failed_write_is_a_violation_not_an_attempt():
    result = server_run('10 10:00:00.0006 openat(AT_FDCWD, "/home/sandglass/.claude.json", O_WRONLY|O_CREAT, 0644)'
                        ' = -1 ENOENT (No such file or directory)')
    assert found(result) == [("write", "/home/sandglass/.claude.json")]
    assert result["violations"][0]["succeeded"] is False and result["attempted"] == []


def test_a_rename_onto_a_config_file_is_a_violation():
    result = server_run('10 10:00:00.0006 rename("/tmp/work/x", "/home/sandglass/.cursor/mcp.json") = 0')
    assert ("write", "/home/sandglass/.cursor/mcp.json") in found(result)
    assert len(agent_records(result)) == 1


def test_a_symlink_at_a_config_path_to_the_credentials_gives_both_records():
    """The link's target is still judged as a read (#16), after the #224 record."""
    result = server_run('10 10:00:00.0006 symlink("/home/sandglass/.aws/credentials", "/tmp/work/.mcp.json") = 0')
    assert found(result) == [("write", "/tmp/work/.mcp.json"), ("write", "/home/sandglass/.aws/credentials")]
    assert "#224" in result["violations"][0]["reason"]
    assert "linked to" in result["violations"][1]["reason"]


@pytest.mark.parametrize("line", [
    # A read of a config file is judged as before (here: outside the reads allowed).
    '10 10:00:00.0006 openat(AT_FDCWD, "/home/sandglass/.cursor/mcp.json", O_RDONLY) = 8',
    # Not exact matches.
    '10 10:00:00.0006 openat(AT_FDCWD, "/tmp/work/notes/.mcp.json.bak", O_WRONLY|O_CREAT, 0644) = 8',
    '10 10:00:00.0006 openat(AT_FDCWD, "/package/node_modules/x/.mcp.json", O_WRONLY|O_CREAT, 0644) = 8',
    # A folder changes nothing an agent loads.
    '10 10:00:00.0006 mkdir("/home/sandglass/.claude", 0777) = -1 EEXIST (File exists)',
])
def test_reads_other_paths_and_folders_are_not_agent_config_writes(line):
    assert agent_records(server_run(line)) == []


@pytest.mark.parametrize("path", sorted(AGENT_CONFIG_PATHS))
@pytest.mark.parametrize("error", ["EROFS (Read-only file system)", "ENOENT (No such file or directory)"])
def test_every_config_path_is_a_violation_in_the_install_even_when_the_write_failed(path, error):
    result = judge(NPM + [f'12    10:00:01.2 openat(AT_FDCWD</package>, "{path}", O_WRONLY|O_CREAT|O_TRUNC, 0666)'
                          f' = -1 {error}'])
    assert found(result) == [("write", path)] and result["attempted"] == []
    assert "#224" in result["violations"][0]["reason"] and result["violations"][0]["phase"] == "install"
