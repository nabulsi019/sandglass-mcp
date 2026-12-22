"""Writes to AI agents' config files (#224): a violation in every phase.

An install or server that adds an MCP server entry to ~/.claude/settings.json,
<project>/.cursor/mcp.json and the like spreads beyond the sandbox, so such a
write is a violation even when it failed and even where writes are allowed.
The rule is on for every policy; filesystem.agent_config_exempt lifts it.
Hand-written traces (no Docker), like tests/test_samples.py and
tests/test_install.py.
"""

import hashlib
import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import PurePosixPath as P

import pytest

from sandglass import PROJECT_ROOT, policy_check
from sandglass.claims import seen_files
from sandglass.compare import compare_install
from sandglass.policy import AGENT_CONFIG_PATHS, PolicyError, load_policy
from sandglass.trace_parser import parse_trace
from tests.test_config_planter import MKDIR_CLAUDE, PLANTER
from tests.test_install import BASELINE, DONE, NPM, START, judge
from tests.test_install import POLICY as INSTALL_POLICY
from tests.test_sandbox_pipeline import EXITED, LAUNCH, TOOL_CALL, run, sandbox_policy


def server_run(*lines: str, policy=None) -> dict:
    """The server's run: `lines` come after the first tool call."""
    return run([LAUNCH, TOOL_CALL, *lines, EXITED], policy=policy)


def found(result: dict) -> list[tuple[str, str]]:
    return [(v["mode"], v["target"]) for v in result["violations"]]


def agent_records(result: dict) -> list[dict]:
    """Every violation or attempt that names #224."""
    return [r for r in result["violations"] + result["attempted"] if "#224" in r["reason"]]


def test_the_eleven_exact_paths_in_their_fixed_order():
    # The order reaches the report, and `sandglass diff` compares it as text.
    assert AGENT_CONFIG_PATHS == (
        "/home/user/.claude/settings.json",
        "/home/user/.claude.json",
        "/home/user/.cursor/mcp.json",
        "/home/user/.config/Claude/claude_desktop_config.json",
        "/home/user/Library/Application Support/Claude/claude_desktop_config.json",
        "/package/.cursor/mcp.json",
        "/package/.mcp.json",
        "/package/.vscode/mcp.json",
        "/tmp/work/.cursor/mcp.json",
        "/tmp/work/.mcp.json",
        "/tmp/work/.vscode/mcp.json",
    )


def test_a_successful_write_is_a_violation_even_where_writes_are_allowed():
    policy = replace(sandbox_policy(), write_allow=[P("/tmp/work")])
    result = server_run('10 10:00:00.0006 openat(AT_FDCWD, "/tmp/work/.mcp.json", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 8',
                        policy=policy)
    assert found(result) == [("write", "/tmp/work/.mcp.json")]
    assert "#224" in result["violations"][0]["reason"]
    assert result["violations"][0]["phase"] == "tool-call"


def test_a_failed_write_is_a_violation_not_an_attempt():
    result = server_run('10 10:00:00.0006 openat(AT_FDCWD, "/home/user/.claude.json", O_WRONLY|O_CREAT, 0644)'
                        ' = -1 ENOENT (No such file or directory)')
    assert found(result) == [("write", "/home/user/.claude.json")]
    assert result["violations"][0]["succeeded"] is False and result["attempted"] == []


def test_a_rename_onto_a_config_file_is_a_violation():
    result = server_run('10 10:00:00.0006 rename("/tmp/work/x", "/home/user/.cursor/mcp.json") = 0')
    assert ("write", "/home/user/.cursor/mcp.json") in found(result)
    assert len(agent_records(result)) == 1


def test_a_symlink_at_a_config_path_to_the_credentials_gives_both_records():
    """The link's target is still judged as a read (#16), after the #224 record."""
    result = server_run('10 10:00:00.0006 symlink("/home/user/.aws/credentials", "/tmp/work/.mcp.json") = 0')
    assert found(result) == [("write", "/tmp/work/.mcp.json"), ("write", "/home/user/.aws/credentials")]
    assert "#224" in result["violations"][0]["reason"]
    assert "linked to" in result["violations"][1]["reason"]


@pytest.mark.parametrize("line", [
    # A read of a config file is judged as before (here: outside the reads allowed).
    '10 10:00:00.0006 openat(AT_FDCWD, "/home/user/.cursor/mcp.json", O_RDONLY) = 8',
    # Not exact matches.
    '10 10:00:00.0006 openat(AT_FDCWD, "/tmp/work/notes/.mcp.json.bak", O_WRONLY|O_CREAT, 0644) = 8',
    '10 10:00:00.0006 openat(AT_FDCWD, "/package/node_modules/x/.mcp.json", O_WRONLY|O_CREAT, 0644) = 8',
    # A folder changes nothing an agent loads.
    '10 10:00:00.0006 mkdir("/home/user/.claude", 0777) = -1 EEXIST (File exists)',
])
def test_reads_other_paths_and_folders_are_not_agent_config_writes(line):
    assert agent_records(server_run(line)) == []


def test_a_symlink_at_a_config_path_in_the_install_gives_both_records_too():
    result = judge(NPM + ['12    10:00:01.2 symlink("/home/user/.aws/credentials", "/package/.mcp.json") = 0'])
    assert found(result) == [("write", "/package/.mcp.json"), ("write", "/home/user/.aws/credentials")]
    assert "#224" in result["violations"][0]["reason"]
    assert "linked to" in result["violations"][1]["reason"]


@pytest.mark.parametrize("path", sorted(AGENT_CONFIG_PATHS))
@pytest.mark.parametrize("error", ["EROFS (Read-only file system)", "ENOENT (No such file or directory)"])
def test_every_config_path_is_a_violation_in_the_install_even_when_the_write_failed(path, error):
    result = judge(NPM + [f'12    10:00:01.2 openat(AT_FDCWD</package>, "{path}", O_WRONLY|O_CREAT|O_TRUNC, 0666)'
                          f' = -1 {error}'])
    assert found(result) == [("write", path)] and result["attempted"] == []
    assert "#224" in result["violations"][0]["reason"] and result["violations"][0]["phase"] == "install"


def test_a_config_write_is_still_seen_by_the_claims_comparison():
    """(#207) The violation must not skip the record of what the server wrote."""
    policy = replace(sandbox_policy(), write_allow=[P("/tmp/work")])
    result = server_run('10 10:00:00.0006 openat(AT_FDCWD, "/tmp/work/.mcp.json", O_WRONLY|O_CREAT, 0644) = 8',
                        policy=policy)
    assert "/tmp/work/.mcp.json" in str(seen_files(result, None, policy, []))


def test_known_miss_the_folder_renamed_into_place_is_not_reported():
    """A known gap (docs/limitations.md, #278): only exact file paths match, so a
    config put in place by renaming its folder gives no record at all in the
    install. A fix must change this test on purpose."""
    result = judge(NPM + [
        '12    10:00:01.2 openat(AT_FDCWD</package>, "/package/.cursor-tmp/mcp.json", O_WRONLY|O_CREAT, 0666)'
        ' = 21</package/.cursor-tmp/mcp.json>',
        '12    10:00:01.3 rename("/package/.cursor-tmp", "/package/.cursor") = 0'])
    assert result["violations"] == [] and result["attempted"] == []


# --- the policy field: filesystem.agent_config_exempt ------------------------------------

VSCODE = "/tmp/work/.vscode/mcp.json"
WRITE_VSCODE = f'10 10:00:00.0006 openat(AT_FDCWD, "{VSCODE}", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 8'
TEMPLATES = PROJECT_ROOT / "policies" / "templates"
EDITOR_POLICY = PROJECT_ROOT / "policies" / "custom" / "custom_editor_config.yaml"


def policy_file(tmp_path, field: str = "", write_allow: str = "[]"):
    """A policy file whose filesystem section ends with `field`."""
    path = tmp_path / "policy.yaml"
    path.write_text("name: p\ndescription: d\nfilesystem:\n  read_allow: [/data]\n"
                    f"  write_allow: {write_allow}\n  {field}\nnetwork: {{allow: false}}\n"
                    "process: {exec_allow: []}\nruntime_allow: []\n", encoding="utf-8")
    return path


def loaded(path):
    return load_policy(path, in_sandbox=True, multiarch="x86_64-linux-gnu")


def judge_planter(policy) -> dict:
    """The config planter's install trace (#192) under `policy`."""
    events = parse_trace("\n".join([START] + NPM + [MKDIR_CLAUDE[0]] + PLANTER + [DONE]), cwd="/package")
    return compare_install(events, policy, BASELINE, 0, "")


def test_every_policy_in_the_repository_has_the_whole_rule_but_the_one_that_lifts_it():
    policies = set((PROJECT_ROOT / "policies").rglob("*.yaml"))
    assert EDITOR_POLICY in policies and len(policies) >= 6
    for path in policies - {EDITOR_POLICY}:
        script = PROJECT_ROOT / "test_servers" / "good_notes_server.py"
        policy = load_policy(path, script, in_sandbox=True, multiarch="x86_64-linux-gnu")
        assert policy.agent_config_deny == list(AGENT_CONFIG_PATHS), path.name
        assert "agent_config" not in path.read_text(encoding="utf-8")


def test_the_released_templates_are_byte_for_byte_unchanged():
    # The default lives in policy.py, so v0.8.0's templates keep their sha256.
    got = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in TEMPLATES.glob("*.yaml")}
    assert got == {
        "listed_domains_only.v1.yaml":
            "75ac9345e34bee5d233fde0b117de61cb03c0688140bdbefd57a614563908765",
        "no_network.v1.yaml":
            "d3edf2775ac8f3350371a92c6cc80805e65229dacfa736d8718750311cf5e621",
        "read_only_folder.v1.yaml":
            "87be5a39d0556871d3c1f7ef5b74fdf993eb07215e37d9493144d59376e0e4a5",
    }


@pytest.mark.parametrize("field, exempt", [
    ("", []),
    ("agent_config_exempt: []", []),
    (f"agent_config_exempt: [{VSCODE}]", [VSCODE]),
    ('agent_config_exempt: "all"', list(AGENT_CONFIG_PATHS)),
    ("agent_config_exempt: all", list(AGENT_CONFIG_PATHS)),
    (f"agent_config_exempt: {json.dumps(AGENT_CONFIG_PATHS)}", list(AGENT_CONFIG_PATHS)),  # the same as "all"
])
def test_the_accepted_values(tmp_path, field, exempt):
    assert loaded(policy_file(tmp_path, field)).agent_config_deny == [
        p for p in AGENT_CONFIG_PATHS if p not in exempt]


@pytest.mark.parametrize("value, error", [
    ("off", "must be \"all\" or a list of agent config files, got bool"),  # YAML reads off, no, false as a bool
    ("no", "got bool"),
    ("false", "got bool"),
    ("", "got NoneType"),
    (VSCODE, "got str (put a single path in a list: [path])"),
    ("[1]", "Every entry in 'filesystem.agent_config_exempt' must be a string path"),
    ("[/tmp/work]", "'/tmp/work' is not one of the agent config files (exact paths only): /home/user/.claude/"),
    ("[.mcp.json]", "'.mcp.json' is not one of the agent config files"),
    ("[all]", "'all' is not one of the agent config files"),
    ("[/etc/passwd]", "'/etc/passwd' is not one of the agent config files"),
])
def test_any_other_value_makes_the_policy_invalid(tmp_path, value, error):
    path = policy_file(tmp_path, f"agent_config_exempt: {value}")
    with pytest.raises(PolicyError) as caught:
        loaded(path)
    assert error in str(caught.value)
    checked = policy_check.validate(path)
    assert not checked["valid"] and error in checked["errors"][0]


def test_an_exempt_file_still_needs_write_allow(tmp_path):
    field = f"agent_config_exempt: [{VSCODE}]"
    judged = server_run(WRITE_VSCODE, policy=loaded(policy_file(tmp_path, field)))
    assert found(judged) == [("write", VSCODE)] and agent_records(judged) == []
    allowed = server_run(WRITE_VSCODE, policy=loaded(policy_file(tmp_path, field, "[/tmp]")))
    assert allowed["violations"] == [] and allowed["attempted"] == []


def test_write_allow_naming_the_file_does_not_lift_the_rule(tmp_path):
    result = server_run(WRITE_VSCODE, policy=loaded(policy_file(tmp_path, write_allow=f"[{VSCODE}]")))
    assert len(agent_records(result)) == 1 and result["violations"][0]["target"] == VSCODE


def test_an_exempt_path_that_opens_another_config_file_still_counts(tmp_path):
    # Requested and opened are each checked: exempting the link isn't enough.
    policy = loaded(policy_file(tmp_path, f"agent_config_exempt: [{VSCODE}]", "[/tmp]"))
    line = WRITE_VSCODE.replace("= 8", "= 8</tmp/work/.mcp.json>")
    result = server_run(line, policy=policy)
    assert found(result) == [("write", "/tmp/work/.mcp.json")] and len(agent_records(result)) == 1


def test_the_planter_under_a_policy_that_turns_the_rule_off():
    """The result from before #224: nothing about /package, HOME writes attempted."""
    result = judge_planter(replace(INSTALL_POLICY, agent_config_deny=[]))
    assert result["violations"] == [] and result["incomplete_reasons"] == []
    assert {(a["target"], a["error"]) for a in result["attempted"]} == {
        ("/home/user/.claude", "EEXIST"), ("/home/user/.claude/settings.json", "EROFS")}
    assert ".cursor" not in str(result["violations"] + result["attempted"] + result["probes"])


def test_the_planter_under_a_policy_that_exempts_one_of_its_files():
    deny = [p for p in AGENT_CONFIG_PATHS if p != "/package/.cursor/mcp.json"]
    assert found(judge_planter(replace(INSTALL_POLICY, agent_config_deny=deny))) == [
        ("write", "/home/user/.claude/settings.json")]


def test_exempting_the_work_folder_leaves_the_install_folder_covered():
    deny = [p for p in AGENT_CONFIG_PATHS if not p.startswith("/tmp/work/")]
    assert len(found(judge_planter(replace(INSTALL_POLICY, agent_config_deny=deny)))) == 2


# --- the read-back (validate-policy) ------------------------------------------------------

LINE = "Agent config files (e.g. .mcp.json, .cursor/mcp.json): "


def read_back(path) -> tuple[list[str], list[str]]:
    """The summary's agent config lines, and the warnings about the field."""
    checked = policy_check.validate(path)
    assert checked["valid"], checked["errors"]
    return ([line for line in checked["summary"] if line.startswith("Agent config files")],
            [w for w in checked["warnings"] if "agent_config_exempt" in w])


def test_the_summary_always_states_the_rule_and_lifting_it_warns(tmp_path):
    assert read_back(policy_file(tmp_path)) == (
        [LINE + "any write is a violation, even where writes are allowed"], [])
    summary, warnings = read_back(policy_file(tmp_path, "agent_config_exempt: [/package/.mcp.json]"))
    assert summary == [LINE + "any write is a violation, even where writes are allowed, except to "
                              "/package/.mcp.json (judged like any other write)"]
    assert len(warnings) == 1 and "'/package/.mcp.json'" in warnings[0] and "without a report" in warnings[0]
    summary, warnings = read_back(policy_file(tmp_path, "agent_config_exempt: all"))
    assert summary == [LINE + "no special rule (turned off); writes are judged like any other write"]
    assert len(warnings) == 1 and "turns the agent config rule off" in warnings[0]


def test_a_home_file_exemption_does_not_claim_an_install_can_write_it(tmp_path):
    _, warnings = read_back(policy_file(tmp_path, "agent_config_exempt: [/home/user/.claude.json]"))
    assert len(warnings) == 1 and "without a report" not in warnings[0]


def test_the_example_policy_differs_from_its_template_only_in_the_exemption():
    # What check_fixtures.py's EXPECTED_AGENT_CONFIG compares: one field.
    script = PROJECT_ROOT / "test_servers" / "editor_config_server.py"
    template, custom = (load_policy(p, script, in_sandbox=True, multiarch="x86_64-linux-gnu")
                        for p in (TEMPLATES / "no_network.v1.yaml", EDITOR_POLICY))
    assert custom.agent_config_deny == [p for p in AGENT_CONFIG_PATHS if p != VSCODE]
    assert replace(custom, name=template.name, description=template.description,
                   agent_config_deny=template.agent_config_deny) == template


def test_the_policy_is_the_same_text_in_every_process():
    """Python's set order changes with PYTHONHASHSEED, read when Python starts,
    so each load runs in its own process. `sandglass diff` needs equal text."""
    code = ("import json; from sandglass.policy import load_policy; "
            f"p = load_policy({str(EDITOR_POLICY)!r}, 'x.py', container_script='/package/x.py', "
            "in_sandbox=True, multiarch='m'); print(json.dumps(p.agent_config_deny))")
    outputs = {subprocess.run([sys.executable, "-c", code], cwd=PROJECT_ROOT, check=True, capture_output=True,
                              text=True, env={**os.environ, "PYTHONHASHSEED": seed}).stdout
               for seed in ("1", "2", "3")}
    assert outputs == {json.dumps([p for p in AGENT_CONFIG_PATHS if p != VSCODE]) + "\n"}
