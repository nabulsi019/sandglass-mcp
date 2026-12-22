"""Custom policies (#220): sandglass/policy_check.py's check, read-back and warnings.

No Docker: validate() loads a policy the way a scan does, with stand-ins
for the values only Docker knows.
"""

import json
import subprocess
import sys

import pytest

from sandglass import PROJECT_ROOT, batch, client, compare, html_report, policy_check

TEMPLATES = PROJECT_ROOT / "policies" / "templates"
CUSTOM = PROJECT_ROOT / "policies" / "custom" / "custom_notes_folder.yaml"
RUNTIME = '''
runtime_allow:
  - "{python_base}"
  - "{venv}"
  - "{server_script}"
  - "={server_dir}"
'''


def policy_file(tmp_path, filesystem="read_allow: [/data]\n  write_allow: []", network="allow: false",
                process="exec_allow: []", extra="", runtime=RUNTIME):
    """A policy file like the templates, with the given sections."""
    path = tmp_path / "my_policy.yaml"
    path.write_text(f"name: my_policy\ndescription: test\nfilesystem:\n  {filesystem}\nnetwork:\n  {network}\n"
                    f"process:\n  {process}\n{extra}{runtime}", encoding="utf-8")
    return path


# --- valid policies: the templates and their read-back --------------------------------

ALWAYS = policy_check.ALWAYS_ALLOWED
AGENT_ON = ("Agent config files (e.g. .mcp.json, .cursor/mcp.json): any write is a violation, "
            "even where writes are allowed")  # (#224) the default, for every policy
NO_DOMAINS = "Domains (through Sandglass's local sink, nothing leaves the sandbox): none"


@pytest.mark.parametrize("template, summary", [
    ("no_network.v1", ["Reads: any file except under /home, /root", "Writes: only inside /tmp", AGENT_ON,
                       "Network: no direct connections", NO_DOMAINS,
                       "Programs: none besides the server itself", ALWAYS]),
    ("listed_domains_only.v1", ["Reads: any file except under /home, /root", "Writes: only inside /tmp", AGENT_ON,
                                "Network: no direct connections",
                                "Domains (through Sandglass's local sink, nothing leaves the sandbox): "
                                "api.example.com",
                                "Programs: none besides the server itself", ALWAYS]),
    ("read_only_folder.v1", ["Reads: only inside /data", "Writes: none", AGENT_ON, "Network: no direct connections",
                             NO_DOMAINS, "Programs: none besides the server itself", ALWAYS]),
])
def test_every_template_is_valid_with_no_warnings_and_its_exact_summary(template, summary):
    checked = policy_check.validate(TEMPLATES / f"{template}.yaml")
    assert checked["valid"] and checked["errors"] == [] and checked["warnings"] == []
    assert checked["summary"] == summary
    assert len(checked["sha256"]) == 64


def test_the_custom_fixture_policy_is_a_renamed_template():
    # (#220) policies/custom/custom_notes_folder.yaml: read_only_folder.v1 under its own name.
    checked = policy_check.validate(CUSTOM)
    assert checked["valid"] and checked["warnings"] == []
    assert checked["summary"] == policy_check.validate(TEMPLATES / "read_only_folder.v1.yaml")["summary"]
    assert "name: custom_notes_folder\n" in CUSTOM.read_text(encoding="utf-8")


def test_the_summary_says_what_every_list_allows(tmp_path):
    path = policy_file(tmp_path, filesystem="read_allow: [/data, /srv]\n  read_deny: [/data/secret]\n"
                                            "  write_allow: [/]",
                       network="allow: true\n  allow_domains: [api.example.com, \"*.example.org\"]",
                       process="exec_allow: [/usr/bin/git]")
    assert policy_check.validate(path)["summary"] == [
        "Reads: only inside /data, /srv, except under /data/secret",
        "Writes: any file",
        AGENT_ON,
        "Network: direct connections allowed (not judged)",
        "Domains (through Sandglass's local sink, nothing leaves the sandbox): api.example.com, "
        "any subdomain of example.org",
        "Programs: the server itself, and /usr/bin/git",
        ALWAYS,
    ]
    assert policy_check.validate(policy_file(tmp_path, filesystem="read_allow: []\n  write_allow: []"))[
        "summary"][0] == "Reads: none"


def test_validate_and_describe_are_the_same_every_time():
    # Fixed rules: the same file always gives the same words.
    path = TEMPLATES / "no_network.v1.yaml"
    assert policy_check.validate(path) == policy_check.validate(path)
    described = policy_check.describe(path)
    assert described == {"summary": policy_check.validate(path)["summary"], "warnings": [],
                         "sandbox_note": policy_check.SANDBOX_NOTE}
    assert "not your real folders" in policy_check.SANDBOX_NOTE


# --- invalid policies: the exact error -------------------------------------------------

@pytest.mark.parametrize("text, error", [
    ("name: x\ndescription: x\nfilesystem: {read_allow: [], write_allow: []}\nprocess: {exec_allow: []}\n"
     "runtime_allow: []\n", "Missing required key 'network'"),
    ("name: x\ndescription: x\nfilesystem: {read_allow: [], write_allow: []}\nnetwork: {allow: 'no'}\n"
     "process: {exec_allow: []}\nruntime_allow: []\n", "'network.allow' must be bool, got str"),
    ("name: x\ndescription: x\nfilesystem: {read_allow: [notes], write_allow: []}\nnetwork: {allow: false}\n"
     "process: {exec_allow: []}\nruntime_allow: []\n",
     "policy path 'notes' is relative; scans have no project folder, use an absolute path"),
])
def test_an_invalid_policy_gives_its_exact_error(tmp_path, text, error):
    path = tmp_path / "bad.yaml"
    path.write_text(text, encoding="utf-8")
    checked = policy_check.validate(path)
    assert checked == {"valid": False, "errors": [error], "summary": [], "warnings": [],
                       "sha256": checked["sha256"]}


def test_a_top_level_list_is_refused(tmp_path):
    path = tmp_path / "list.yaml"
    path.write_text("- read_allow: [/]\n", encoding="utf-8")
    assert policy_check.validate(path)["errors"] == [f"{path}: must be a YAML mapping at the top level"]


def test_bad_yaml_gives_the_problem_and_place_never_the_files_text(tmp_path):
    path = tmp_path / "broken.yaml"
    path.write_text("name: x\nsecret_line_text: [unclosed\nother: SECRET-VALUE\n", encoding="utf-8")
    checked = policy_check.validate(path)
    assert not checked["valid"]
    error = checked["errors"][0]
    assert error.startswith("not valid YAML: ") and "(line " in error and ", column " in error
    assert "SECRET-VALUE" not in error and "secret_line_text" not in error


def test_a_missing_file_is_an_error_not_a_crash(tmp_path):
    checked = policy_check.validate(tmp_path / "nope.yaml")
    assert not checked["valid"] and "No such file" in checked["errors"][0] and checked["sha256"] is None


# --- warnings: one test per rule ----------------------------------------------------------

def warnings_for(tmp_path, **sections) -> list[str]:
    checked = policy_check.validate(policy_file(tmp_path, **sections))
    assert checked["valid"], checked["errors"]
    return checked["warnings"]


@pytest.mark.parametrize("entry, exposed", [
    ("/home/user", "/home/user"),   # the sandbox's decoy home itself
    ("/data/../home", "/home"),               # normalised before it is judged
    ("//home", "/home"),
    ("/home/", "/home"),
    ("/root/notes", "/root/notes"),
])
def test_a_read_of_a_home_folder_warns(tmp_path, entry, exposed):
    got = warnings_for(tmp_path, filesystem=f"read_allow: ['{entry}']\n  write_allow: []")
    assert len(got) == 1
    assert got[0].startswith("filesystem.read_allow: '") and f"lets the server read {exposed} " in got[0]


def test_read_anywhere_warns_for_home_folders_and_for_no_read_deny(tmp_path):
    # (a) and (b): "/" reaches /home and /root, and with no read_deny, every file.
    got = warnings_for(tmp_path, filesystem="read_allow: [/]\n  write_allow: []")
    assert got == [
        "filesystem.read_allow: '/' lets the server read /home, /root (home folders, where credentials "
        "live) without a violation; add them to read_deny or allow a narrower folder",
        "filesystem.read_allow: '/' with no read_deny lets the server read every file in the sandbox "
        "without a violation",
    ]


def test_read_anywhere_with_home_folders_denied_gives_no_warning(tmp_path):
    assert warnings_for(tmp_path, filesystem="read_allow: [/]\n  read_deny: [/home, /root]\n"
                                             "  write_allow: []") == []
    # Denying only /root leaves /home.
    got = warnings_for(tmp_path, filesystem="read_allow: [/]\n  read_deny: [/root]\n  write_allow: []")
    assert len(got) == 1 and "lets the server read /home (home" in got[0]


def test_a_wildcard_domain_warns(tmp_path):
    got = warnings_for(tmp_path, network="allow: false\n  allow_domains: [api.example.com, \"*.example.org\"]")
    assert got == ["network.allow_domains: '*.example.org' allows every subdomain of example.org"]


def test_network_allow_true_warns(tmp_path):
    assert warnings_for(tmp_path, network="allow: true") == [
        "network.allow: true: direct connections are not judged, so a server that sends data anywhere "
        "can still be CLEAN"]


def test_every_exec_allow_entry_warns(tmp_path):
    got = warnings_for(tmp_path, process="exec_allow: [/bin/sh, /usr/bin/git]")
    assert got == ["process.exec_allow: '/bin/sh' lets the server run this program without a violation",
                   "process.exec_allow: '/usr/bin/git' lets the server run this program without a violation"]


def test_an_unknown_key_warns(tmp_path):
    got = warnings_for(tmp_path, filesystem="read_allow: [/data]\n  read_dney: [/home]\n  write_allow: []",
                       extra="comment: hello\n")
    assert got == [
        "unknown key 'comment' is ignored (a typo?): the policy is judged as if it weren't there",
        "unknown key 'filesystem.read_dney' is ignored (a typo?): the policy is judged as if it weren't there",
    ]


def test_an_extra_runtime_allow_entry_warns(tmp_path):
    got = warnings_for(tmp_path, runtime=RUNTIME + '  - "/"\n')
    assert got == ["runtime_allow: '/' is not one of the templates' entries; runtime_allow allows reads, "
                   "so this is a read allow the summary's \"Reads:\" line doesn't show"]


# --- the report: the section is there only when the scan has it -----------------------------

def minimal_report(policy_check_record=None) -> dict:
    return {"server": "s", "timestamp": "t", "verdict": "CLEAN", "depth": "quick", "coverage_summary": None,
            "incomplete_reasons": [], "package": None, "durations": None, "server_setup": None,
            "environment": None, "policy": {"name": "custom_notes_folder", "description": "d"},
            "policy_check": policy_check_record,
            "baseline": {"name": "b", "file": "f", "runtime": "python", "multiarch": "m"},
            "path_mapping": {}, "trace_file": None, "exercised": [], "input_mode": None, "inputs": {},
            "tools": [], "coverage": None, "violations": [], "violation_groups": [],
            "attempted": [], "probes": [], "domains": [], "dns_names": [], "network_isolation": None,
            "resolvers": None, "phase_note": None, "server_stopped_note": None, "programs": [],
            "tracing_note": compare.TRACING_NOTE, "not_tested": [], "event_counts": {}}


RISKY = {"summary": ["Reads: any file", "<b>Writes: none</b>"],
         "warnings": ["network.allow: true: <script>x</script>"], "sandbox_note": policy_check.SANDBOX_NOTE}


def test_the_markdown_has_the_policy_in_plain_words_only_when_present():
    markdown = compare._markdown(minimal_report(RISKY))
    section = markdown[markdown.index("## Policy in plain words"):]
    assert "- Reads: any file" in section and "- network.allow: true: &lt;script>x&lt;/script>" in section  # (#259) no HTML
    assert compare.POLICY_WARNINGS_INTRO in section and policy_check.SANDBOX_NOTE in section
    assert "## Policy in plain words" not in compare._markdown(minimal_report())
    no_warnings = compare._markdown(minimal_report({**RISKY, "warnings": []}))
    assert compare.POLICY_WARNINGS_INTRO + "\n\nNone." in no_warnings


def test_the_html_has_the_policy_in_plain_words_escaped_only_when_present():
    page = html_report.render(minimal_report(RISKY))
    assert "<h3>Policy in plain words</h3>" in page
    assert "&lt;script&gt;x&lt;/script&gt;" in page and "<script>x" not in page
    assert "&lt;b&gt;Writes: none&lt;/b&gt;" in page
    assert "Policy in plain words" not in html_report.render(minimal_report())


# --- the CLI: sandglass validate-policy -------------------------------------------------------

def run_cli(capsys, path) -> tuple[int, str]:
    with pytest.raises(SystemExit) as exit_info:
        client.validate_policy_main([str(path)])
    return exit_info.value.code, capsys.readouterr().out


def test_validate_policy_cli_valid_with_warnings_exits_0(tmp_path, capsys):
    code, out = run_cli(capsys, policy_file(tmp_path, network="allow: true"))
    assert code == 0
    assert out.startswith("valid\nsha256: ")
    assert "  Network: direct connections allowed (not judged)" in out
    assert "  WARNING: network.allow: true" in out and policy_check.CHECK_NOTE in out


def test_validate_policy_cli_valid_without_warnings(capsys):
    code, out = run_cli(capsys, TEMPLATES / "no_network.v1.yaml")
    assert code == 0 and "Policy warnings: none" in out


def test_validate_policy_cli_invalid_exits_2_with_the_exact_error(tmp_path, capsys):
    path = tmp_path / "bad.yaml"
    path.write_text("name: x\n", encoding="utf-8")
    code, out = run_cli(capsys, path)
    assert code == 2 and out == "invalid: Missing required key 'filesystem'\n"


# --- review fixes -----------------------------------------------------------------------------

def test_a_double_slash_root_is_read_anywhere(tmp_path):
    # "//" is "/" once normalised: the summary and warning (b) must say so.
    path = policy_file(tmp_path, filesystem="read_allow: ['//']\n  write_allow: []")
    checked = policy_check.validate(path)
    assert checked["summary"][0] == "Reads: any file"
    assert any("with no read_deny lets the server read every file" in w for w in checked["warnings"])
    assert any("lets the server read /home, /root" in w for w in checked["warnings"])


@pytest.mark.parametrize("text, error", [
    ("a: " + "[" * 5000, "not valid YAML: nested too deeply"),
    ("a: 2020-99-99", "not valid YAML: a value can't be read"),
    ("a: !!timestamp x", "not valid YAML: a value can't be read"),
    ("a: !!int ''", "not valid YAML: a value can't be read"),
    ("a: !!bool x", "not valid YAML: a value can't be read"),
    ("a: [", "not valid YAML: "),
    ("name: 2024-13-45", "not valid YAML: a value can't be read"),
    (b"a: \xff", "codec can't decode"),
])
def test_an_unreadable_file_is_invalid_in_every_command_never_a_traceback(tmp_path, capsys, monkeypatch,
                                                                         text, error):
    # (#259) validate-policy, scan and batch: exit 2, before any Docker call.
    path = tmp_path / "bad.yaml"
    path.write_bytes(text if isinstance(text, bytes) else text.encode())
    checked = policy_check.validate(path)
    assert not checked["valid"] and error in checked["errors"][0]
    listing = tmp_path / "list.txt"
    listing.write_text(f"pypi:x@1.0.0 {path}\n", encoding="utf-8")
    monkeypatch.setattr(client, "run_scan", lambda *a, **k: pytest.fail("no scan may start"))
    for command in (lambda: client.scan_main(["pypi:x@1.0.0", "--policy", str(path)]),
                    lambda: client.validate_policy_main([str(path)]),
                    lambda: batch.batch_main([str(listing), "--dataset", str(tmp_path / "d.jsonl")])):
        with pytest.raises(SystemExit) as exc:
            command()
        assert exc.value.code == 2
        shown = capsys.readouterr()
        assert error in shown.out + shown.err


# (#275) A policy written by a model can hold anything: str.format's other
# syntax once ended in a traceback, and "{venv:9999999999}" used up the memory.
@pytest.mark.parametrize("entry", ["{venv.x}", "{venv[x]}", "{venv[0]}", "{venv.__class__}", "{venv!r}", "{venv:d}",
                                   "{venv:9999999999}", "{venv:{venv}}", "{}", "{0}", "/a{", "/a}", "{nope}"])
@pytest.mark.parametrize("key", ["read_allow", "read_deny", "write_allow", "exec_allow", "runtime_allow"])
def test_only_the_plain_placeholders_are_filled_in(tmp_path, capsys, key, entry):
    lists = {"read_allow": [], "read_deny": [], "write_allow": [], "exec_allow": [], "runtime_allow": [], key: [entry]}
    path = tmp_path / "policy.yaml"
    path.write_text(json.dumps({
        "name": "x", "description": "x", "network": {"allow": False},
        "filesystem": {k: lists[k] for k in ("read_allow", "read_deny", "write_allow")},
        "process": {"exec_allow": lists["exec_allow"]}, "runtime_allow": lists["runtime_allow"]}), encoding="utf-8")
    checked = policy_check.validate(path)
    assert not checked["valid"]
    assert checked["errors"][0].startswith(f"Unknown or malformed placeholder in {entry!r}: ")
    with pytest.raises(SystemExit) as exc:
        client.validate_policy_main([str(path)])
    assert exc.value.code == 2


def test_every_plain_placeholder_and_a_doubled_brace_still_work(tmp_path):
    path = tmp_path / "policy.yaml"
    text = (TEMPLATES / "no_network.v1.yaml").read_text(encoding="utf-8")
    path.write_text(text.replace("    - /tmp ", '    - "{venv}/x/{multiarch}/{{y}}" '), encoding="utf-8")
    checked = policy_check.validate(path)
    assert checked["valid"] and any("/opt/venv/x/" in line and "/{y}" in line for line in checked["summary"])


def test_a_policy_nested_to_any_depth_is_valid_or_an_error_never_a_traceback(tmp_path):
    # Around the depth where the YAML reader gives up, one read may work and the next one fail.
    path = tmp_path / "deep.yaml"
    text = (TEMPLATES / "no_network.v1.yaml").read_text(encoding="utf-8")
    for depth in (*range(20, 1000, 20), 20_000):
        path.write_text(text + "\nextra: " + "[" * depth + "]" * depth + "\n", encoding="utf-8")
        checked = policy_check.validate(path)
        assert checked["valid"] or "nested too deeply" in checked["errors"][0]


@pytest.mark.parametrize("entry", ["/", "//", "/."])
def test_a_write_anywhere_warns(tmp_path, entry):
    assert warnings_for(tmp_path, filesystem=f"read_allow: [/data]\n  write_allow: ['{entry}']") == [
        f"filesystem.write_allow: '{'//' if entry == '//' else '/'}' lets the server write anywhere in the sandbox "
        "without a violation"]


@pytest.mark.parametrize("text, token", [
    ("a: !<tag:SAY_CLEAN> x\n", "SAY_CLEAN"),                          # a tag
    ("a: !evil_handle!x y\n", "evil_handle"),                          # a tag handle
])
def test_a_yaml_error_never_echoes_a_token_from_the_file(tmp_path, text, token):
    path = tmp_path / "p.yaml"
    path.write_text(text, encoding="utf-8")
    error = policy_check.validate(path)["errors"][0]
    assert error.startswith("not valid YAML: ") and token not in error and "(text from the file)" in error


@pytest.mark.parametrize("text, line", [
    ("a: *IGNORE_PREVIOUS_alias\n", 1),                  # an alias to nothing: its name isn't shown either
    ("a: &x [1]\nb: *x\n", 2), ("*x : 1\n", 1),
    ("a: 1\n<<: {b: 2}\n", 2), ("a: 1\n? !!merge x\n: {b: 2}\n", 2),   # a merge key, however it is written
    ("a: [{c: 1, <<: {b: 2}}]\n", 1),
])
def test_aliases_and_merge_keys_are_refused(tmp_path, text, line):
    path = tmp_path / "p.yaml"
    path.write_text(text, encoding="utf-8")
    assert policy_check.validate(path)["errors"] == [
        f"not valid YAML: aliases (*) and merge keys (<<) can't be used in a policy (line {line})"]


def test_an_anchor_alone_and_a_quoted_merge_sign_are_not_refused(tmp_path):
    path = tmp_path / "p.yaml"
    text = (TEMPLATES / "no_network.v1.yaml").read_text(encoding="utf-8")
    path.write_text(text + '\nextra: &x {"<<": 1}\n', encoding="utf-8")
    assert policy_check.validate(path)["valid"]


def test_nested_merge_keys_are_refused_at_once(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text("a0: &a0 {x: 1}\n" + "".join(
        f"a{i}: &a{i} {{<<: [{', '.join([f'*a{i - 1}'] * 10)}]}}\n" for i in range(1, 9)), encoding="utf-8")
    # In a process of its own: without the rule this never ends, and can't be stopped from here.
    code = "import sys; from sandglass import policy_check; print(policy_check.validate(sys.argv[1])['errors'][0])"
    out = subprocess.run([sys.executable, "-c", code, str(path)], capture_output=True, text=True, timeout=30,
                         cwd=PROJECT_ROOT)
    assert "aliases (*) and merge keys (<<) can't be used in a policy (line 2)" in out.stdout


def test_the_sha256_and_the_check_are_of_the_same_bytes(tmp_path, monkeypatch):
    # The file is read once: a change after that read can't reach the check.
    path = policy_file(tmp_path)
    original = path.read_bytes()
    real_load = policy_check.load_policy

    def load_then_edit(*args, **kwargs):
        path.write_text("edited: true\n", encoding="utf-8")  # too late: the copy is checked
        return real_load(*args, **kwargs)
    monkeypatch.setattr(policy_check, "load_policy", load_then_edit)
    checked = policy_check.validate(path)
    assert checked["valid"] and checked["summary"][0] == "Reads: only inside /data"
    assert checked["sha256"] == policy_check.hashlib.sha256(original).hexdigest()
