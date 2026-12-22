"""`sandglass diff` (#27): behaviour, normalization, diff, output, CLI.

No Docker: reports are built here, and run_scan is replaced in the CLI tests.
"""

import copy
import json

import pytest

from sandglass import PROJECT_ROOT, client, diff, sandbox

POLICY = PROJECT_ROOT / "policies" / "templates" / "read_only_folder.v1.yaml"


def report(version="1.0.0", verdict="CLEAN", name="sandglass-test-x", ecosystem="pypi", **fields) -> dict:
    """A minimal scan report of `name@version`."""
    r = {
        "server": f"{ecosystem}_{name}_{version}", "timestamp": "20261212-100000",
        "verdict": verdict, "depth": "quick",
        "policy": {"name": "read_only_folder_v1", "runtime_allow": [f"/package/site/bin/{name}"]},
        "package": {"spec": f"{ecosystem}:{name}@{version}", "ecosystem": ecosystem,
                    "name": name, "version": version},
        "violations": [], "attempted": [], "domains": [], "dns_names": [],
        "programs": [{"pid": 7, "timestamp": "10:00:00.000001", "phase": "startup",
                      "path": "/usr/bin/node", "argv": ["/usr/bin/node", "/package/index.js"],
                      "note": None, "evidence": "execve(...) = 0"}],
    }
    r.update(fields)
    return r


def record(target, mode="read", syscall="openat", phase="tool-call", error=None, reason="read outside allowed paths",
           pid=11, timestamp="10:00:01.000000", **extra) -> dict:
    return {"reason": reason, "syscall": syscall, "target": target, "mode": mode, "timestamp": timestamp,
            "phase": phase, "pid": pid, "succeeded": error is None, "error": error,
            "evidence": f"{pid} {timestamp} {syscall}(...)", **extra}


def domain(host, port=443, method="CONNECT", phase="tool-call", allowed=False, timestamp="10:00:02.0"):
    return {"method": method, "host": host, "port": port, "allowed": allowed,
            "timestamp": timestamp, "phase": phase}


def no_changes(d) -> bool:
    return not diff.has_changes(d, "added") and not diff.has_changes(d, "removed")


# --- diff() -------------------------------------------------------------------------

def test_identical_reports_give_an_empty_diff():
    r = report(violations=[record("/home/sandglass/.aws/credentials")], domains=[domain("a.example")])
    d = diff.diff(r, copy.deepcopy(r))
    assert no_changes(d) and diff.exit_code(d) == 0
    assert diff.NO_CHANGE in diff.markdown(d)
    assert diff.summary_lines(d)[-1] == diff.NO_CHANGE


def test_an_added_domain_is_only_in_added_network():
    a = report(domains=[domain("api.example")])
    b = report("2.0.0", "VIOLATIONS", domains=[domain("api.example"), domain("collect.example")],
               violations=[record("collect.example", mode="domain", syscall="proxy request",
                                  reason="contacted a domain not in network.allow_domains")])
    d = diff.diff(a, b)
    assert d["added"]["network"] == [{"phase": "tool-call", "kind": "request",
                                      "target": "CONNECT collect.example:443", "outcome": "not allowed"}]
    # The "domain" violation record is the same request: not counted again anywhere.
    assert all(not d["added"][c] for c in ("files", "programs", "other"))
    assert not diff.has_changes(d, "removed")
    assert diff.exit_code(d) == 1


def test_a_dns_name_is_network_behaviour():
    a, b = report(), report("2.0.0", dns_names=[{"name": "hidden.example", "qtype": "A", "phase": "tool-call",
                                                 "allowed": False, "timestamp": "10:00:00.1"}])
    assert diff.diff(a, b)["added"]["network"] == [
        {"phase": "tool-call", "kind": "dns lookup", "target": "hidden.example", "outcome": "not allowed"}]


def test_a_removed_program_is_in_removed_programs():
    a = report()
    b = report("2.0.0", programs=[])
    d = diff.diff(a, b)
    assert d["removed"]["programs"] == [{"phase": "startup", "kind": "ran",
                                         "target": '["/usr/bin/node", "/package/index.js"]', "outcome": "ran"}]
    assert diff.exit_code(d) == 0  # nothing added


def test_a_failed_install_exec_is_a_program_not_other():
    # Classified by syscall, not by reason text (revision 3).
    rec = record("/usr/bin/lsb_release", mode=None, syscall="execve", phase="install", error="ENOENT",
                 reason="install tried to run a program not in the install allow-list")
    d = diff.diff(report(), report("2.0.0", attempted=[rec]))
    assert d["added"]["programs"] == [{"phase": "install", "kind": "execve",
                                       "target": "/usr/bin/lsb_release", "outcome": "ENOENT"}]


def test_every_record_but_domain_ones_gets_a_category():
    records = [
        record("/etc/passwd"),                                                   # files
        record("/tmp/x", mode="write", syscall="openat"),                        # files
        record("/bin/sh", mode=None, syscall="execve", reason="process exec not in exec_allow"),  # programs
        record("{sa_family=AF_INET, sin_port=htons(8080)}", mode=None, syscall="bind",
               reason="network activity while network.allow is false"),          # network
        record("io_uring_setup", mode=None, syscall="io_uring_setup", error="EPERM",
               reason="io_uring blocked"),                                       # other
        record("ptrace PTRACE_ATTACH", mode="evade", syscall="ptrace", reason="tried to evade tracing"),  # other
        record("something new", mode=None, syscall="newcall", reason="a future rule"),  # other
        record("a.example", mode="domain", syscall="dns query", reason="looked up a domain"),  # skipped
    ]
    r = report(violations=records[:4], attempted=records[4:], programs=[])
    b = diff.behaviour(r)
    assert sum(len(s) for s in b.values()) == len(records) - 1
    assert (len(b["files"]), len(b["programs"]), len(b["network"]), len(b["other"])) == (2, 1, 1, 3)


def test_a_new_connect_to_an_address_already_bound_is_added():
    # bind and connect have the same reason text: the syscall must tell them apart.
    address = '{sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("127.0.0.1")}'
    reason = "network activity while network.allow is false"
    bind = record(address, mode=None, syscall="bind", reason=reason)
    connect = record(address, mode=None, syscall="connect", reason=reason)
    d = diff.diff(report(violations=[bind]), report("2.0.0", violations=[bind, connect]))
    assert d["added"]["network"] == [{"phase": "tool-call", "kind": f"connect: {reason}",
                                      "target": address, "outcome": "violation"}]
    assert not diff.has_changes(d, "removed") and diff.exit_code(d) == 1


def test_pid_timestamp_evidence_and_run_are_ignored():
    a = report(violations=[record("/etc/shadow", pid=10, timestamp="10:00:00.1")])
    b = report(violations=[record("/etc/shadow", pid=99, timestamp="11:11:11.9", run=2)],
               programs=[{**a["programs"][0], "pid": 55, "timestamp": "11:00:00.0", "evidence": "other"}],
               durations={"total": 99})
    assert no_changes(diff.diff(a, b))


def test_an_incomplete_side_gives_exit_3_even_with_additions():
    a = report(verdict="INCOMPLETE")
    b = report("2.0.0", domains=[domain("new.example")])
    d = diff.diff(a, b)
    assert d["incomplete"] and diff.exit_code(d) == 3
    assert "INCOMPLETE" in diff.markdown(d)


@pytest.mark.parametrize("change, text", [
    (lambda b: b["package"].update(name="other-package"), "different packages"),
    (lambda b: b["package"].update(ecosystem="npm"), "different packages"),
    (lambda b: b.update(depth="deep"), "different depths"),
    (lambda b: b["policy"].update(name="no_network_v1"), "different policies"),
    (lambda b: b.pop("violations"), "not a Sandglass report"),
    (lambda b: b.update(package=None), "not a package scan"),
])
def test_reports_that_cant_be_compared_are_refused(change, text):
    b = report("2.0.0")
    change(b)
    with pytest.raises(diff.DiffError, match=text):
        diff.diff(report(), b)


def test_a_report_from_before_the_agent_config_rule_is_refused_with_the_reason():
    # (#224) Its policy has no agent_config_deny: it was judged by other rules.
    b = report("2.0.0")
    b["policy"]["agent_config_deny"] = ["/package/.mcp.json"]
    with pytest.raises(diff.DiffError, match="judged by another Sandglass version's rules"):
        diff.diff(report(), b)


def test_the_version_in_the_policy_does_not_make_it_different():
    # A pypi entry point's path can hold the version: still the same policy.
    a = report(policy={"name": "p", "runtime_allow": ["/package/site/x-1.0.0.dist-info"]})
    b = report("2.0.0", policy={"name": "p", "runtime_allow": ["/package/site/x-2.0.0.dist-info"]},
               name="x")
    a["package"]["name"] = "x"
    assert no_changes(diff.diff(a, b))


# --- normalization --------------------------------------------------------------------

@pytest.mark.parametrize("text, name, version, expected", [
    # The version where it follows the package's name, in each form.
    ("/package/site/sandglass_test_x-1.0.0.dist-info/RECORD", "sandglass-test-x", "1.0.0",
     "/package/site/sandglass_test_x-<version>.dist-info/RECORD"),
    ("/download/sandglass_test_x-1.0.0-py3-none-any.whl", "sandglass-test-x", "1.0.0",
     "/download/sandglass_test_x-<version>-py3-none-any.whl"),
    ("sandglass-test-x==1.0.0", "sandglass-test-x", "1.0.0", "sandglass-test-x==<version>"),
    ("npm install sandglass-test-x@1.0.0", "sandglass-test-x", "1.0.0", "npm install sandglass-test-x@<version>"),
    ("/x/@scope/pkg@2.1.0/y", "@scope/pkg", "2.1.0", "/x/@scope/pkg@<version>/y"),
    ("/site/My_Pkg-1.0.dist-info", "my-pkg", "1.0", "/site/My_Pkg-<version>.dist-info"),
    # Never elsewhere: a library's own version, Python's, a longer version.
    ("/usr/lib/x.so.1.0.0", "sandglass-test-x", "1.0.0", "/usr/lib/x.so.1.0.0"),
    ("/usr/local/lib/python3.12/site.py", "sandglass-test-x", "3.12", "/usr/local/lib/python3.12/site.py"),
    ("other-pkg-1.0.0.tgz", "sandglass-test-x", "1.0.0", "other-pkg-1.0.0.tgz"),
    ("sandglass-test-x-1.0.01", "sandglass-test-x", "1.0.0", "sandglass-test-x-1.0.01"),
    ("sandglass-test-x-1.0.0.1", "sandglass-test-x", "1.0.0", "sandglass-test-x-1.0.0.1"),
])
def test_version_normalization(text, name, version, expected):
    assert diff.normalize(text, name, version) == expected


@pytest.mark.parametrize("text, expected", [
    ("/tmp/tmpab3_x9qz/data", "/tmp/<tmp>/data"),                          # Python tempfile
    ("/tmp/pip-unpack-k2j4h5g6/x.whl", "/tmp/<tmp>/x.whl"),                # pip
    ("/tmp/pip-build-env-a1b2c3d4/overlay", "/tmp/<tmp>/overlay"),         # pip, a two-word kind
    ("/tmp/npm-cache/_cacache/tmp/9f8e7d6c", "/tmp/npm-cache/_cacache/tmp/<tmp>"),  # npm's cache
    ("/sys/fs/cgroup/memory/docker/" + "ab12" * 16 + "/memory.limit_in_bytes",
     "/sys/fs/cgroup/memory/docker/<container>/memory.limit_in_bytes"),  # the container's id
    ("3<socket:[123456]>, 128", "3<socket:[<inode>]>, 128"),               # a socket's inode
    ("/tmp/tmpfile.txt", "/tmp/tmpfile.txt"),                               # not a temp name: 7 characters
    ("/tmp/notes.txt", "/tmp/notes.txt"),
])
def test_per_run_names_are_normalized(text, expected):
    assert diff.normalize(text, "sandglass-test-x", "1.0.0") == expected


def test_two_versions_with_the_same_behaviour_give_an_empty_diff():
    def install_program(version):
        return {"pid": 3, "timestamp": "t", "phase": "install", "path": "/usr/local/bin/python",
                "argv": ["python", "-m", "pip", "install", f"sandglass-test-x=={version}"], "note": None}
    a = report(programs=[install_program("1.0.0")],
               attempted=[record("/tmp/tmpaaaaaaaa/sandglass_test_x-1.0.0.dist-info", error="ENOENT")])
    b = report("2.0.0", programs=[install_program("2.0.0")],
               attempted=[record("/tmp/tmpbbbbbbbb/sandglass_test_x-2.0.0.dist-info", error="ENOENT")])
    assert no_changes(diff.diff(a, b))


# --- output ---------------------------------------------------------------------------

def test_markdown_and_terminal_escape_server_text():
    nasty = "/tmp/a`b\x1b[2J\nc"
    d = diff.diff(report(), report("2.0.0", violations=[record(nasty, mode="write")]))
    md = diff.markdown(d)
    assert "- tool-call: write `/tmp/ab[2Jc` (violation)" in md
    assert "\x1b" not in md and "a`b" not in md
    lines = diff.summary_lines(d)
    assert "  files: tool-call: write /tmp/a`b?[2J?c (violation)" in lines
    assert not any("\x1b" in line or "\n" in line for line in lines)


def test_markdown_lists_added_and_removed_per_category():
    a = report(violations=[record("/etc/old")])
    b = report("2.0.0", violations=[record("/etc/new")])
    md = diff.markdown(diff.diff(a, b))
    assert md.index("## Added in B") < md.index("`/etc/new`") < md.index("## Removed in B") < md.index("`/etc/old`")
    assert "### Files" in md


def test_write_diff_writes_json_and_markdown(tmp_path):
    d = diff.diff(report(name="@scope/pkg", ecosystem="npm"), report("2.0.0", name="@scope/pkg", ecosystem="npm"))
    json_path, md_path = diff.write_diff(d, tmp_path, "20261212-120000")
    assert json_path.name == "npm_scope-pkg_diff_1.0.0_2.0.0_20261212-120000.json"
    assert md_path.name == "npm_scope-pkg_diff_1.0.0_2.0.0_20261212-120000.md"
    assert json.loads(json_path.read_text())["added"] == {c: [] for c in diff.CATEGORIES}
    assert diff.NO_CHANGE in md_path.read_text()


# --- the CLI --------------------------------------------------------------------------

def run_cli(argv) -> int:
    with pytest.raises(SystemExit) as exc:
        client.diff_main(argv)
    return exc.value.code


def write(tmp_path, name, r):
    path = tmp_path / name
    path.write_text(json.dumps(r))
    return path


@pytest.fixture
def reports_dir(tmp_path, monkeypatch):
    out = tmp_path / "reports"
    monkeypatch.setattr(client, "REPORTS_DIR", out)
    return out


@pytest.mark.parametrize("b_fields, code", [({}, 0), ({"domains": [domain("x.example")]}, 1),
                                             ({"verdict": "INCOMPLETE"}, 3)])
def test_reports_mode_exit_codes(tmp_path, reports_dir, b_fields, code):
    a = write(tmp_path, "a.json", report())
    b = write(tmp_path, "b.json", report("2.0.0", **b_fields))
    assert run_cli(["--reports", str(a), str(b)]) == code
    assert len(list(reports_dir.glob("pypi_sandglass-test-x_diff_1.0.0_2.0.0_*.json"))) == 1


def test_reports_mode_never_scans(tmp_path, reports_dir, monkeypatch):
    monkeypatch.setattr(client, "run_scan", lambda *a, **k: pytest.fail("must not scan"))
    a = write(tmp_path, "a.json", report())
    assert run_cli(["--reports", str(a), str(a)]) == 0


@pytest.mark.parametrize("argv", [
    ["pypi:a@1.0.0", "pypi:b@2.0.0", "--policy", str(POLICY)],          # different packages
    ["pypi:a@1.0.0", "npm:a@2.0.0", "--policy", str(POLICY)],           # different ecosystems
    ["pypi:a@1.0.0", "pypi:a@2.0.0"],                                   # no --policy
    ["pypi:a@1.0.0", "--policy", str(POLICY)],                          # one spec
    ["pypi:a@1.0.0", "pypi:a@latest", "--policy", str(POLICY)],         # not an exact version
    ["pypi:a@1.0.0", "pypi:a@2.0.0", "--policy", "missing.yaml"],       # no such policy
    ["--reports", "missing-a.json", "missing-b.json"],                  # no such reports
    ["--reports", str(POLICY), str(POLICY)],                            # not JSON reports
    ["pypi:a@1.0.0", "--reports", str(POLICY), str(POLICY)],            # both modes
])
def test_usage_errors_exit_2_without_scanning(monkeypatch, reports_dir, argv):
    monkeypatch.setattr(client, "run_scan", lambda *a, **k: pytest.fail("must not scan"))
    assert run_cli(argv) == 2


@pytest.mark.parametrize("option", [
    ["--policy", str(POLICY)], ["--deep"], ["--entry", "x"], ["--registry-dir", "."],
    ["--server-arg=--x"], ["--env", "K=fake"], ["--inputs", "minimal"],
])
def test_reports_mode_refuses_scan_options(tmp_path, reports_dir, option):
    a = write(tmp_path, "a.json", report())
    assert run_cli(["--reports", str(a), str(a), *option]) == 2
    assert not reports_dir.exists()  # nothing written


def test_a_json_file_that_is_not_a_report_is_a_usage_error(tmp_path, reports_dir):
    a = write(tmp_path, "a.json", {"hello": "world"})
    assert run_cli(["--reports", str(a), str(a)]) == 2


def test_a_malformed_record_is_a_usage_error_not_a_crash(tmp_path, reports_dir):
    a = write(tmp_path, "a.json", report(violations=["not a record"]))
    assert run_cli(["--reports", str(a), str(a)]) == 2


def test_scans_both_with_the_same_arguments_and_writes_the_diff(monkeypatch, reports_dir):
    calls = []

    def fake_scan(spec, policy, registry, entry, server_args, server_env, inputs, **depth):
        calls.append((spec.version, policy, registry, entry, list(server_args), server_env, inputs, depth))
        # A is INCOMPLETE: B must still be scanned.
        return report(spec.version, "INCOMPLETE" if spec.version == "1.0.0" else "CLEAN")
    monkeypatch.setattr(client, "run_scan", fake_scan)
    code = run_cli(["pypi:sandglass-test-x@1.0.0", "pypi:sandglass-test-x@2.0.0", "--policy", str(POLICY),
                    "--server-arg=--x", "--env", "K=fake", "--deep"])
    assert code == 3
    assert [c[0] for c in calls] == ["1.0.0", "2.0.0"]
    assert calls[0][1:] == calls[1][1:]
    assert calls[0][4:] == (["--x"], {"K": "fake"}, "described", {"depth": "deep"})
    saved = json.loads(next(reports_dir.glob("*_diff_1.0.0_2.0.0_*.json")).read_text())
    assert saved["a"]["report"].endswith("pypi_sandglass-test-x_1.0.0_20261212-100000.json")
    assert saved["incomplete"] is True


def test_a_sandbox_error_exits_3(monkeypatch, reports_dir):
    def broken(*a, **k):
        raise sandbox.SandboxError("docker is not running")
    monkeypatch.setattr(client, "run_scan", broken)
    assert run_cli(["pypi:a@1.0.0", "pypi:a@2.0.0", "--policy", str(POLICY)]) == 3


def test_main_dispatches_diff(monkeypatch):
    seen = []
    monkeypatch.setattr(client, "diff_main", seen.append)
    monkeypatch.setattr("sys.argv", ["sandglass", "diff", "--reports", "a", "b"])
    client.main()
    assert seen == [["--reports", "a", "b"]]
