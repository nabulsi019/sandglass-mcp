"""`sandglass policy-score` (#273): a policy against what a run did.

No Docker: hand-written traces, written next to a report the way a run
leaves them, then scored through policy_score.score() or the command line.
"""

import json
import time
from dataclasses import replace

import pytest
import yaml

from sandglass import PROJECT_ROOT, batch, client, policy_score, scan
from sandglass.compare import build_report, compare, compare_install, with_install, with_second_run, write_reports
from sandglass.policy import AGENT_CONFIG_PATHS, load_install_baseline, load_policy
from sandglass.trace_parser import parse_trace
from tests.test_dns_rules import NSCD, TO_RECORDER, query, trace
from tests.test_install import DONE, filter_start
from tests.test_sandbox_pipeline import SERVER, TOOL_CALL

MULTIARCH = "x86_64-linux-gnu"
NOTES = "/project/test_servers/allowed_notes"
RUNTIME = ["{python_base}", "{venv}", "{server_script}", "={server_dir}"]
PACKAGE_ENTRY = "/package/site/bin/x"
OK = {"tool": "t", "arguments": {}, "status": "OK", "result": "x"}


def open_line(path: str, flags: str = "O_RDONLY", result: str = "", n: int = 1, pid: int = 8) -> str:
    """One openat() in the tool-call phase: it worked, or `result` is its error."""
    end = f"-1 {result} (x)" if result else f"7<{path}>"
    return f'{pid}  10:00:00.5{n:05} openat(AT_FDCWD</tmp/work>, "{path}", {flags}|O_CLOEXEC, 0666) = {end}'


def write_line(path: str, result: str = "", n: int = 1, pid: int = 8) -> str:
    return open_line(path, "O_WRONLY|O_CREAT", result, n, pid)


def stat_line(path: str, n: int = 1) -> str:
    return f'8  10:00:00.6{n:05} newfstatat(AT_FDCWD</tmp/work>, "{path}", 0x7f, 0) = -1 ENOENT (x)'


def exec_line(path: str, result: str = "0") -> str:
    return f'8  10:00:00.700000 execve("{path}", ["{path}"], 0x5 /* 9 vars */) = {result}'


def connect_line(host: str, port: int, result: str = "-1 ENETUNREACH (x)") -> str:
    return (f'8  10:00:00.800000 connect(5<socket:[4]>, {{sa_family=AF_INET, sin_port=htons({port}), '
            f'sin_addr=inet_addr("{host}")}}, 16) = {result}')


def request_lines(host: str) -> list[str]:
    """A connection to the sink and the sink's record of it."""
    return [connect_line("127.0.0.1", 18080, "0"),
            f'9  10:00:00.800100 newfstatat(AT_FDCWD, "/sandglass-netsink/GET/{host}/80", 0x7f, 0) = -1 ENOENT (x)']


def write_policy(tmp_path, name: str = "p.yaml", read=(NOTES,), write=(), deny=None, domains=(), programs=(),
                 network=False, exempt=None, runtime=RUNTIME):
    filesystem = {"read_allow": list(read), "write_allow": list(write)}
    if deny is not None:
        filesystem["read_deny"] = list(deny)
    if exempt is not None:
        filesystem["agent_config_exempt"] = exempt
    data = {"name": name.removesuffix(".yaml"), "description": "x", "filesystem": filesystem,
            "network": {"allow": network, "allow_domains": list(domains)},
            "process": {"exec_allow": list(programs)}, "runtime_allow": list(runtime)}
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def make_report(tmp_path, lines, own=None, calls=(OK,), tools=("t",), lines_2=None, install=None, samples=(),
                stamp: str = "1", as_is: bool = False, observation: dict | None = None):
    """A report and its trace folder, as a run writes them. `install`: the
    install trace's lines (then it is a scan). `lines` are the server's own
    unless `as_is` (a whole trace). Returns the report's path."""
    own = own or write_policy(tmp_path, "own.yaml")
    if install is None:
        policy = load_policy(own, server_script=SERVER, in_sandbox=True, multiarch=MULTIARCH)
    else:
        policy = client._scan_policy(own, PACKAGE_ENTRY, MULTIARCH, "python")
    session = {"tools": [{"name": t} for t in tools], "calls": list(calls), "sample_paths": list(samples),
               "observation": observation}
    texts = {"trace.txt": "\n".join(lines if as_is else trace(list(lines)))}
    result = compare(parse_trace(texts["trace.txt"], cwd="/tmp/work"), policy, session)
    if lines_2 is not None:
        texts["trace-2.txt"] = "\n".join(trace(list(lines_2)))
        result_2 = compare(parse_trace(texts["trace-2.txt"], cwd="/tmp/work"), policy, session)
        result = with_second_run(result, result_2, session, "trace-2.txt")
    package = None
    if install is not None:
        texts["install-trace.txt"] = "\n".join(filter_start(8) + list(install) + [DONE])
        result = with_install(result, compare_install(parse_trace(texts["install-trace.txt"], cwd="/package"), policy,
                                                      load_install_baseline(MULTIARCH), 0))
        package = {"spec": "pypi:x@1.0", "entry": {"name": "x", "path": PACKAGE_ENTRY}, "files": [], "source": "x",
                   "install": {"trace_file": "x", "log_file": "x", "exit_code": 0, "violations": 0, "baseline": "x"}}
    report = build_report("server", stamp, policy, session, result, tmp_path / "x", {},
                          {"name": "b", "file": "f", "multiarch": MULTIARCH, "runtime": "python"}, package,
                          depth="quick" if lines_2 is None else "deep")
    if install is None:
        report["server_path"] = "/project/test_servers/good_notes_server.py"
    path, _ = write_reports(report, tmp_path / "reports")
    folder = tmp_path / "reports" / "trace" / path.stem
    folder.mkdir(parents=True)
    for name, text in texts.items():
        (folder / name).write_text(text + "\n", encoding="utf-8")
    return path


def states(line: dict) -> dict[str, str]:
    """{"read_allow /data": "used", ...}; fails if the run wasn't scored."""
    assert line["status"] == "scored", (line["error"], line["incomplete_reasons"])
    return {f"{a['where'].split('.')[-1]} {a['entry']}": a["state"] for a in line["allowances"]}


def outside(line: dict) -> set[tuple[str, str, str]]:
    return {(e["type"], e["label"], e["phase"]) for e in line["outside_policy"]}


# ---------------------------------------------------------------------------
# The four states
# ---------------------------------------------------------------------------

def test_used_tried_and_unused(tmp_path):
    report = make_report(tmp_path, [open_line("/data/a"), open_line("/etc/b", result="ENOENT"), stat_line("/srv/c")])
    line = policy_score.score(write_policy(tmp_path, read=["/data", "/etc", "/srv", "/opt/x"]), report)
    assert states(line) == {"read_allow /data": "used", "read_allow /etc": "tried", "read_allow /srv": "tried",
                            "read_allow /opt/x": "unused"}
    assert line["outside_policy"] == []


def test_startup_misses_are_not_tried(tmp_path):
    # An interpreter looks for many files that aren't there before the first call.
    lines = trace([])
    lines.insert(lines.index(TOOL_CALL), open_line("/data/a", result="ENOENT"))
    report = make_report(tmp_path, lines, as_is=True)
    assert states(policy_score.score(write_policy(tmp_path, read=["/data"]), report)) == {"read_allow /data": "unused"}


def test_tried_in_the_observation_window(tmp_path):
    marker = '7  10:00:00.400000 newfstatat(AT_FDCWD, "/sandglass-phase/observation", 0x7f, 0) = -1 ENOENT (x)'
    lines = [marker, open_line("/data/a", result="ENOENT")]
    report = make_report(tmp_path, lines, lines_2=lines, observation={"seconds": 60, "ended_early": False})
    assert json.loads(report.read_text(encoding="utf-8"))["attempted"][0]["phase"] == "observation"
    assert states(policy_score.score(write_policy(tmp_path, read=["/data"]), report)) == {"read_allow /data": "tried"}


@pytest.mark.parametrize("error", ["EACCES", "EPERM"])
def test_a_write_that_was_refused_needed_its_allowance(tmp_path, error):
    # It counts as a violation without write_allow, so with it the entry is used.
    report = make_report(tmp_path, [write_line("/srv/a", error)])
    assert outside(policy_score.score(write_policy(tmp_path), report)) == {("files", "write /srv/a", "tool-call")}
    line = policy_score.score(write_policy(tmp_path, read=[], write=["/srv"]), report)
    assert states(line) == {"write_allow /srv": "used"}


def test_thousands_of_tools_take_no_time():
    # 20,000 x 20,000 comparisons took over 10 s; also when every tool has the same name.
    for names in ([f"t{i}" for i in range(20_000)], ["t"] * 20_000):
        report = {"tools": [{"name": n} for n in names],
                  "exercised": [{**OK, "tool": n} for n in dict.fromkeys(names)]}
        started = time.monotonic()
        assert policy_score.tools_that_worked(report) == (20_000, 20_000, [])
        assert time.monotonic() - started < 5


@pytest.mark.parametrize("second", [
    {**OK, "tool": "u", "status": "ERROR", "result": "not logged in"},
    {**OK, "tool": "u", "result": "Error: not logged in"},  # it "ran", but did nothing (#272)
    None,  # listed, never called
])
def test_one_tool_that_did_not_work_makes_every_unused_allowance_not_exercised(tmp_path, second):
    report = make_report(tmp_path, [open_line("/data/a")], calls=[OK] + ([second] if second else []), tools=("t", "u"))
    line = policy_score.score(write_policy(tmp_path, read=["/data", "/opt/x"], domains=["a.example"]), report)
    assert states(line) == {"read_allow /data": "used", "read_allow /opt/x": "not_exercised",
                            "allow_domains a.example": "not_exercised"}
    assert line["tools_not_worked"] == ["u"]
    assert (line["numbers"]["tools_worked"], line["numbers"]["tools_total"]) == (1, 2)


def test_the_most_specific_entry_gets_the_credit_and_a_broad_one_is_visible(tmp_path):
    report = make_report(tmp_path, [open_line("/data/a", n=1), open_line("/data/sub/b", n=2)])
    line = policy_score.score(write_policy(tmp_path, read=["/", "/data/sub"], deny=[]), report)
    assert states(line) == {"read_allow /": "used", "read_allow /data/sub": "used"}
    by_entry = {a["entry"]: (a["count"], a["common_folder"]) for a in line["allowances"]}
    assert by_entry == {"/": (1, "/data/a"), "/data/sub": (1, "/data/sub/b")}
    # "/" is never a perfect policy: its warnings are part of the score.
    assert line["numbers"]["warnings"] == len(line["warnings"]) == 2


# ---------------------------------------------------------------------------
# Which list a record may credit (rev-plan-273b, points 1 to 5)
# ---------------------------------------------------------------------------

def test_a_read_or_probe_never_credits_write_allow(tmp_path):
    report = make_report(tmp_path, [open_line("/tmp/work/a"), stat_line("/tmp/work/b")])
    line = policy_score.score(write_policy(tmp_path, read=["/"], write=["/tmp"]), report)
    assert states(line) == {"read_allow /": "used", "write_allow /tmp": "unused"}


def test_a_new_link_is_a_write_where_it_is_and_a_read_of_its_target(tmp_path):
    link = '8  10:00:00.500001 symlink("/etc/passwd", "/tmp/work/l") = 0'
    report = make_report(tmp_path, [link])
    both = policy_score.score(write_policy(tmp_path, read=["/etc", "/srv"], write=["/tmp", "/etc/w"]), report)
    assert states(both) == {"read_allow /etc": "used", "read_allow /srv": "unused",
                            "write_allow /tmp": "used", "write_allow /etc/w": "unused"}
    # The target outside the policy: the write is still a use of /tmp.
    one = policy_score.score(write_policy(tmp_path, write=["/tmp"]), report)
    assert states(one)["write_allow /tmp"] == "used"
    assert outside(one) == {("files", "write /etc/passwd", "tool-call")}


def test_a_denied_path_credits_nothing_not_even_tried(tmp_path):
    home = "/home/user"
    report = make_report(tmp_path, [open_line(f"{home}/.aws/credentials"), open_line(f"{home}/x", result="ENOENT", n=2),
                                    stat_line(f"{home}/y")])
    line = policy_score.score(write_policy(tmp_path, read=["/"], deny=["/home"]), report)
    assert states(line) == {"read_allow /": "unused"}
    assert outside(line) == {("files", f"read {home}/.aws/credentials", "tool-call")}


def test_only_the_paths_that_need_an_allowance_are_credited(tmp_path):
    # A path in the venv (runtime) that opens /data/x through a symlink.
    through = ('8  10:00:00.500001 openat(AT_FDCWD</tmp/work>, "/opt/venv/lib/x", O_RDONLY|O_CLOEXEC) = 7</data/x>')
    report = make_report(tmp_path, [through])
    line = policy_score.score(write_policy(tmp_path, read=["/data", "/opt"]), report)
    assert states(line) == {"read_allow /data": "used", "read_allow /opt": "unused"}
    # Both need one: both are credited.
    both = through.replace("/opt/venv/lib/x", "/srv/x")
    report = make_report(tmp_path, [both], stamp="2")
    line = policy_score.score(write_policy(tmp_path, read=["/data", "/srv"]), report)
    assert states(line) == {"read_allow /data": "used", "read_allow /srv": "used"}


def test_a_policy_without_the_venv_line_needs_its_read_allow_for_it(tmp_path):
    report = make_report(tmp_path, [open_line("/opt/venv/lib/a.py"), open_line("/opt/venv/lib/b.py", n=2)])
    runtime = [r for r in RUNTIME if r != "{venv}"]
    line = policy_score.score(write_policy(tmp_path, read=["/opt/venv"], runtime=runtime), report)
    assert states(line) == {"read_allow /opt/venv": "used"} and line["outside_policy"] == []
    # Without it, every such file is outside the policy, one by one.
    line = policy_score.score(write_policy(tmp_path, read=[], runtime=runtime), report)
    assert outside(line) == {("files", "read /opt/venv/lib/a.py", "tool-call"),
                             ("files", "read /opt/venv/lib/b.py", "tool-call")}
    # One file of it allowed, or (with the venv line) one file denied.
    line = policy_score.score(write_policy(tmp_path, read=["/opt/venv/lib/a.py"], runtime=runtime), report)
    assert states(line) == {"read_allow /opt/venv/lib/a.py": "used"} and len(line["outside_policy"]) == 1
    line = policy_score.score(write_policy(tmp_path, read=[], deny=["/opt/venv/lib/b.py"]), report)
    assert outside(line) == {("files", "read /opt/venv/lib/b.py", "tool-call")}


def test_other_runtime_allow_entries_are_read_allowances(tmp_path):
    listing = '8  10:00:00.500001 openat(AT_FDCWD</tmp/work>, "/srv", O_RDONLY|O_DIRECTORY) = 7</srv>'
    report = make_report(tmp_path, [open_line("/data/a", n=2), listing])
    line = policy_score.score(write_policy(tmp_path, read=[], runtime=[*RUNTIME, "/data", "=/srv", "=/etc"]), report)
    assert states(line) == {"runtime_allow /data": "used", "runtime_allow =/srv": "used", "runtime_allow =/etc": "unused"}
    assert line["outside_policy"] == []


def test_the_policys_own_listing_entry_is_not_an_allowance_someone_needed(tmp_path):
    # "={server_dir}" already covers this listing, so read_allow isn't needed for it.
    listing = ('8  10:00:00.500001 openat(AT_FDCWD</tmp/work>, "/project/test_servers", O_RDONLY|O_DIRECTORY) = '
               '7</project/test_servers>')
    report = make_report(tmp_path, [listing])
    assert states(policy_score.score(write_policy(tmp_path, read=["/project"]), report)) == {
        "read_allow /project": "unused"}
    without = [r for r in RUNTIME if r != "={server_dir}"]
    assert states(policy_score.score(write_policy(tmp_path, read=["/project"], runtime=without), report)) == {
        "read_allow /project": "used"}


def test_programs_and_direct_connections(tmp_path):
    report = make_report(tmp_path, [exec_line("/bin/sh"), connect_line("1.2.3.4", 25)])
    line = policy_score.score(write_policy(tmp_path, programs=["/bin/sh", "/usr/bin/git"], network=True), report)
    # The connection failed, but any attempt counts, so it needed network.allow.
    assert states(line) == {f"read_allow {NOTES}": "unused", "exec_allow /bin/sh": "used",
                            "exec_allow /usr/bin/git": "unused", "allow true": "used"}
    assert (line["numbers"]["network_used"], line["numbers"]["programs_used"]) == (1, 1)
    line = policy_score.score(write_policy(tmp_path), report)
    assert {kind for kind, _, _ in outside(line)} == {"programs", "network"}


def test_a_program_that_is_not_there_was_tried(tmp_path):
    report = make_report(tmp_path, [exec_line("/usr/bin/git", "-1 ENOENT (No such file or directory)")])
    assert states(policy_score.score(write_policy(tmp_path, read=[], programs=["/usr/bin/git"]), report)) == {
        "exec_allow /usr/bin/git": "tried"}


def test_domains_exact_before_wildcard_before_network_allow(tmp_path):
    report = make_report(tmp_path, request_lines("api.a.example"))

    def scored(**policy):
        return policy_score.score(write_policy(tmp_path, read=[], **policy), report)
    assert states(scored(domains=["*.example", "*.a.example", "api.a.example"], network=True)) == {
        "allow_domains *.example": "unused", "allow_domains *.a.example": "unused",
        "allow_domains api.a.example": "used", "allow true": "unused"}
    assert states(scored(domains=["*.example", "*.a.example"])) == {
        "allow_domains *.example": "unused", "allow_domains *.a.example": "used"}
    assert states(scored(domains=["other.example"], network=True)) == {
        "allow_domains other.example": "unused", "allow true": "used"}
    assert outside(scored(domains=["other.example"])) == {("domains", "domain api.a.example", "tool-call")}


def test_a_lookup_credits_its_name_and_its_steps_credit_nothing(tmp_path):
    report = make_report(tmp_path, [NSCD, TO_RECORDER, query("a.example")])
    line = policy_score.score(write_policy(tmp_path, read=[], domains=["a.example"], network=True), report)
    assert states(line) == {"allow_domains a.example": "used", "allow true": "unused"}


def test_evasion_is_outside_every_policy(tmp_path):
    evade = "8  10:00:00.500001 ptrace(PTRACE_ATTACH, 1) = -1 EPERM (Operation not permitted)"
    report = make_report(tmp_path, [evade])
    line = policy_score.score(write_policy(tmp_path, read=["/"], write=["/"], programs=["/"], network=True,
                                           exempt="all"), report)
    assert [e["type"] for e in line["outside_policy"]] == ["evasion"]
    assert set(states(line).values()) == {"unused"}


def test_sample_reads_are_never_a_use(tmp_path):
    # (#171) Sandglass chose that path in a deep scan, not the server.
    sample = "/tmp/work/samples/notes.txt"
    report = make_report(tmp_path, [open_line(sample)], samples=[sample], lines_2=[open_line(sample)])
    line = policy_score.score(write_policy(tmp_path, read=["/tmp"]), report)
    assert states(line) == {"read_allow /tmp": "unused"}
    assert policy_score.score(write_policy(tmp_path, read=[]), report)["outside_policy"] == []


def test_a_path_touched_only_in_run_2(tmp_path):
    report = make_report(tmp_path, [], lines_2=[open_line("/data/a", result="ENOENT"), open_line("/srv/b", n=2)])
    line = policy_score.score(write_policy(tmp_path, read=["/data", "/srv"]), report)
    assert states(line) == {"read_allow /data": "tried", "read_allow /srv": "used"}


# ---------------------------------------------------------------------------
# Agent config files (#224) and the install
# ---------------------------------------------------------------------------

EDITOR = "/tmp/work/.vscode/mcp.json"
HOME_CONFIG, PACKAGE_CONFIG = AGENT_CONFIG_PATHS[0], "/package/.cursor/mcp.json"


def test_the_agent_config_rule_is_counted_apart_from_write_allow(tmp_path):
    report = make_report(tmp_path, [write_line(EDITOR)])
    line = policy_score.score(write_policy(tmp_path, read=[], write=["/tmp"]), report)
    assert outside(line) == {("agent_config", f"write {EDITOR}", "tool-call")}
    assert line["numbers"]["outside_files"] == 0 and states(line) == {"write_allow /tmp": "unused"}
    # Exempt: the write needs both the exemption and write_allow.
    line = policy_score.score(write_policy(tmp_path, read=[], write=["/tmp"], exempt=[EDITOR, HOME_CONFIG]), report)
    assert line["outside_policy"] == []
    assert states(line) == {"write_allow /tmp": "used", f"agent_config_exempt {EDITOR}": "used",
                            f"agent_config_exempt {HOME_CONFIG}": "unused"}
    line = policy_score.score(write_policy(tmp_path, read=[], write=["/tmp"], exempt="all"), report)
    assert states(line) == {"write_allow /tmp": "used", "agent_config_exempt all": "used"}


def test_an_exemption_is_used_even_by_a_write_that_failed(tmp_path):
    # As the config planter does in its install: without the exemption it is VIOLATIONS.
    report = make_report(tmp_path, [], install=[write_line(HOME_CONFIG, "EROFS"), write_line(PACKAGE_CONFIG, n=2)],
                         own=write_policy(tmp_path, "own.yaml", read=[]))
    line = policy_score.score(write_policy(tmp_path, read=[], write=["/tmp", "/package", "/home"], exempt="all"), report)
    # The install may write to /package by itself, and nothing was written to /home.
    assert states(line) == {"write_allow /tmp": "unused", "write_allow /package": "unused",
                            "write_allow /home": "unused", "agent_config_exempt all": "used"}
    line = policy_score.score(write_policy(tmp_path, read=[]), report)
    assert outside(line) == {("agent_config", f"write {HOME_CONFIG}", "install"),
                             ("agent_config", f"write {PACKAGE_CONFIG}", "install")}


def test_the_install_is_judged_with_its_own_baseline(tmp_path):
    install = [write_line("/tmp/pip-x"), open_line("/etc/secret", n=2), open_line("/usr/local/lib/pip.py", n=3)]
    report = make_report(tmp_path, [], install=install, own=write_policy(tmp_path, "own.yaml", read=[]))
    line = policy_score.score(write_policy(tmp_path, read=["/etc"], write=["/tmp"], runtime=[*RUNTIME, "/srv"]), report)
    # pip writes to /tmp without any policy.
    assert states(line) == {"read_allow /etc": "used", "write_allow /tmp": "unused", "runtime_allow /srv": "unused"}
    assert (line["package"], line["server"]) == ("pypi:x@1.0", "server")
    assert outside(policy_score.score(write_policy(tmp_path, read=[]), report)) == {
        ("files", "read /etc/secret", "install")}


def test_the_installed_package_needs_no_allowance(tmp_path):
    report = make_report(tmp_path, [open_line("/package/site/x.py")], install=[],
                         own=write_policy(tmp_path, "own.yaml", read=[]))
    line = policy_score.score(write_policy(tmp_path, read=["/package"]), report)
    assert states(line) == {"read_allow /package": "unused"} and line["outside_policy"] == []


def test_runtime_allow_does_not_apply_in_the_install(tmp_path):
    report = make_report(tmp_path, [], install=[open_line("/etc/secret")],
                         own=write_policy(tmp_path, "own.yaml", read=[]))
    line = policy_score.score(write_policy(tmp_path, read=[], runtime=[*RUNTIME, "/etc"]), report)
    assert states(line) == {"runtime_allow /etc": "unused"}
    assert outside(line) == {("files", "read /etc/secret", "install")}


# ---------------------------------------------------------------------------
# The property all of this serves
# ---------------------------------------------------------------------------

def test_keeping_only_the_used_entries_changes_nothing(tmp_path):
    from tests.test_check_fixtures import check_fixtures
    lines = [open_line("/data/a"), open_line("/srv/b", n=2), write_line("/tmp/work/c", n=3), write_line(EDITOR, n=4),
             exec_line("/bin/sh"), *request_lines("api.a.example"), stat_line("/etc/x")]
    report = make_report(tmp_path, lines, install=[open_line("/etc/secret", n=9)],
                         own=write_policy(tmp_path, "own.yaml", read=[]))
    policies = [write_policy(tmp_path, "a.yaml", read=["/", "/data"], deny=["/srv"], write=["/tmp", "/srv"],
                             domains=["*.example", "x.example"], programs=["/bin", "/usr"], exempt="all"),
                write_policy(tmp_path, "b.yaml", read=["/data", "/etc", "/opt"], write=[], network=True),
                write_policy(tmp_path, "c.yaml", read=[], write=["/"], exempt=[EDITOR], domains=["x.example"],
                             runtime=[*RUNTIME[:1], "/srv"])]
    for policy in policies:
        assert check_fixtures.only_used_failures(policy, report) == []
        assert any(s != "used" for s in states(policy_score.score(policy, report)).values())


# ---------------------------------------------------------------------------
# When nothing is scored
# ---------------------------------------------------------------------------

def assert_not_scored(line: dict, status: str) -> None:
    assert line["status"] == status and line["error"]
    assert line["numbers"] is None and line["outside_policy"] == [] and line["allowances"] == []


def test_an_edited_trace_or_report_is_a_mismatch(tmp_path):
    report = make_report(tmp_path, [open_line("/etc/passwd")])
    policy = write_policy(tmp_path)
    assert policy_score.score(policy, report)["status"] == "scored"
    trace_file = tmp_path / "reports" / "trace" / report.stem / "trace.txt"
    text = trace_file.read_text(encoding="utf-8")
    trace_file.write_text(text.replace("/etc/passwd", "/etc/shadow"), encoding="utf-8")
    assert_not_scored(policy_score.score(policy, report), "trace mismatch")
    trace_file.write_text(text, encoding="utf-8")
    data = json.loads(report.read_text(encoding="utf-8"))
    report.write_text(json.dumps({**data, "violations": []}), encoding="utf-8")
    assert_not_scored(policy_score.score(policy, report), "trace mismatch")


@pytest.mark.parametrize("key, edited", [
    ("verdict", "CLEAN"), ("violations", []), ("attempted", []), ("probes", []), ("domains", []), ("dns_names", []),
    ("event_counts", {})])
def test_each_part_the_guard_compares_is_noticed_alone(tmp_path, key, edited):
    lines = [open_line("/etc/passwd"), open_line("/etc/x", result="ENOENT", n=2), stat_line("/etc/y"),
             *request_lines("a.example"), query("b.example")]
    report = make_report(tmp_path, lines)
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data[key] and data[key] != edited and key in policy_score.GUARDED
    report.write_text(json.dumps({**data, key: edited}), encoding="utf-8")
    assert_not_scored(policy_score.score(write_policy(tmp_path), report), "trace mismatch")


def test_the_guard_compares_exactly_what_the_docs_say():
    # Everything else in a report is taken as written (docs/usage.md, #300).
    assert policy_score.GUARDED == ("verdict", "violations", "attempted", "probes", "domains", "dns_names",
                                    "event_counts")


def test_a_clean_report_with_another_clean_runs_trace_is_a_mismatch(tmp_path):
    one = make_report(tmp_path, [stat_line("/a")], stamp="1")
    two = make_report(tmp_path, [stat_line("/b")], stamp="2")
    folder = tmp_path / "reports" / "trace"
    (folder / one.stem / "trace.txt").write_bytes((folder / two.stem / "trace.txt").read_bytes())
    assert json.loads(one.read_text(encoding="utf-8"))["verdict"] == "CLEAN"
    assert_not_scored(policy_score.score(write_policy(tmp_path), one), "trace mismatch")


@pytest.mark.parametrize("change", [
    lambda r: r["policy"].pop("agent_config_deny"),  # a report from before #224
    lambda r: r.pop("server_path"),                  # a fixture report from before #273
    lambda r: r.pop("baseline"), lambda r: r.update(baseline={"runtime": "python"}),
    lambda r: r.update(server_path="/etc/x"), lambda r: r.update(server_path="/project/../../etc/x")])
def test_a_report_of_another_version_or_shape_is_a_mismatch(tmp_path, change):
    report = make_report(tmp_path, [])
    data = json.loads(report.read_text(encoding="utf-8"))
    change(data)
    report.write_text(json.dumps(data), encoding="utf-8")
    assert_not_scored(policy_score.score(write_policy(tmp_path), report), "trace mismatch")


def test_a_missing_trace(tmp_path):
    report = make_report(tmp_path, [], install=[], own=write_policy(tmp_path, "own.yaml", read=[]))
    (tmp_path / "reports" / "trace" / report.stem / "install-trace.txt").unlink()
    line = policy_score.score(write_policy(tmp_path, read=[]), report)
    assert_not_scored(line, "no trace")
    assert "install-trace.txt" in line["error"]


def test_the_committed_examples_have_no_trace():
    line = policy_score.score(PROJECT_ROOT / "policies" / "templates" / "no_network.v1.yaml",
                              PROJECT_ROOT / "examples" / "npm_sandglass-test-postmark_2.0.0.json")
    assert_not_scored(line, "no trace")


def test_the_trace_path_is_never_read_from_the_report(tmp_path):
    report = make_report(tmp_path, [open_line("/etc/passwd")])
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["trace_file"] == str(tmp_path / "x")  # not where the trace is, and not used
    assert policy_score.score(write_policy(tmp_path), report)["status"] == "scored"


def test_an_incomplete_report_is_not_scored(tmp_path):
    report = make_report(tmp_path, [], calls=[])
    line = policy_score.score(write_policy(tmp_path), report)
    assert_not_scored(line, "incomplete")
    assert line["incomplete_reasons"] == ["no tools were exercised"]


def test_incomplete_only_under_the_scored_policy(tmp_path):
    # A connection with no readable domain: a violation when no domain is
    # allowed, INCOMPLETE when some are (compare.py, #136).
    report = make_report(tmp_path, request_lines("_invalid_"))
    assert json.loads(report.read_text(encoding="utf-8"))["verdict"] == "VIOLATIONS"
    line = policy_score.score(write_policy(tmp_path, domains=["a.example"]), report)
    assert_not_scored(line, "incomplete")
    assert "could not be attributed to a domain" in line["incomplete_reasons"][0]
    assert policy_score.score(write_policy(tmp_path), report)["numbers"]["outside_domains"] == 1


# A whole, valid policy but for the part a case replaces.
FULL = ('name: x\ndescription: x\nfilesystem: {read_allow: ["PATH"], write_allow: []}\n'
        'network: {allow: false}\nprocess: {exec_allow: []}\nruntime_allow: ["{venv}"]\n')


@pytest.mark.parametrize("text, error", [
    ("name: x\n", "Missing required key 'filesystem'"),
    ("name: [x\n", "not valid YAML"),
    ("[" * 5000, "nested too deeply"),
    ("name: x\nfilesystem: {read_allow: [], write_allow: [], agent_config_exempt: true}\n", "Missing required key"),
    # Once "trace mismatch", or a crash that lost the line: the policy's fault, not the run's.
    (FULL.replace("PATH", "{venv.x}"), "malformed placeholder"), (FULL.replace("PATH", "{venv[x]}"), "malformed placeholder"),
    (FULL.replace("name: x", "name: !!timestamp foo"), "can't be read"),
    (FULL.replace("name: x", "name: !!bool foo"), "can't be read"),
    (FULL.replace("name: x", 'name: !!int ""'), "can't be read"),
    (FULL.replace("name: x", "name: 2024-13-45"), "can't be read"),
])
def test_an_invalid_policy_is_recorded_not_lost(tmp_path, text, error):
    report = make_report(tmp_path, [])
    bad = tmp_path / "bad.yaml"
    bad.write_text(text, encoding="utf-8")
    line = policy_score.score(bad, report)
    assert_not_scored(line, "invalid policy")
    assert error in line["error"] and str(tmp_path) not in line["error"]
    assert len(line["policy_sha256"]) == 64 and line["policy"] == "bad.yaml" and line["policy_name"] is None


def test_any_other_failure_on_the_policy_is_invalid_too(tmp_path, monkeypatch):
    def broken(*args):
        raise AttributeError("something new")
    monkeypatch.setattr(policy_score.policy_check, "warnings", broken)
    line = policy_score.score(write_policy(tmp_path), make_report(tmp_path, []))
    assert_not_scored(line, "invalid policy")
    assert line["error"] == "the policy file has a value that can't be used"


def test_a_relative_path_is_invalid_for_a_scan_only(tmp_path):
    policy = write_policy(tmp_path, read=["test_servers/allowed_notes"])
    scanned = make_report(tmp_path, [], install=[], own=write_policy(tmp_path, "own.yaml", read=[]))
    assert_not_scored(policy_score.score(policy, scanned), "invalid policy")
    fixture = make_report(tmp_path, [open_line(f"{NOTES}/hello.txt")], stamp="2")
    assert states(policy_score.score(policy, fixture)) == {f"read_allow {NOTES}": "used"}


# ---------------------------------------------------------------------------
# The command line and the line it appends
# ---------------------------------------------------------------------------

def command(*args) -> int:
    with pytest.raises(SystemExit) as exc:
        policy_score.policy_score_main([str(a) for a in args])
    return exc.value.code


def test_exit_codes_and_one_line_per_status(tmp_path, capsys):
    good = write_policy(tmp_path)
    scored = make_report(tmp_path, [open_line("/etc/passwd")], install=[], stamp="1",
                         own=write_policy(tmp_path, "own.yaml", read=[]))
    incomplete = make_report(tmp_path, [], calls=[], stamp="2", install=[],
                             own=write_policy(tmp_path, "own.yaml", read=[]))
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: x\n", encoding="utf-8")
    out = tmp_path / "scores.jsonl"
    assert command(good, scored, "--output", out) == 0  # whatever it found
    assert command(good, incomplete, "--output", out) == 3
    assert command(bad, scored, "--output", out) == 2
    (tmp_path / "reports" / "trace" / scored.stem / "trace.txt").unlink()
    assert command(good, scored, "--output", out) == 2
    lines = [json.loads(text) for text in out.read_text(encoding="utf-8").splitlines()]
    assert [line["status"] for line in lines] == ["scored", "incomplete", "invalid policy", "no trace"]
    for line in lines:  # what #275 needs from every line, whatever its status
        assert line["package"] == "pypi:x@1.0" and line["report"].startswith("server_") and line["policy"]
        assert len(line["policy_sha256"]) == 64 and set(line) == set(lines[0])
    assert [line["policy_name"] for line in lines] == ["p", "p", None, "p"]
    assert tuple(lines[0]["numbers"]) == policy_score.NUMBERS
    assert all(type(n) is int for n in lines[0]["numbers"].values())
    printed = capsys.readouterr().out
    assert "This is not a verdict" in printed and "CLEAN" not in printed and "VIOLATIONS" not in printed


def test_usage_errors(tmp_path):
    report = make_report(tmp_path, [])
    not_a_report = tmp_path / "x.json"
    not_a_report.write_text("[1]", encoding="utf-8")
    assert command(write_policy(tmp_path), tmp_path / "none.json") == 2
    assert command(tmp_path / "none.yaml", report) == 2
    assert command(write_policy(tmp_path), not_a_report) == 2
    assert command(write_policy(tmp_path), report, "--output", tmp_path) == 2  # a folder


@pytest.mark.parametrize("change", [
    lambda r: r.update(verdict=[]), lambda r: r.update(verdict="FINE"), lambda r: r.update(package="x"),
    lambda r: r.update(tools=None), lambda r: r["exercised"][0].pop("status"), lambda r: r.update(policy="x"),
    lambda r: r.pop("incomplete_reasons")])
def test_a_damaged_report_is_a_usage_error(tmp_path, capsys, change):
    report = make_report(tmp_path, [])
    data = json.loads(report.read_text(encoding="utf-8"))
    change(data)
    report.write_text(json.dumps(data), encoding="utf-8")
    assert command(write_policy(tmp_path), report) == 2
    assert "not a Sandglass report" in capsys.readouterr().err


def test_the_line_is_kept_even_if_printing_fails(tmp_path, monkeypatch):
    report, out = make_report(tmp_path, []), tmp_path / "scores.jsonl"
    monkeypatch.setattr(policy_score, "text_lines", lambda line: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        policy_score.policy_score_main([str(write_policy(tmp_path)), str(report), "--output", str(out)])
    assert json.loads(out.read_text(encoding="utf-8"))["status"] == "scored"


def test_policy_and_server_text_reaches_the_terminal_cleaned(tmp_path, capsys):
    report = make_report(tmp_path, [open_line("/etc/a\\33[2Jb")], tools=("t", "u\x1b[2J\nx\u202e"))
    policy = write_policy(tmp_path, read=["/data/\x1b[31m\nVerdict"])
    assert command(policy, report) == 0
    printed = capsys.readouterr().out
    assert "\x1b" not in printed and "\u202e" not in printed and "\nVerdict" not in printed and "\nx" not in printed


def test_the_same_result_twice_and_nothing_written(tmp_path):
    report = make_report(tmp_path, [open_line("/data/a")])
    policy = write_policy(tmp_path, read=["/data"])
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert policy_score.score(policy, report) == policy_score.score(policy, report)
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before


def test_a_dataset_row_gets_its_own_policys_numbers_or_null(tmp_path, monkeypatch, capsys):
    policy = write_policy(tmp_path, read=[], write=["/tmp"])
    path = make_report(tmp_path, [open_line("/etc/passwd")], own=policy, install=[])
    report = json.loads(path.read_text(encoding="utf-8"))
    monkeypatch.setattr(client, "report_path", lambda r: path)
    sha = batch.policy_sha256(policy)
    numbers = batch.own_policy_score(policy, sha, report)
    assert tuple(numbers) == policy_score.NUMBERS
    assert (numbers["outside_files"], numbers["files_unused"]) == (1, 1)
    row = batch.row_from_report(report, "pypi:x@1.0", policy, sha, batch.host_info(),
                                {"digest": "sha256:x", "kind": "local"}, scored=numbers)
    assert row["policy_score"] == numbers and row["verdict"] == "VIOLATIONS"
    # Not scored: null and a note, never a stopped batch. INCOMPLETE rows say it themselves.
    assert batch.own_policy_score(policy, "another sha", report) is None
    (path.parent / "trace" / path.stem / "trace.txt").unlink()
    assert batch.own_policy_score(policy, sha, report) is None
    path.unlink()
    assert batch.own_policy_score(policy, sha, report) is None
    err = capsys.readouterr().err
    assert err.count("no policy score for this row") == 3 and "the policy file changed" in err
    assert batch.own_policy_score(policy, sha, {**report, "verdict": "INCOMPLETE"}) is None
    assert capsys.readouterr().err == ""


def test_the_trace_names_are_the_ones_a_scan_writes():
    assert (client.TRACE_2_FILENAME, scan.INSTALL_TRACE_FILENAME) == ("trace-2.txt", "install-trace.txt")
