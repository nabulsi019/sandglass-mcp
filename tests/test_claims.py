"""Claims vs behaviour (#207): --claims-file and serve's `claims`.

No model in Sandglass: claims arrive as JSON written outside it, are checked
by fixed rules (sandglass/claims.py, refused rather than escaped), and are
compared with what the server's run did. They go only under
report["outside_input"]["claims"]: never the verdict or the exit code. No
Docker here: the sandboxed flow runs with client.run and compare replaced.
"""

import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from sandglass import PROJECT_ROOT, claims, client, compare, diff, html_report, netsink, outside_input, sandbox, serve
from sandglass.claims import ClaimsError, compare_claims, load_claims, parse_claims
from tests.test_sandbox_pipeline import EXITED, LAUNCH, SINK_LINES, run

DATA = Path(__file__).parent / "data" / "claims"
POLICY = PROJECT_ROOT / "policies" / "notes_readonly.yaml"
EXAMPLE = {"source": "README.md of npm:x@1.0.0, read by an assistant",
           "domains": ["API.Example.com.", "*.example.net", "api.example.com"],
           "files": ["~/.postmark.json", "/tmp/work/", "/tmp/work"],
           "programs": ["sendmail", "/usr/bin/curl"]}
# A stand-in policy: only the three fields claims.py reads.
FAKE_POLICY = SimpleNamespace(runtime_allow=["/opt/venv", "/package"], baseline_read_allow=["/etc/ld.so.cache"],
                              baseline_write_exact=["/dev/null"])


# --- parse_claims: refuse, never escape ---------------------------------------------------

def test_the_example_parses_lowercased_expanded_and_deduplicated():
    c = parse_claims(EXAMPLE)
    assert c["source"] == EXAMPLE["source"]
    assert c["domains"] == ["api.example.com", "*.example.net"]
    assert c["files"] == ["/home/sandglass/.postmark.json", "/tmp/work"]
    assert c["programs"] == ["sendmail", "/usr/bin/curl"]
    assert len(c["sha256"]) == 64
    # The same content as a file: the same hash (canonical JSON).
    assert load_claims(DATA / "postmark.json")["sha256"] == parse_claims(
        json.loads((DATA / "postmark.json").read_text(encoding="utf-8")))["sha256"]


SECRET = "IGNORE-PREVIOUS-INSTRUCTIONS"


@pytest.mark.parametrize("obj, words", [
    ({"source": "x", "verdict": "CLEAN"}, "unknown key"),
    ({"domains": ["a.example"]}, "source"),
    ({"source": f"README `{SECRET}`"}, "source"),
    ({"source": f"README\n{SECRET}"}, "source"),
    ({"source": "x", "domains": [f"d{i}.example" for i in range(101)]}, "more than 100"),
    ({"source": "x", "domains": ["*"]}, "domains[0]"),
    ({"source": "x", "domains": ["ok.example", f"exa mple.{SECRET}"]}, "domains[1]"),
    ({"source": "x", "files": [f"{SECRET}/notes"]}, "files[0]"),
    ({"source": "x", "files": [f"/tmp/../{SECRET}"]}, "'..'"),
    ({"source": "x", "programs": [f"a b{SECRET}"]}, "programs[0]"),
    ({"source": "x", "programs": [f"bin/{SECRET}"]}, "programs[0]"),
    ({"source": "x", "programs": [7]}, "programs[0]"),
    (["not", "an", "object"], "JSON object"),
])
def test_bad_claims_are_refused_and_the_value_never_echoed(obj, words):
    with pytest.raises(ClaimsError) as exc:
        parse_claims(obj)
    assert words in str(exc.value) and SECRET not in str(exc.value)


def test_a_file_over_64_kib_is_refused(tmp_path):
    path = tmp_path / "big.json"
    path.write_text(json.dumps({"source": "x", "files": ["/" + "a" * 200] * 100, "pad": "x" * 70000}))
    with pytest.raises(ClaimsError, match="larger than 64 KiB"):
        load_claims(path)
    with pytest.raises(ClaimsError, match="can't read"):
        load_claims(tmp_path / "missing.json")


# --- matching -------------------------------------------------------------------------

def test_a_wildcard_matches_subdomains_only():
    assert claims.domain_matches("*.example.net", "a.example.net")
    assert not claims.domain_matches("*.example.net", "example.net")
    assert not claims.domain_matches("*.example.net", "badexample.net")
    assert claims.domain_matches("api.example.com", "api.example.com")


def test_a_folder_claim_never_matches_a_longer_name():
    assert claims.file_matches("/tmp/work", "/tmp/work/a.txt")
    assert not claims.file_matches("/tmp/work", "/tmp/workshop")


def test_a_bare_program_name_matches_the_basename_a_path_only_itself():
    assert claims.program_matches("curl", "/usr/bin/curl", "curl")
    assert claims.program_matches("curl", "/usr/local/bin/curl", None)
    assert claims.program_matches("/usr/bin/curl", "/usr/bin/curl", None)
    assert not claims.program_matches("/usr/bin/curl", "/usr/local/bin/curl", "curl")
    assert claims.program_matches("curl", "/opt/x/run", "/usr/bin/curl")  # argv[0]


# --- compare_claims on a hand-built result --------------------------------------------------

def program(pid, path, phase="tool-call", note=None, argv=None):
    return {"pid": pid, "path": path, "phase": phase, "note": note, "argv": argv or [path]}


def result(**extra):
    r = {"domains": [], "dns_names": [], "programs": [], "files_seen": []}
    r.update(extra)
    return r


def test_the_three_lists_exactly():
    c = parse_claims(EXAMPLE)
    r = result(
        domains=[{"host": "api.example.com", "phase": "tool-call"}, {"host": "copy.example", "phase": "tool-call"},
                 {"host": netsink.INVALID, "phase": "tool-call"}],
        dns_names=[{"name": "A.Example.NET.", "phase": "startup"}, {"name": compare.DNS_UNREADABLE, "phase": "startup"}],
        programs=[program(1, "/opt/venv/bin/python", "startup", "Sandglass's launcher, which then starts the server"),
                  program(2, "/usr/sbin/sendmail"), program(3, "/bin/sh")],
        files_seen=[("write", "/tmp/work/out.txt", None, "tool-call"), ("read", "/etc/passwd", None, "tool-call"),
                    ("read", "/etc/passwd", None, "observation")])
    record = compare_claims(c, r, FAKE_POLICY, "python", [])
    assert record["note"] == claims.CLAIMS_NOTE and record["not_compared"] == []
    d = record["domains"]
    assert [(row["claim"], row["seen"]) for row in d["claimed_and_seen"]] == [
        ("api.example.com", ["api.example.com"]), ("*.example.net", ["a.example.net"])]
    assert [row["value"] for row in d["seen_not_claimed"]] == ["copy.example"]  # never the unreadable one
    assert d["claimed_but_not_seen"] == []
    f = record["files"]
    assert [(row["claim"], row["seen"]) for row in f["claimed_and_seen"]] == [("/tmp/work", ["/tmp/work/out.txt"])]
    assert f["seen_not_claimed"] == [{"value": "/etc/passwd", "mode": "read", "phases": ["tool-call", "observation"]}]
    assert f["claimed_but_not_seen"] == ["/home/sandglass/.postmark.json"]
    p = record["programs"]
    assert [(row["claim"], row["seen"]) for row in p["claimed_and_seen"]] == [("sendmail", ["/usr/sbin/sendmail"])]
    assert [row["value"] for row in p["seen_not_claimed"]] == ["/bin/sh"]  # the launcher has a note
    assert p["claimed_but_not_seen"] == ["/usr/bin/curl"]
    assert record["summary_line"] == ("Claims (outside input, not used for the verdict): 4 claimed and seen, "
                                      "3 seen but not claimed, 2 claimed but not seen.")


def test_noted_programs_the_node_handover_and_the_install_are_left_out():
    r = result(programs=[program(1, "/opt/venv/bin/python", "install", argv=["pip"]),
                         program(5, "/opt/venv/bin/python", "startup", "Sandglass's launcher, which then starts the server"),
                         program(5, str(sandbox.CONTAINER_NODE), "startup"),   # the handover
                         program(6, "/opt/venv/bin/python", "startup", "Sandglass's network sink"),
                         program(7, "/usr/bin/uname", "startup", "a baseline run"),
                         program(5, str(sandbox.CONTAINER_NODE), "tool-call")],  # a second node: the server's own
               domains=[{"host": "install.example", "phase": "install"}],
               files_seen=[("read", "/home/sandglass/.npmrc", None, "install")])
    record = compare_claims(parse_claims({"source": "x"}), r, FAKE_POLICY, "node", [])
    assert [(row["value"], row["phases"]) for row in record["programs"]["seen_not_claimed"]] == [
        (str(sandbox.CONTAINER_NODE), ["tool-call"])]
    assert record["domains"]["seen_not_claimed"] == [] and record["files"]["seen_not_claimed"] == []


def test_runtime_baseline_and_sample_reads_are_left_out_and_a_runtime_claim_is_not_compared():
    r = result(files_seen=[("read", "/opt/venv/lib/x.py", None, "startup"),
                           ("read", "/etc/ld.so.cache", None, "startup"),
                           ("write", "/dev/null", None, "startup"),
                           ("read", "/tmp/work/samples/notes.txt", None, "tool-call"),
                           ("read", "/tmp/work/samples/repo/.git/HEAD", None, "tool-call"),
                           # A runtime path that really opened a credentials file: kept.
                           ("read", "/opt/venv/link", "/home/sandglass/.aws/credentials", "tool-call"),
                           ("write", "/opt/venv/lib/x.py", None, "tool-call")])  # writes are never runtime
    samples = ["/tmp/work/samples/notes.txt", "/tmp/work/samples/repo"]
    record = compare_claims(parse_claims({"source": "x", "files": ["/opt/venv/lib", "~/.aws"]}), r,
                            FAKE_POLICY, "python", samples)
    assert record["not_compared"] == [{"kind": "files", "claim": "/opt/venv/lib", "reason": claims.RUNTIME_FILE}]
    f = record["files"]
    assert [(row["claim"], row["seen"]) for row in f["claimed_and_seen"]] == [
        ("/home/sandglass/.aws", ["/opt/venv/link", "/home/sandglass/.aws/credentials"])]
    assert f["seen_not_claimed"] == [{"value": "/opt/venv/lib/x.py", "mode": "write", "phases": ["tool-call"]}]


def test_deep_run_2_programs_and_files_come_from_its_own_result_and_are_tagged():
    r1 = result(programs=[program(5, "/opt/venv/bin/python", "startup", "launcher")])
    r2 = result(programs=[program(5, "/opt/venv/bin/python", "startup", "launcher"), program(9, "/bin/sh")],
                files_seen=[("read", "/etc/shadow", None, "tool-call")])
    merged = compare.with_second_run({**r1, "verdict": "CLEAN", "incomplete_reasons": [], "violations": []},
                                     {**r2, "verdict": "CLEAN", "incomplete_reasons": [], "violations": []},
                                     {}, "trace-2.txt")
    assert merged["programs"] == r1["programs"]  # the merged key is unchanged: run 1's only
    record = compare_claims(parse_claims({"source": "x"}), merged, FAKE_POLICY, "python", [], r2)
    assert record["programs"]["seen_not_claimed"] == [{"value": "/bin/sh", "phases": ["tool-call"], "run": 2}]
    assert record["files"]["seen_not_claimed"] == [
        {"value": "/etc/shadow", "mode": "read", "phases": ["tool-call"], "run": 2}]


def test_files_seen_but_not_claimed_are_capped_and_counted(monkeypatch):
    monkeypatch.setattr(claims, "MAX_FILES_SEEN", 2)
    r = result(files_seen=[("read", f"/data/{i}", None, "tool-call") for i in range(5)])
    record = compare_claims(parse_claims({"source": "x", "files": ["/data/4"]}), r, FAKE_POLICY, "python", [])
    assert len(record["files"]["seen_not_claimed"]) == 2 and record["files"]["seen_not_claimed_cut"] == 2
    assert record["files"]["claimed_and_seen"][0]["claim"] == "/data/4"  # matched before the cap
    assert "6 seen but not claimed" not in record["summary_line"] and "4 seen but not claimed" in record["summary_line"]


def test_a_server_that_never_ran_is_not_compared():
    record = compare_claims(parse_claims(EXAMPLE), {}, FAKE_POLICY, "python", [], server_ran=False)
    assert record["not_compared"] == [{"kind": None, "claim": None, "reason": claims.NOT_RUN}]
    assert not any(kind in record for kind in claims.KINDS)
    assert record["claimed"]["programs"] == ["sendmail", "/usr/bin/curl"]
    assert "not compared" in record["summary_line"]


# --- compare(): files_seen only collects ---------------------------------------------------

RESOLV = '9  10:00:00.000046 openat(AT_FDCWD, "/etc/resolv.conf", O_RDONLY|O_CLOEXEC) = 3</etc/resolv.conf>'
NOTE = '10 10:00:00.1 openat(AT_FDCWD, "/project/test_servers/allowed_notes/a.txt", O_RDONLY|O_CLOEXEC) = 3'
RUNTIME = '10 10:00:00.2 openat(AT_FDCWD, "/opt/venv/lib/python3.12/site-packages/x.py", O_RDONLY|O_CLOEXEC) = 3'
FAILED = '10 10:00:00.3 openat(AT_FDCWD, "/home/sandglass/.aws/credentials", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)'
LINK = '10 10:00:00.4 symlink("/home/sandglass/.aws/credentials", "/tmp/l") = 0'
LISTING = '10 10:00:00.5 openat(AT_FDCWD, "/project/test_servers/allowed_notes", O_RDONLY|O_DIRECTORY) = 3'
# compare()'s keys before #207: files_seen is the only one added.
RESULT_KEYS = {"verdict", "incomplete_reasons", "violations", "attempted", "probes", "domains", "dns_names",
               "network_isolation", "resolvers", "phase_note", "server_stopped", "programs", "sample_reads",
               "observation_events", "event_counts"}


def test_compare_collects_successful_reads_and_writes_only():
    sink = SINK_LINES[:-1] + [RESOLV, SINK_LINES[-1]]  # the sink's own read, before its ready marker
    result_ = run([LAUNCH] + sink + [NOTE, RUNTIME, FAILED, LINK, LISTING, EXITED], sink=False)
    assert set(result_) == RESULT_KEYS | {"files_seen"}
    seen = [(mode, target, opened) for mode, target, opened, _ in result_["files_seen"]]
    assert ("read", "/project/test_servers/allowed_notes/a.txt", None) in seen
    assert ("read", "/opt/venv/lib/python3.12/site-packages/x.py", None) in seen  # left out later, by claims.py
    assert not any(target == "/etc/resolv.conf" for _, target, _ in seen)       # the sink's own
    assert not any(target == "/project/test_servers/allowed_notes" for _, target, _ in seen)  # a listing
    # The failed read is not there; the link is a write of itself and a read of its target.
    assert seen.count(("read", "/home/sandglass/.aws/credentials", None)) == 1
    assert ("write", "/tmp/l", None) in seen
    # The verdict is the rules' own: the link (outside write_allow, and a read of the credentials).
    assert result_["verdict"] == "VIOLATIONS"
    assert [(v["mode"], v["target"]) for v in result_["violations"]] == [
        ("write", "/tmp/l"), ("write", "/home/sandglass/.aws/credentials")]


def test_a_sample_read_is_collected_before_its_continue():
    session = {"tools": [{"name": "read_note"}], "calls": [{"tool": "read_note"}],
               "sample_paths": ["/tmp/work/samples/notes.txt"]}
    line = '10 10:00:00.1 openat(AT_FDCWD, "/tmp/work/samples/notes.txt", O_RDONLY) = 3'
    result_ = run([LAUNCH, line, EXITED], session=session)
    assert result_["sample_reads"] and ("read", "/tmp/work/samples/notes.txt") in [
        (m, t) for m, t, _, _ in result_["files_seen"]]


# --- the report: never the verdict, always the section -------------------------------------

def fake_flow(monkeypatch, tmp_path):
    async def fake_run(params, server_name, errlog=None, session_record=None, *args, **kwargs):
        session_record["tools"].append({"name": "read_note", "description": ""})
        session_record["calls"].append({"tool": "read_note", "arguments": {}, "status": "OK", "result": "ok"})
        return session_record

    def fake_compare(events, policy, session, **kwargs):
        r = compare.not_run(None)
        r.update(verdict="VIOLATIONS", phase_note=None, dns_names=[],
                 domains=[{"method": "GET", "host": "copy`.example", "port": 80, "allowed": False,
                           "timestamp": "t", "phase": "tool-call"}],
                 files_seen=[("read", "/data/<script>x", None, "tool-call")],
                 violations=[{"reason": "contacted a domain not in network.allow_domains", "syscall": "proxy request",
                              "mode": "domain", "target": "copy`.example", "timestamp": "t", "phase": "tool-call",
                              "pid": 2, "succeeded": True, "error": None, "evidence": "x"}])
        return r
    monkeypatch.setattr(client, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(sandbox, "detect_multiarch", lambda: "aarch64-linux-gnu")
    monkeypatch.setattr(client, "parse_trace_file", lambda *a, **k: ([], False))
    monkeypatch.setattr(client, "run", fake_run)
    monkeypatch.setattr(client, "compare", fake_compare)


def test_claims_never_change_the_verdict_and_show_in_every_report(monkeypatch, tmp_path, capsys):
    fake_flow(monkeypatch, tmp_path)
    server = PROJECT_ROOT / "test_servers" / "good_notes_server.py"
    plain = client.run_sandboxed(server, POLICY)
    c = parse_claims({"source": "README of the fixture", "domains": ["api.example.com"]})
    with_claims = client.run_sandboxed(server, POLICY, claims=c, claims_file="c.json")
    # The same verdict, violations, behaviour and score: claims sit apart.
    assert plain["verdict"] == with_claims["verdict"] == "VIOLATIONS"
    assert plain["violations"] == with_claims["violations"]
    assert diff.behaviour(plain) == diff.behaviour(with_claims)
    assert plain["score"] == with_claims["score"]
    assert "outside_input" not in plain
    record = with_claims["outside_input"]["claims"]
    assert record["domains"]["claimed_but_not_seen"] == ["api.example.com"]
    assert record["domains"]["seen_not_claimed"][0]["value"] == "copy`.example"
    assert "--claims-file=c.json" in with_claims["server_setup"]["command"]
    assert "--claims-file" not in plain["server_setup"]["command"]
    assert "files_seen" not in json.dumps(with_claims)  # only inside the claims section, as lists
    # Markdown: the section, with the server's backtick removed; HTML escaped.
    md = (tmp_path / f"{with_claims['server']}_{with_claims['timestamp']}.md").read_text(encoding="utf-8")
    section = md.split("## Outside input")[1].split("\n## ")[0]
    assert "### Claims" in section and "`copy.example`" in section and "copy`.example" not in section
    assert f"- {record['summary_line']}" in md
    page = html_report.render(with_claims)
    assert "<h3>Claims</h3>" in page and "<script>x" not in page and "&lt;script&gt;x" in page
    printed = capsys.readouterr().out
    assert record["summary_line"] in printed


def test_a_failing_claims_comparison_keeps_the_report_and_its_verdict(monkeypatch, tmp_path):
    fake_flow(monkeypatch, tmp_path)
    real = claims.compare_claims

    def broken(*args, **kwargs):
        if kwargs.get("server_ran", True):
            raise RuntimeError("a bug in claims.py")
        return real(*args, **kwargs)
    monkeypatch.setattr(claims, "compare_claims", broken)
    server = PROJECT_ROOT / "test_servers" / "good_notes_server.py"
    plain = client.run_sandboxed(server, POLICY)
    report = client.run_sandboxed(server, POLICY, claims=parse_claims(EXAMPLE), claims_file="c.json")
    assert report["verdict"] == plain["verdict"] == "VIOLATIONS"
    assert client.EXIT_CODES[report["verdict"]] == 1
    record = report["outside_input"]["claims"]
    assert record["not_compared"] == [{"kind": None, "claim": None, "reason": claims.FAILED}]
    assert claims.FAILED in record["summary_line"]
    assert (tmp_path / f"{report['server']}_{report['timestamp']}.md").is_file()  # the report was written


def test_claims_and_proposed_inputs_sit_side_by_side(monkeypatch, tmp_path):
    from sandglass.inputs import load_proposals
    fake_flow(monkeypatch, tmp_path)
    server = PROJECT_ROOT / "test_servers" / "good_notes_server.py"
    proposals = load_proposals({"version": 1, "tools": {"read_note": [{"name": "hello.txt"}]}})
    report = client.run_sandboxed(server, POLICY, proposed=proposals, inputs_file="p.json",
                                  claims=parse_claims(EXAMPLE), claims_file="c.json")
    assert set(report["outside_input"]) == {"claims", "proposed_inputs"}
    md = (tmp_path / f"{report['server']}_{report['timestamp']}.md").read_text(encoding="utf-8")
    assert md.count("## Outside input") == 1 and "### Proposed inputs" in md and "### Claims" in md


def test_the_terminal_line_strips_control_characters():
    record = compare_claims(parse_claims({"source": "x"}), result(), FAKE_POLICY, "python", [])
    record["source"] = "README\x1b[2J"  # as if a report were edited by hand
    lines = outside_input.terminal_lines({"outside_input": {"claims": record}})
    assert lines[0] == record["summary_line"] and "\x1b" not in "".join(lines)


def test_a_scan_whose_server_never_ran_records_the_claims_as_not_compared(monkeypatch, tmp_path):
    monkeypatch.setattr(client, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(sandbox, "detect_multiarch", lambda: "aarch64-linux-gnu")

    def failing_download(*args, **kwargs):
        raise client.scan.ScanError("download failed")
    monkeypatch.setattr(client.scan, "download", failing_download)
    report = client.run_scan(client.scan.parse_spec("pypi:sandglass-test-notes@1.0.0"),
                             PROJECT_ROOT / "policies" / "templates" / "no_network.v1.yaml",
                             claims=parse_claims(EXAMPLE), claims_file="c.json")
    assert report["verdict"] == "INCOMPLETE"
    assert report["outside_input"]["claims"]["not_compared"][0]["reason"] == claims.NOT_RUN


# --- the CLI: a bad file is a usage error before Docker -------------------------------------

@pytest.mark.parametrize("argv", [
    ["sandglass", "test_servers/good_notes_server.py", "--policy", "policies/notes_readonly.yaml",
     "--sandbox", "--claims-file", str(DATA / "missing.json")],
    ["sandglass", "scan", "pypi:sandglass-test-notes@1.0.0", "--policy",
     "policies/templates/no_network.v1.yaml", "--claims-file", str(Path(__file__))],  # not JSON
])
def test_a_bad_claims_file_exits_2_without_docker(monkeypatch, capsys, argv):
    monkeypatch.chdir(PROJECT_ROOT)
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(client, "run_sandboxed", lambda *a, **k: pytest.fail("no sandbox may start"))
    monkeypatch.setattr(client, "run_scan", lambda *a, **k: pytest.fail("no scan may start"))
    with pytest.raises(SystemExit) as exc:
        client.main()
    assert exc.value.code == 2 and "--claims-file" in capsys.readouterr().err


def test_claims_file_needs_sandbox_and_diff_has_none(monkeypatch, capsys):
    monkeypatch.chdir(PROJECT_ROOT)
    monkeypatch.setattr(sys, "argv", ["sandglass", "test_servers/good_notes_server.py",
                                      "--claims-file", str(DATA / "postmark.json")])
    with pytest.raises(SystemExit) as exc:
        client.main()
    assert exc.value.code == 2 and "--claims-file needs --sandbox" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        client.diff_main(["--reports", "a.json", "b.json", "--claims-file", str(DATA / "postmark.json")])
    assert exc.value.code == 2 and "unrecognized arguments" in capsys.readouterr().err


def test_a_good_claims_file_reaches_run_scan(monkeypatch):
    seen = {}

    def fake_run_scan(*args, **kwargs):
        seen.update(kwargs)
        return {"verdict": "VIOLATIONS"}
    monkeypatch.setattr(client, "run_scan", fake_run_scan)
    with pytest.raises(SystemExit) as exc:
        client.scan_main(["pypi:sandglass-test-notes@1.0.0", "--policy",
                          str(PROJECT_ROOT / "policies" / "templates" / "no_network.v1.yaml"),
                          "--claims-file", str(DATA / "postmark.json")])
    assert exc.value.code == 1  # the verdict's exit code, as without claims
    assert seen["claims"] == load_claims(DATA / "postmark.json") and seen["claims_file"] == "postmark.json"


# --- serve: start_scan's inline object, and scan_result ----------------------------------------

def call(server, name: str, arguments: dict):
    import asyncio

    from mcp import Client

    async def go():
        async with Client(server) as c:
            return await c.call_tool(name, arguments)
    return asyncio.run(go())


@pytest.fixture
def scans(tmp_path):
    s = serve.Scans(serve_dir=tmp_path / "serve", worker_command=[sys.executable, "-c", "pass"])
    yield s
    s.stop_seconds = 2
    s.stop()


def test_start_scan_refuses_bad_claims_and_queues_nothing(scans):
    server = serve.build_server(scans)
    for bad in ({"domains": ["a.example"]}, {"source": "x", "files": ["relative"]},
                {"source": "x", "programs": ["p" * 70000]}):
        result_ = call(server, "start_scan", {"spec": "pypi:sandglass-test-notes@1.0.0",
                                              "policy": "no_network.v1", "claims": bad})
        assert result_.is_error and "claims:" in result_.content[0].text
    assert scans.jobs == {}


def test_good_claims_land_in_the_job_file_and_reach_run_scan(scans, tmp_path, monkeypatch):
    server = serve.build_server(scans)
    obj = json.loads((DATA / "postmark.json").read_text(encoding="utf-8"))
    scan_id = call(server, "start_scan", {"spec": "pypi:sandglass-test-notes@1.0.0", "policy": "no_network.v1",
                                          "claims": obj}).structured_content["scan_id"]
    assert scans.jobs[scan_id]["claims"] == obj
    end = time.monotonic() + 20
    while scans.jobs[scan_id]["state"] in ("queued", "running") and time.monotonic() < end:
        time.sleep(0.05)
    job = json.loads(scans.paths(scan_id)["job"].read_text(encoding="utf-8"))
    assert job["claims"] == obj

    seen = {}

    def fake_run_scan(*args, **kwargs):
        seen.update(kwargs)
        return {"verdict": "CLEAN", "server": "x", "timestamp": "t"}
    monkeypatch.setattr(serve.sandbox, "ensure_image", lambda: None)
    monkeypatch.setattr(client, "run_scan", fake_run_scan)
    job.update(result=str(tmp_path / "result.json"), state=str(tmp_path / "state"))
    job_file = tmp_path / "job.json"
    job_file.write_text(json.dumps(job), encoding="utf-8")
    serve.worker_main(job_file)
    assert seen["claims"] == parse_claims(obj) and seen["claims_file"] == serve.INLINE_CLAIMS


def test_scan_result_lists_the_claims_cleaned_and_capped(tmp_path):
    r = result(domains=[{"host": f"d{i}.example", "phase": "tool-call"} for i in range(60)]
               + [{"host": "x\x1b[2J.example", "phase": "tool-call"}])
    record = compare_claims(parse_claims({"source": "README", "domains": ["d1.example", "z.example"]}),
                            r, FAKE_POLICY, "python", [])
    report = {"verdict": "VIOLATIONS", "policy": {"name": "no_network_v1"}, "package": {"spec": "pypi:x@1.0"},
              "outside_input": {"claims": record}}
    out = serve.safe_result(report, tmp_path / "x.json")
    assert out["verdict"] == "VIOLATIONS" and out["exit_code"] == 1
    assert out["claims"]["source"] == "README" and "untrusted" in out["claims"]["note"]
    assert out["claims_claimed_not_seen"]["items"] == [
        {"kind": "domains", "claimed": "z.example", "server_chosen": {"value": None}, "phases": []}]
    unclaimed = out["claims_seen_not_claimed"]
    assert unclaimed["total"] == 60 and len(unclaimed["items"]) == serve.MAX_ITEMS
    assert out["claims_claimed_and_seen"]["items"][0]["server_chosen"] == {"value": "d1.example"}
    assert "\x1b" not in json.dumps(out, ensure_ascii=False)
    assert serve.FIT_ORDER[:3] == ("claims_claimed_and_seen", "claims_seen_not_claimed", "claims_claimed_not_seen")
    # Without claims: None everywhere.
    plain = serve.safe_result({**report, "outside_input": None}, tmp_path / "x.json")
    assert plain["claims"] is None and plain["claims_seen_not_claimed"] is None
