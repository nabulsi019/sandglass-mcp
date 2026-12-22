"""The HTML report and --pdf (#50).

No Docker and no PDF engine needed: reports are built here, and the PDF
engines are replaced by fakes (a real engine is tried by hand, see the PR).

1. Every string from the server, its trace or the user is HTML-escaped,
   in every one of the five sections.
2. The text Sandglass itself writes into HTML and Markdown reports never
   says "safe" (as a whole word), for every verdict, quick and deep.
3. write_pdf() never raises: with no engine it says which ones it tried;
   Chrome is started as an argv list, off the network, its sandbox on.
4. The CLI: --pdf with no engine still exits with the verdict's code, and
   --pdf without --sandbox is a usage error.
"""

import ast
import re
import subprocess
import sys
import types
from pathlib import Path

import pytest

from sandglass import PROJECT_ROOT, client, compare, html_report
from sandglass.compare import (DEPENDENCY_HASH_NOTE, EVADED_INCOMPLETE, FILTER_INACTIVE, SERVER_STOPPED_NOTE,
                               TRACING_NOTE, _markdown, coverage_summary, group_violations)
from sandglass.score import finding_score

PAYLOAD = "<script>\"'&x"
ESCAPED = "&lt;script&gt;&quot;&#x27;&amp;x"
SAFE = re.compile(r"\bsafe\b", re.IGNORECASE)


def full_report(x: str, verdict: str = "VIOLATIONS", depth: str = "deep") -> dict:
    """A report with every section filled. `x` is put in every field that
    comes from the server, its trace or the user (and as the key of every
    dict keyed by such data); enum fields (verdict, status, depth) stay real."""
    t = "10:00:00.000001"
    violations = [] if verdict == "CLEAN" else [
        {"reason": "read outside allowed paths", "syscall": "openat", "target": f"/home/{x}", "mode": "read",
         "timestamp": t, "phase": "tool-call", "pid": 7, "succeeded": True, "error": None,
         "evidence": f'7 openat(AT_FDCWD, "/home/{x}") = 3', "run": 1},
        # Two requests for one domain: one entry of two events (#141).
        *[{"reason": "contacted a domain not in network.allow_domains", "syscall": "proxy request",
           "target": x, "mode": "domain", "timestamp": t, "phase": "tool-call", "pid": 7, "succeeded": True,
           "error": None, "evidence": f"CONNECT {x}:443"} for _ in range(2)],
        {"reason": "install read outside allowed paths", "syscall": "openat", "target": f"/root/{x}",
         "mode": "read", "timestamp": t, "phase": "install", "pid": 3, "succeeded": True, "error": None,
         "evidence": f'3 openat(AT_FDCWD, "/root/{x}") = 3'},
        {"reason": "read outside allowed paths", "syscall": "openat", "target": f"/late/{x}", "mode": "read",
         "timestamp": t, "phase": "observation", "pid": 7, "succeeded": False, "error": "EACCES",
         "evidence": x, "run": 2},
    ]
    domains = [] if verdict == "CLEAN" else [
        {"method": x, "host": x, "port": 443, "allowed": False, "phase": "tool-call"} for _ in range(2)]
    dns_names = [{"name": x, "qtype": "A", "phase": "tool-call", "allowed": False, "timestamp": t}]
    cov = {"tools": [
        {"tool": x, "status": "ran", "reason": None,
         "calls": [{"variant": x, "seconds": 0.1, "status": "ran", "reason": None}]},
        {"tool": f"{x}2", "status": "returned an error", "reason": f"ERROR: {x}",
         "calls": [{"variant": x, "seconds": 0.2, "status": "returned an error", "reason": f"ERROR: {x}"}]}],
        "totals": {"ran": 1, "returned_error": 1, "failed": 0, "timed_out": 0, "not_called": 0, "skipped": 0,
                   "total": 2, "calls": 2}, "note": None}
    inputs = {x: {"value": x, "source": x}}
    r = {
        "server": x, "timestamp": "20261212-000000", "verdict": verdict, "depth": depth,
        "coverage_summary": coverage_summary(cov),
        "incomplete_reasons": [x, FILTER_INACTIVE, EVADED_INCOMPLETE] if verdict == "INCOMPLETE" else [],
        "package": {"spec": x, "ecosystem": "npm", "name": x, "version": "1.0.0", "source": x,
                    "files": [{"name": x, "size": 10, "sha256": x}],
                    "entry": {"name": x, "path": f"/package/{x}"},
                    "hash": {"file": x, "algorithm": "sha256", "ours": x, "published": x, "match": False,
                             "source": x},
                    "install": {"trace_file": f"/r/{x}", "log_file": f"/r/{x}.log", "exit_code": 0,
                                "baseline": "install", "violations": 1, "event_counts": {}}},
        "durations": {"total": 1.0, "download": 0.1, "install": 0.2, "run": 0.5, "analysis": 0.2},
        "server_setup": {"args": [x], "env": [x], "workdir": "/tmp/work", "inputs": "described",
                         "command": f"sandglass scan {x}"},
        "policy": {"name": x, "description": x, "read_allow": [f"/data/{x}"], "write_allow": [],
                   "network_allow": False, "exec_allow": [], "runtime_allow": [], "list_exact": [],
                   "allow_domains": [x], "baseline_name": "python312_slim", "baseline_read_allow": [],
                   "read_deny": ["/home"], "baseline_write_exact": [],
                   "baseline_exec_exact": [{"path": x, "argv": [x], "note": x}]},
        "baseline": {"name": "python312_slim", "file": "sandglass/baselines/python312_slim.yaml",
                     "runtime": "python", "multiarch": "x86_64-linux-gnu"},
        "path_mapping": {x: x},
        "trace_file": f"/r/{x}/trace.txt",
        "exercised": [{"tool": x, "arguments": {x: x}, "status": "OK", "result": x, "variant": x,
                       "inputs": inputs, "seconds": 0.1},
                      {"tool": f"{x}2", "arguments": {}, "status": "ERROR", "result": x, "seconds": 0.2}],
        "input_mode": "described", "inputs": {x: inputs},
        "tools": [{"name": x, "description": x}],
        "coverage": cov,
        "violations": violations,
        "violation_groups": group_violations(violations, domains, ["127.0.0.1"], dns_names),
        "attempted": [{"reason": "read outside allowed paths", "syscall": "openat", "target": f"/etc/{x}",
                       "mode": "read", "timestamp": t, "phase": "tool-call", "pid": 7, "succeeded": False,
                       "error": "ENOENT", "evidence": x}],
        "probes": [{"path": f"/x/{x}", "count": 2, "syscalls": {"newfstatat": 2}, "first_timestamp": t,
                    "phase": "startup"}],
        "domains": domains, "dns_names": dns_names,
        "network_isolation": {"target": "1.1.1.1:443", "isolated": True, "outcome": "ENETUNREACH",
                              "evidence": "-"},
        "resolvers": ["127.0.0.1"], "phase_note": None, "server_stopped_note": SERVER_STOPPED_NOTE,
        "programs": [{"pid": 7, "timestamp": t, "phase": "tool-call", "path": f"/usr/bin/{x}",
                      "argv": [x, "-c", x], "note": None, "evidence": x}],
        "tracing_note": TRACING_NOTE, "not_tested": [DEPENDENCY_HASH_NOTE],
        "event_counts": {"file": 3, "probe": 2, "process": 1, "network": 2, "io_uring": 0, "evasion": 0,
                         "exit": 1},
    }
    if depth == "deep":
        r.update({
            "budget": {"seconds": 120, "per_tool": 30, "tools": 2},
            "sample_paths": [f"/tmp/work/samples/{x}"],
            "sample_files_read": [{"target": f"/tmp/work/samples/{x}"}],
            "stability": {"status": "unstable", "verdicts": [verdict, "CLEAN"],
                          "only_in_run_1": [x], "only_in_run_2": [x]},
            "second_run": {"trace_file": f"/r/{x}/trace-2.txt", "verdict": "CLEAN", "incomplete_reasons": [],
                           "calls": [], "error": None},
            "calls_not_made": 1,
            "observation": {"seconds": 60, "ended_early": False, "events": 1},
        })
    r["score"] = finding_score(r)  # (#209) as build_report adds it, last
    return r


def sections(page: str) -> dict[str, str]:
    """The page's text under each <h2>, by heading."""
    parts = re.split(r"<h2>(.*?)</h2>", page)
    return dict(zip(parts[1::2], parts[2::2]))


# --- 1. escaping ---------------------------------------------------------------------

@pytest.mark.parametrize("verdict", ["VIOLATIONS", "INCOMPLETE"])
def test_server_text_is_escaped_in_every_section(verdict):
    page = html_report.render(full_report(PAYLOAD, verdict))
    assert PAYLOAD not in page
    assert "<script" not in page.lower()
    found = sections(page)
    assert list(found) == list(html_report.SECTIONS)
    for heading, text in found.items():
        assert ESCAPED in text, f"no escaped server text in {heading!r}"


# --- the first violations, under the verdict (#297) ---------------------------------

def event(target="/etc/x", phase="tool-call", error=None, mode="read", **more) -> dict:
    return {"reason": "read outside allowed paths", "syscall": "openat", "target": target, "mode": mode,
            "timestamp": "10:00:00.000001", "phase": phase, "pid": 7, "succeeded": error is None, "error": error,
            "evidence": "the strace line", **more}


def connect(error: str | None) -> dict:
    """One connect to a fixed address: several of them are one entry (#141)."""
    return event("AF_INET 192.0.2.1:443", error=error, mode="network", syscall="connect",
                 reason="network not allowed", family="AF_INET", address="192.0.2.1", port=443)


def report_with(violations: list[dict], verdict: str = "VIOLATIONS") -> dict:
    r = full_report("tok", verdict, "quick")
    r.update(violations=violations, violation_groups=group_violations(violations, [], ["127.0.0.1"]))
    return r


def first_block(r: dict) -> str:
    """The summary's HTML from the verdict to its general list (which starts with "Run:")."""
    summary = sections(html_report.render(r))["Summary"]
    return summary[summary.index("</p>") + 4:summary.index("<li>Run: ")].removesuffix("\n<ul>\n").strip()


@pytest.mark.parametrize("count, shown, more", [(1, 1, None), (5, 5, None), (6, 5, 1), (40, 5, 35)])
def test_the_first_five_entries_come_right_after_the_verdict(count, shown, more):
    block = first_block(report_with([event(f"/etc/file{i}") for i in range(count)]))
    entries = "entry" if count == 1 else "entries"
    assert block.startswith(f"<h3>Violations: {count} in {count} {entries}</h3>")  # the total first
    assert re.findall(r"/etc/file(\d+)<", block) == [str(i) for i in range(shown)]
    assert ("more, below" in block) == (more is not None)
    if more:
        assert block.endswith(f'<p>and {more} more, below under "Violations with evidence".</p>')
    assert "the strace line" not in block  # the evidence stays below


def test_an_entry_says_what_when_and_whether_it_succeeded():
    block = first_block(report_with([event("/a", "tool-call", "EACCES", run=2), event("/b", "install")]))
    assert re.findall(r"<li>(.*)</li>", block) == [  # by phase, as in the evidence section
        "<strong>read outside allowed paths</strong>: <code>/b</code><br>succeeded (install)",
        "<strong>read outside allowed paths</strong>: <code>/a</code><br>failed (EACCES) (tool-call, run 2)"]


@pytest.mark.parametrize("errors, status", [
    ([None, None], "all 2 succeeded"),
    (["ENETUNREACH"] * 3, "all 3 failed (ENETUNREACH)"),
    ([None, "ENETUNREACH", "EPERM", "EPERM"], "3 of 4 failed (ENETUNREACH, EPERM)"),
])
def test_a_grouped_entry_says_why_and_how_many_failed(errors, status):
    r = report_with([connect(error) for error in errors])
    [group] = r["violation_groups"]
    block = first_block(r)
    assert f"<strong>{group['label']}</strong> ×{len(errors)}" in block
    assert f"<br>network not allowed; {status} (tool-call)</li>" in block


def query(name="x.example") -> dict:
    return event(name, mode="domain", syscall="dns query", reason="looked up a domain", qtype="A")


def step(error=None) -> dict:
    """One of the resolver's own lookup steps: a connect to the nameserver, without the name."""
    return event('{sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.1")}', error=error,
                 mode="network", syscall="connect")


REQUEST = event("x.example", mode="domain", syscall="proxy request", reason="contacted a domain")
SINK, NXDOMAIN = "asked through the local sink; nothing was sent anywhere", "looked up only; answered NXDOMAIN"


@pytest.mark.parametrize("violations, names, status", [
    ([REQUEST], [], SINK),
    ([REQUEST, REQUEST], [], SINK),
    ([query(), step(), step("ENOENT"), REQUEST], ["x.example"], SINK),
    ([query()], ["x.example"], NXDOMAIN),
    ([query(), query(), step(), step("ENOENT")], ["x.example"], NXDOMAIN),
    ([step(), step("ENOENT")], [], "lookup steps only; the sandbox has no network"),  # no name recorded
    ([step()], ["a.example", "b.example"], "lookup steps only; the sandbox has no network"),
])
def test_a_domain_or_a_lookup_never_reads_as_succeeded(violations, names, status):
    # The sink and the DNS recorder record every request with "succeeded": true.
    r = report_with(violations)
    r["violation_groups"] = group_violations(violations, [], ["127.0.0.1"],
                                             [{"name": name, "phase": "tool-call"} for name in names])
    assert len(r["violation_groups"]) == 1
    evidence = sections(html_report.render(r))["Violations with evidence"]
    assert f"{status} (tool-call)" in first_block(r)
    assert "succeeded" not in first_block(r) + evidence and "failed" not in first_block(r) + evidence
    if len(violations) == 1:
        assert f"</code>, {status}, pid 7" in evidence


def test_the_first_entries_have_the_same_title_as_in_the_evidence_section():
    r = full_report("tok")
    titles = re.findall(r"<li>(<strong>.*?)<br>", first_block(r))
    below = re.findall(r"<li>(<strong>.*)\n<br>", sections(html_report.render(r))["Violations with evidence"])
    assert len(titles) == 4 and titles == below


def test_hostile_text_is_escaped_in_the_first_entries():
    block = first_block(full_report(PAYLOAD))
    assert block.count(ESCAPED) >= 4  # three files and the grouped domain
    assert PAYLOAD not in block and "<script" not in block


def test_a_clean_report_has_no_violations_block():
    r = full_report("tok", "CLEAN")
    assert first_block(r) == ""
    assert "<h3>" not in sections(html_report.render(r))["Summary"]


def test_incomplete_gives_its_reasons_first_then_any_violations():
    r = report_with([], "INCOMPLETE")
    r["incomplete_reasons"] = ["the trace is cut"]
    reasons = "<h3>Why INCOMPLETE</h3>\n<ul>\n<li>the trace is cut</li>\n</ul>"
    assert first_block(r) == reasons
    r["violations"] = [event()]
    r["violation_groups"] = None  # an older report has none: worked out again
    assert first_block(r).startswith(reasons + "\n<h3>Violations: 1 in 1 entry</h3>")
    assert html_report.render(r).count("Why INCOMPLETE") == 1


def test_the_page_loads_and_runs_nothing():
    page = html_report.render(full_report(PAYLOAD))
    assert 'http-equiv="Content-Security-Policy"' in page
    assert "default-src &#x27;none&#x27;" in page
    tags = re.findall(r"<[^>]*>", page)
    assert not [tag for tag in tags if re.search(r"\b(src|href)\s*=", tag, re.IGNORECASE)]
    assert not [tag for tag in tags if re.match(r"<(script|link|img|iframe|object|embed)\b", tag, re.I)]
    style = re.search(r"<style>(.*?)</style>", page, re.DOTALL)[1]
    assert "url(" not in style and "@import" not in style


# --- 2. never "safe" -----------------------------------------------------------------

def test_the_safe_pattern_matches_whole_words_only():
    assert SAFE.search("this server is Safe.")
    assert not SAFE.search("unsafe archive") and not SAFE.search("'unsafe-inline'")


@pytest.mark.parametrize("depth", ["quick", "deep"])
@pytest.mark.parametrize("verdict", ["CLEAN", "VIOLATIONS", "INCOMPLETE"])
def test_sandglass_never_writes_safe(verdict, depth):
    # Server- and user-sourced text is a neutral token: a tool may be called safe_read.
    r = full_report("tok", verdict, depth)
    for text in (html_report.render(r), _markdown(r)):
        assert not SAFE.search(text), SAFE.search(text)


def fixed_texts(module) -> list[str]:
    """Every fixed text a module defines as a constant (an UPPER_CASE str,
    or the strs in an UPPER_CASE tuple, list or dict): reasons, notes, labels."""
    texts = []
    for name, value in vars(module).items():
        if not name.isupper():
            continue
        if isinstance(value, str):
            texts.append(value)
        elif isinstance(value, (tuple, list)):
            texts += [v for v in value if isinstance(v, str)]
        elif isinstance(value, dict):
            texts += [v for kv in value.items() for v in kv if isinstance(v, str)]
    return texts


def string_literals(path: Path) -> list[str]:
    """Every string literal in a source file except docstrings: the inline
    INCOMPLETE reasons and report text too, not only the constants."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings = {id(node.body[0].value) for node in ast.walk(tree)
                  if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body
                  and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)}
    return [node.value for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings]


@pytest.mark.parametrize("module", [compare, html_report])
def test_no_fixed_text_says_safe(module):
    texts = fixed_texts(module) + string_literals(Path(module.__file__))
    assert len(texts) > 50
    assert not [t for t in texts if SAFE.search(t)]


@pytest.mark.parametrize("depth", ["quick", "deep"])
def test_every_fixed_reason_and_note_in_a_report_still_never_says_safe(depth):
    # Every constant of compare.py as an INCOMPLETE reason and as each note, rendered.
    texts = fixed_texts(compare)
    r = full_report("tok", "INCOMPLETE", depth)
    r.update(incomplete_reasons=texts, not_tested=texts, phase_note=texts[0],
             server_stopped_note=texts[-1])
    page, markdown = html_report.render(r), _markdown(r)
    assert html_report.e(compare.FILTER_INACTIVE) in page and compare.FILTER_INACTIVE in markdown
    assert not SAFE.search(page) and not SAFE.search(markdown)


def test_a_server_that_never_ran_says_nothing_was_checked():
    r = full_report("tok", "INCOMPLETE", "quick")
    r.update(trace_file=None, package=None, exercised=[], coverage=None, violations=[],
             violation_groups=[], attempted=[], probes=[], programs=[])
    found = sections(html_report.render(r))
    assert "The server never ran: nothing was checked." in found["What was checked"]
    assert "<table>" not in found["What was checked"]
    assert "The server never ran, so none of its tools were tested." in found["What was NOT tested"]
    assert not SAFE.search(html_report.render(r))


def test_an_install_only_run_says_only_the_install_was_checked():
    # A scan whose install ran (traced) but whose server never started.
    r = full_report("tok", "INCOMPLETE", "quick")
    r.update(trace_file=None, exercised=[], coverage=None, attempted=[], probes=[], programs=[])
    found = sections(html_report.render(r))
    checked = found["What was checked"]
    assert "The server never ran: only its install was checked (see Package below)." in checked
    assert "nothing was checked" not in checked
    assert "<h3>Package</h3>" in checked and "Install trace: <code>/r/tok</code>" in checked
    assert "<h3>Tool calls</h3>" not in checked
    assert "<h3>Install</h3>" in found["Violations with evidence"]
    assert "The server never ran, so none of its tools were tested." in found["What was NOT tested"]


def test_what_was_not_tested_lists_the_tools_that_did_not_run():
    text = sections(html_report.render(full_report("tok", "CLEAN", "quick")))["What was NOT tested"]
    assert "<code>tok2</code>: returned an error (ERROR: tok)" in text
    assert html_report.QUICK_NOT_TESTED in text
    assert "1 of 2 tools returned errors" in text


def test_write_html_uses_the_reports_stem(tmp_path):
    path = html_report.write_html(full_report("tok"), tmp_path)
    assert path == tmp_path / "tok_20261212-000000.html"
    assert path.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


# --- 3. the PDF ------------------------------------------------------------------------

@pytest.fixture
def no_engines(monkeypatch):
    """No Playwright, no WeasyPrint (an import of None fails), no Chrome."""
    for name in ("playwright", "playwright.sync_api", "weasyprint"):
        monkeypatch.setitem(sys.modules, name, None)
    monkeypatch.setattr(html_report, "find_chrome", lambda: None)


def test_with_no_engine_no_pdf_and_every_engine_named(no_engines, tmp_path):
    html_path = html_report.write_html(full_report("tok"), tmp_path)
    pdf, message = html_report.write_pdf(html_path)
    assert pdf is None
    assert message == ("no PDF engine worked (Playwright: not installed; Chrome/Chromium: not found; "
                       "WeasyPrint: not installed)")
    assert not html_path.with_suffix(".pdf").exists()


def test_chrome_runs_off_the_network_with_its_sandbox_on(no_engines, monkeypatch, tmp_path):
    monkeypatch.setattr(html_report, "find_chrome", lambda: "/opt/fake/chrome")
    seen = {}

    def fake_run(argv, **kwargs):
        seen.update(argv=argv, kwargs=kwargs, profile=Path(argv[7].split("=", 1)[1]))
        assert seen["profile"].is_dir()  # the fresh profile exists while Chrome runs
        out = Path(next(a for a in argv if a.startswith("--print-to-pdf=")).split("=", 1)[1])
        out.write_bytes(b"%PDF-1.4 fake")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(html_report.subprocess, "run", fake_run)
    html_path = html_report.write_html(full_report("tok"), tmp_path)
    pdf, message = html_report.write_pdf(html_path)
    assert pdf == html_path.with_suffix(".pdf") and message == "PDF made with Chrome/Chromium"
    argv = seen["argv"]
    assert argv[0] == "/opt/fake/chrome" and argv[-1] == html_path.resolve().as_uri()
    assert argv[-1].startswith("file://")
    for flag in ("--headless", "--no-first-run", "--disable-background-networking", "--disable-extensions",
                 "--disable-component-update", "--disable-sync", "--proxy-server=127.0.0.1:9",
                 "--host-resolver-rules=MAP * ~NOTFOUND", f"--print-to-pdf={pdf}",
                 "--no-pdf-header-footer"):  # the footer would show the file's full path (#276)
        assert flag in argv
    assert not [a for a in argv if "no-sandbox" in a]
    assert "shell" not in seen["kwargs"] and seen["kwargs"]["timeout"] == html_report.PDF_TIMEOUT_SECONDS
    assert not seen["profile"].exists()  # removed afterwards


def test_a_failing_chrome_is_reported_and_leaves_no_file(no_engines, monkeypatch, tmp_path):
    monkeypatch.setattr(html_report, "find_chrome", lambda: "/opt/fake/chrome")

    def fake_run(argv, **kwargs):
        out = Path(next(a for a in argv if a.startswith("--print-to-pdf=")).split("=", 1)[1])
        out.write_bytes(b"not a pdf")
        return subprocess.CompletedProcess(argv, 1, "", "line 1\nRunning as root is not supported.\n")

    monkeypatch.setattr(html_report.subprocess, "run", fake_run)
    html_path = html_report.write_html(full_report("tok"), tmp_path)
    pdf, message = html_report.write_pdf(html_path)
    assert pdf is None
    assert "Chrome/Chromium: exit code 1: Running as root is not supported." in message
    assert not html_path.with_suffix(".pdf").exists()


def test_weasyprint_fetches_nothing(no_engines, monkeypatch, tmp_path):
    seen = {}

    class FakeHTML:
        def __init__(self, **kwargs):
            seen.update(kwargs)

        def write_pdf(self, target):
            Path(target).write_bytes(b"%PDF-1.7 fake")

    monkeypatch.setitem(sys.modules, "weasyprint", types.SimpleNamespace(HTML=FakeHTML))
    html_path = html_report.write_html(full_report("tok"), tmp_path)
    pdf, message = html_report.write_pdf(html_path)
    assert pdf is not None and message == "PDF made with WeasyPrint"
    assert seen["base_url"] is None and seen["string"] == html_path.read_text(encoding="utf-8")
    with pytest.raises(ValueError):
        seen["url_fetcher"]("http://example.invalid/x.css")


@pytest.mark.parametrize("fails", [False, True])
def test_playwright_loads_only_the_file_with_its_sandbox_on_and_no_javascript(no_engines, monkeypatch, tmp_path, fails):
    # (#260) A stand-in for playwright.sync_api that records what it is asked.
    seen = {"closed": 0}

    class FakePage:
        def route(self, pattern, handler):
            seen.update(pattern=pattern, handler=handler)

        def goto(self, url):
            seen["url"] = url
            if fails:
                raise RuntimeError("page crashed")

        def pdf(self, path):
            Path(path).write_bytes(b"%PDF-1.7 fake")

    class FakeBrowser:
        def new_page(self, **options):
            seen["page"] = options
            return FakePage()

        def close(self):
            seen["closed"] += 1

    class FakePlaywright:
        def __init__(self):
            self.chromium = types.SimpleNamespace(launch=self.launch)

        def launch(self, **options):
            seen["launch"] = options
            return FakeBrowser()

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setitem(sys.modules, "playwright", types.ModuleType("playwright"))
    monkeypatch.setitem(sys.modules, "playwright.sync_api", types.SimpleNamespace(sync_playwright=FakePlaywright))
    html_path = html_report.write_html(full_report("tok"), tmp_path)
    pdf, message = html_report.write_pdf(html_path)
    if fails:
        assert pdf is None and "Playwright: page crashed" in message
    else:
        assert pdf == html_path.with_suffix(".pdf") and message == "PDF made with Playwright"
    assert seen["launch"] == {"chromium_sandbox": True} and seen["page"] == {"java_script_enabled": False}
    assert seen["url"] == html_path.resolve().as_uri() and seen["pattern"] == "**/*"
    assert seen["closed"] == 1

    # What the page's request handler does with each address.
    def asked_for(url: str) -> list[str]:
        done = []
        seen["handler"](types.SimpleNamespace(request=types.SimpleNamespace(url=url),
                                              continue_=lambda: done.append("loaded"),
                                              abort=lambda: done.append("aborted")))
        return done
    assert asked_for(seen["url"]) == ["loaded"]
    for url in ("http://example.invalid/x.css", "https://example.invalid/", "ws://example.invalid/", "data:text/css,x"):
        assert asked_for(url) == ["aborted"]


# --- 4. the CLI ------------------------------------------------------------------------

@pytest.mark.parametrize("verdict, code", [("CLEAN", 0), ("VIOLATIONS", 1), ("INCOMPLETE", 3)])
def test_pdf_with_no_engine_still_exits_with_the_verdicts_code(verdict, code, no_engines, monkeypatch,
                                                               tmp_path, capsys):
    monkeypatch.setattr(client, "REPORTS_DIR", tmp_path)
    seen = {}

    def fake_run_sandboxed(*args, **kwargs):
        seen.update(kwargs)
        return client._write_and_print(full_report("tok", verdict, "quick"), client.Durations(),
                                       kwargs.get("pdf", False))

    monkeypatch.setattr(client, "run_sandboxed", fake_run_sandboxed)
    monkeypatch.setattr("sys.argv", ["sandglass", "test_servers/good_notes_server.py",
                                     "--policy", "policies/notes_readonly.yaml", "--sandbox", "--pdf"])
    monkeypatch.chdir(PROJECT_ROOT)
    with pytest.raises(SystemExit) as exit_info:
        client.main()
    assert exit_info.value.code == code
    assert seen == {"pdf": True}
    out = capsys.readouterr().out
    assert "PDF not written: no PDF engine worked (Playwright: not installed;" in out
    assert (tmp_path / "tok_20261212-000000.html").is_file()
    assert not (tmp_path / "tok_20261212-000000.pdf").exists()


def test_pdf_needs_sandbox(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["sandglass", "test_servers/good_notes_server.py", "--pdf"])
    monkeypatch.chdir(PROJECT_ROOT)
    with pytest.raises(SystemExit) as exit_info:
        client.main()
    assert exit_info.value.code == 2
    assert "--pdf needs --sandbox" in capsys.readouterr().err


def test_scan_passes_pdf_only_when_asked(monkeypatch):
    seen = []
    monkeypatch.setattr(client, "run_scan", lambda *a, **k: seen.append(k) or {"verdict": "CLEAN"})
    policy = str(PROJECT_ROOT / "policies" / "templates" / "no_network.v1.yaml")
    for extra in ([], ["--pdf"]):
        with pytest.raises(SystemExit):
            client.scan_main(["pypi:pkg@1.0.0", "--policy", policy, *extra])
    assert seen == [{}, {"pdf": True}]


@pytest.mark.parametrize("verdict, code", [("CLEAN", 0), ("VIOLATIONS", 1), ("INCOMPLETE", 3)])
def test_a_failed_html_write_is_reported_and_the_exit_code_unchanged(verdict, code, monkeypatch, tmp_path,
                                                                      capsys):
    monkeypatch.setattr(client, "REPORTS_DIR", tmp_path)

    def broken(report, reports_dir):
        raise OSError("disk full")
    monkeypatch.setattr(html_report, "write_html", broken)
    monkeypatch.setattr(html_report, "write_pdf", lambda path: pytest.fail("no HTML, so no PDF"))
    monkeypatch.setattr(client, "run_sandboxed", lambda *a, **k: client._write_and_print(
        full_report("tok", verdict, "quick"), client.Durations(), k.get("pdf", False)))
    monkeypatch.setattr("sys.argv", ["sandglass", "test_servers/good_notes_server.py",
                                     "--policy", "policies/notes_readonly.yaml", "--sandbox", "--pdf"])
    monkeypatch.chdir(PROJECT_ROOT)
    with pytest.raises(SystemExit) as exit_info:
        client.main()
    assert exit_info.value.code == code
    out = capsys.readouterr().out
    assert "HTML not written: OSError: disk full" in out
    assert "PDF not written: there is no HTML report to print" in out
    assert sorted(p.suffix for p in tmp_path.iterdir()) == [".json", ".md"]


def test_without_pdf_the_run_writes_html_and_no_pdf(no_engines, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(client, "REPORTS_DIR", tmp_path)
    client._write_and_print(full_report("tok", "CLEAN", "quick"), client.Durations())
    assert sorted(p.suffix for p in tmp_path.iterdir()) == [".html", ".json", ".md"]
    assert "PDF" not in capsys.readouterr().out


# --- the fixture check (scripts/check_fixtures.py) ---------------------------------

def test_the_fixture_html_check(monkeypatch, tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("check_fixtures", PROJECT_ROOT / "scripts" / "check_fixtures.py")
    check_fixtures = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_fixtures)
    monkeypatch.setattr(client, "REPORTS_DIR", tmp_path)
    # Server text that looks like a link, a script or a style import is escaped: no false failure.
    r = full_report('<img src=x> href="y" url(z) @import <script>')
    path = html_report.write_html(r, tmp_path)
    assert check_fixtures.html_failures("f", r) == []
    page = path.read_text(encoding="utf-8")
    path.write_text(page.replace("</h1>", '</h1><img src="x.png">'), encoding="utf-8")
    assert check_fixtures.html_failures("f", r) == [f"f: {path.name} has a src= or href= in a tag"]
    path.write_text(page.replace("</style>", "@import 'x.css';</style>"), encoding="utf-8")
    assert check_fixtures.html_failures("f", r) == [f"f: {path.name} loads something from its <style>"]
    path.unlink()
    assert check_fixtures.html_failures("f", r) == [f"f: no HTML report at {path.name}"]
