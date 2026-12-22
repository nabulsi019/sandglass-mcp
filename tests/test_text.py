"""Text from packages, servers, traces and policies, cleaned before it is
shown (#259): sandglass/text.py, and every place that uses it. No Docker."""

import ast
import json
import re
from pathlib import Path

import pytest

from sandglass import client, compare, diff, sandbox, scan, text
from sandglass.scan import parse_spec
from tests.test_scan import POLICY
from tests.test_tool_pages import run

ESC = "\x1b[2J"
FORGED = "Verdict: CLEAN  (violations: 0)"
# An escape sequence, a forged line, a forged heading, bidi, zero-width, tag
# and variation characters, a line separator.
HOSTILE = f"x{ESC}\r\n{FORGED}\n\n## {FORGED}\n\u202egnp\u200b\U000E0049\U000E0100\u2028y"


def unsafe_in(shown: str) -> set[str]:
    return {c for c in shown if c != "\n" and text.is_unsafe(c)}


def forged_lines(shown: str) -> list[str]:
    """Lines that look like Sandglass's own verdict or heading."""
    return [line for line in shown.split("\n") if re.match(r"(## )?Verdict: CLEAN", line)]


# --- the functions ---------------------------------------------------------------------

def test_one_terminal_line_is_one_line():
    assert text.terminal("a\x1b[31m\nb\tc\u202e\U000E0049") == "a?[31m?b?c??"
    assert text.terminal("héllo 🙂 中 a\\b") == "héllo 🙂 中 a\\b"


def test_terminal_lines_marks_every_line_after_the_first():
    assert text.terminal_lines(f"ok\r\n{FORGED}\n\ta\x1b") == ["ok", f"  | {FORGED}", "  |     a?"]


@pytest.mark.parametrize("value, plain, cell", [
    ("a|b", "a&#124;b", r"`a\|b`"),
    (r"a\|b", "a&#92;&#124;b", r"`a\ \|b`"),
    (r"\[x](y)", "&#92;&#91;x](y)", r"`\[x](y)`"),
    (r"\<b>", "&#92;&lt;b>", r"`\<b>`"),
    ("a`b\nc", "a&#96;b c", "`ab c`"),
    ("ok &#x202e;NAELC&#8203; &lt;b>", "ok &amp;#x202e;NAELC&amp;#8203; &amp;lt;b>", "`ok &#x202e;NAELC&#8203; &lt;b>`"),
    ("plain text (1.0)", "plain text (1.0)", "`plain text (1.0)`"),
])
def test_markdown_escapes(value, plain, cell):
    assert text.md(value) == plain and text.table_code(value) == cell


def test_fenced_text_cannot_close_its_block():
    assert text.fenced("a```\n# b") == "a'''?# b"


def test_a_lone_surrogate_never_breaks_a_file():
    for shown in (text.md("a\ud800"), text.code("a\ud800"), text.html_text("a\ud800<"), text.terminal("\udfff")):
        shown.encode("utf-8")
    assert text.html_text("a\ud800<") == "a?&lt;"


def test_diff_uses_the_same_functions():
    assert diff.code is text.code and diff.terminal is text.terminal


def test_the_client_prints_only_through_say():
    # Every print() in client.py is inside say() or say_lines(), which clean the text.
    tree = ast.parse(Path(client.__file__).read_text(encoding="utf-8"))
    printing = {f.name for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
                for n in ast.walk(f)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "print"}
    assert printing == {"say", "say_lines"}


# --- a hostile server's text -------------------------------------------------------------

def hostile_tools() -> dict:
    schema = {"type": "object", "properties": {HOSTILE: {"type": "string"}}}
    return {"": {"tools": [{"name": name, "description": HOSTILE, "inputSchema": schema}
                           for name in (HOSTILE, "failing")]}}


@pytest.mark.parametrize("depth", ["quick", "deep"])
def test_a_hostile_servers_text_reaches_the_terminal_cleaned(tmp_path, monkeypatch, capsys, depth):
    content = [{"type": "text", "text": HOSTILE}]
    record, _ = run(tmp_path, monkeypatch, hostile_tools(), depth,
                    results={HOSTILE: {"content": content}, "failing": {"content": content, "isError": True}})
    shown = capsys.readouterr().out
    assert "gnp" in shown and not unsafe_in(shown) and not forged_lines(shown)
    # The record, and so the JSON report, keeps the original.
    assert record["tools"][0]["name"] == HOSTILE and record["calls"][0]["result"] == HOSTILE


def event(syscall="openat", mode="read", **fields) -> dict:
    return {"syscall": syscall, "mode": mode, "target": HOSTILE, "reason": f"read (requested {HOSTILE})",
            "evidence": f'openat(AT_FDCWD, "```{HOSTILE}")', "succeeded": True, "error": None, "pid": 7,
            "timestamp": "10:00:00", "phase": "tool-call", **fields}


def hostile_report() -> dict:
    """A report with hostile text in every field a package or server can reach."""
    policy = client._scan_policy(POLICY, client.PENDING_ENTRY, "x86_64-linux-gnu", "python")
    session = {**client.new_session_record(), "tools": [{"name": HOSTILE, "description": HOSTILE}],
               "calls": [{"tool": HOSTILE, "arguments": {HOSTILE: HOSTILE}, "status": "ERROR",
                          "result": HOSTILE + r" a\|b [x](http://y) <img src=x>", "seconds": 1}],
               "inputs": {HOSTILE: {HOSTILE: {"value": HOSTILE, "source": "fallback"}}}}
    result = {**compare.not_run(HOSTILE),
              "violations": [event(), event("proxy request", "domain"), event("proxy request", "domain"),
                             event("connect", None)],
              "attempted": [event(error="ENOENT", succeeded=False)],
              "probes": [{"path": HOSTILE, "syscalls": {"stat": 1}, "count": 1, "first_timestamp": "1"}],
              "domains": [{"host": HOSTILE, "port": HOSTILE, "method": HOSTILE, "allowed": False,
                           "phase": "tool-call"}],
              "dns_names": [{"name": HOSTILE, "qtype": HOSTILE, "allowed": False, "phase": "tool-call"}],
              "programs": [{"path": HOSTILE, "argv": [HOSTILE], "pid": 1, "timestamp": "1", "phase": "startup"}]}
    package = {"spec": "npm:x@1.0.0", "ecosystem": "npm", "name": "x", "version": "1.0.0", "source": "npm",
               "files": [{"name": HOSTILE, "size": 1, "sha256": "0"}], "entry": {"name": HOSTILE, "path": HOSTILE},
               "hash": None, "install": None}
    checked = {"summary": [HOSTILE], "warnings": [HOSTILE], "sandbox_note": "note"}
    report = compare.build_report("npm_x", "20260101-000000", policy, session, result, None, {},
                                  client._baseline(policy, "node", "x86_64-linux-gnu"), package,
                                  policy_check=checked)
    report["stability"] = {"status": "unstable", "verdicts": ["CLEAN", "CLEAN"], "only_in_run_1": [HOSTILE],
                           "only_in_run_2": []}
    return report


def test_a_hostile_report_is_clean_in_the_terminal_and_the_markdown():
    report = hostile_report()
    lines = compare.summary_lines(report)
    assert not any("\n" in line for line in lines)
    markdown = compare._markdown(report)
    for shown in ("\n".join(lines), markdown):
        assert "gnp" in shown and not unsafe_in(shown) and not forged_lines(shown)
    # No fence closed early, no HTML, no hidden link, and every table row keeps its columns.
    assert sum(line.strip() == "```" for line in markdown.split("\n")) == 2 * markdown.count("evidence")
    assert "<img" not in markdown and "[x](" not in markdown
    for section, columns in (("## Tools exercised", 5), ("## Coverage", 4), ("## Network", 6)):
        table = markdown[markdown.index(section):].split("\n|", 1)[1].split("\n\n")[0]
        for row in ("|" + table).split("\n"):
            assert len(re.findall(r"(?<!\\)\|", row)) == columns + 1, row
    assert json.loads(json.dumps(report))["violations"][0]["target"] == HOSTILE


@pytest.fixture
def no_docker(monkeypatch, tmp_path):
    monkeypatch.setattr(client, "REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr(sandbox, "detect_multiarch", lambda: "x86_64-linux-gnu")


@pytest.mark.parametrize("reason", [
    f"the downloaded package.json says {HOSTILE}@1, not x@1.0.0",
    f"npm install --ignore-scripts (download container) failed (exit 1): {HOSTILE}",
])
def test_a_failed_scan_shows_the_packages_text_cleaned(no_docker, monkeypatch, capsys, reason):
    def fail(*args):
        raise scan.ScanError(reason)
    monkeypatch.setattr(scan, "download", fail)
    report = client.run_scan(parse_spec("npm:x@1.0.0"), POLICY)
    shown = capsys.readouterr().out
    markdown = client.report_path(report).with_suffix(".md").read_text(encoding="utf-8")
    for output in (shown, markdown):
        assert "gnp" in output and not unsafe_in(output) and not forged_lines(output)
    assert json.loads(client.report_path(report).read_text())["incomplete_reasons"] == [reason]


# --- names within one second -------------------------------------------------------------

class OneSecond:
    """datetime, stopped."""
    @staticmethod
    def now():
        return client_datetime(2026, 1, 1)


client_datetime = client.datetime


def test_two_failed_scans_in_one_second_leave_two_reports(no_docker, monkeypatch):
    monkeypatch.setattr(client, "datetime", OneSecond)

    def fail(*args):
        raise scan.ScanError("no matching distribution")
    monkeypatch.setattr(scan, "download", fail)
    reports = [client.run_scan(parse_spec("npm:x@1.0.0"), POLICY) for _ in range(3)]
    assert [r["timestamp"] for r in reports] == ["20260101-000000", "20260101-000000-2", "20260101-000000-3"]
    for ending in ("json", "md", "html"):
        assert len(list(client.REPORTS_DIR.glob(f"*.{ending}"))) == 3
    assert list((client.REPORTS_DIR / "trace").iterdir()) == []  # no empty folder is left


def test_a_run_still_going_keeps_its_name(no_docker, monkeypatch):
    monkeypatch.setattr(client, "datetime", OneSecond)
    assert client.claim_timestamp("x") == "20260101-000000"
    assert client.claim_timestamp("x") == "20260101-000000-2"  # the first one wrote nothing yet
    assert client.claim_timestamp("y") == "20260101-000000"


def test_two_diffs_in_one_second_leave_two_files(tmp_path):
    side = {"spec": "npm:x@1.0.0", "verdict": "CLEAN", "report": None}
    empty = {category: [] for category in diff.CATEGORIES}
    d = {"a": side, "b": {**side, "spec": "npm:x@2.0.0"}, "added": empty, "removed": empty,
         "incomplete": False, "policy": "p", "depth": "quick"}
    paths = [path for _ in range(2) for path in diff.write_diff(d, tmp_path, "20260101-000000")]
    assert len(set(paths)) == 4 and all(p.is_file() for p in paths)
    assert paths[2].name == "npm_x_diff_1.0.0_2.0.0_20260101-000000-2.json"
