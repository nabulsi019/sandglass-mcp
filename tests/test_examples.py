"""examples/ (#32): the committed example reports and the script that makes them.

No Docker: the examples are already in the repository; these tests check
what was committed (names, verdicts, no host paths, self-contained HTML)
and the path rewriting of scripts/make_examples.py.
"""

import importlib.util
import json
import re
import shutil

import pytest

from sandglass import PROJECT_ROOT, client, compare, diff, html_report, score
from sandglass.policy import AGENT_CONFIG_PATHS

spec = importlib.util.spec_from_file_location("make_examples", PROJECT_ROOT / "scripts" / "make_examples.py")
make_examples = importlib.util.module_from_spec(spec)
spec.loader.exec_module(make_examples)
check_fixtures = make_examples.check_fixtures

EXAMPLES = PROJECT_ROOT / "examples"
FIXTURE_STEMS = [fixture.rsplit(".", 1)[0] for fixture in check_fixtures.EXPECTED]
POSTMARK_STEMS = {spec_: check_fixtures.parse_spec(spec_).slug for spec_ in check_fixtures.EXPECTED_POSTMARK_SCANS}
PDF_STEM = check_fixtures.parse_spec(make_examples.PDF_SPEC).slug  # the README's scan (#276)
ALL_STEMS = [*FIXTURE_STEMS, PDF_STEM, *POSTMARK_STEMS.values()]
# A host home folder: /Users/..., /root/..., or /home/... other than the decoy home.
# Only /home/user itself and the decoy's own entries (sandbox/decoy_home/, plus the
# two folders Node looks for in $HOME) are exempt, so a host user named "user"
# (/home/user/Projects/...) is still caught (#176). Every report's policy also
# lists the agent config files (#224), under the decoy home: those exact paths.
AGENT_CONFIG = "|".join(re.escape(p.removeprefix("/home/")) for p in AGENT_CONFIG_PATHS if p.startswith("/home/"))
HOST_HOME_RE = re.compile(
    r"/Users/|/root/|/home/(?!user(?![\w./-])|(?:" + AGENT_CONFIG + r")(?![\w./-])"
    r"|user/\.(?:aws|ssh|env|npmrc|kube|claude|codex|cursor|git-credentials|node_modules|node_libraries)(?![\w.-]))")


def load(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


# --- the path rewriting ------------------------------------------------------

def test_relative_paths_makes_project_paths_relative_in_nested_values():
    root = "/home/someone/sandglass-mcp"
    root_re = re.compile(re.escape(root) + r"(/|(?![\w.-]))")
    report = {
        "path_mapping": {"/project": f"{root} (read-only)",
                         "(container stderr)": f"strace output, saved on the host as {root}/reports/trace/x/t.txt"},
        "server_setup": {"command": f"sandglass scan npm:x@1.0.0 --policy {root}/policies/p.yaml"},
        "package": {"source": f"local test registry {root}/test_packages/dist"},
        "list": [f"{root}/a", 3, None, True],
        f"{root}/key": 1.5,
    }
    assert make_examples.relative_paths(report, root_re) == {
        "path_mapping": {"/project": ". (read-only)",
                         "(container stderr)": "strace output, saved on the host as reports/trace/x/t.txt"},
        "server_setup": {"command": "sandglass scan npm:x@1.0.0 --policy policies/p.yaml"},
        "package": {"source": "local test registry test_packages/dist"},
        "list": ["a", 3, None, True],
        "key": 1.5,
    }


def test_relative_paths_changes_nothing_else():
    root_re = re.compile(re.escape("/home/someone/sandglass-mcp") + r"(/|(?![\w.-]))")
    untouched = {"a": "/home/someone/sandglass-mcp-other/x", "b": "/home/user/.aws/credentials",
                 "c": "/project/test_servers/good_notes_server.py", "d": "20261212-101010", "e": 7}
    assert make_examples.relative_paths(untouched, root_re) == untouched


# --- what is committed ---------------------------------------------------------

def test_examples_holds_every_expected_file():
    want = {f"{stem}.{ext}" for stem in ALL_STEMS for ext in ("json", "md", "html")}
    want |= {f"{PDF_STEM}.pdf", f"{make_examples.DIFF_STEM}.json", f"{make_examples.DIFF_STEM}.md", "README.md"}
    assert {p.name for p in EXAMPLES.iterdir()} == want
    assert len(FIXTURE_STEMS) == 8


def test_each_fixture_example_has_its_expected_verdict_and_violations():
    for fixture, stem in zip(check_fixtures.EXPECTED, FIXTURE_STEMS):
        want_verdict, want_violations = check_fixtures.EXPECTED[fixture]
        report = load(f"{stem}.json")
        assert report["verdict"] == want_verdict, fixture
        got = [(v["mode"], v["target"]) for v in report["violations"]]
        assert check_fixtures.in_order(got) == check_fixtures.in_order(want_violations), fixture


def test_the_postinstall_example_has_its_expected_verdict_violations_and_phase():
    want_verdict, want_violations = check_fixtures.EXPECTED_SCANS[make_examples.PDF_SPEC]
    report = load(f"{PDF_STEM}.json")
    assert report["verdict"] == want_verdict
    assert [(v["mode"], v["target"]) for v in report["violations"]] == list(want_violations)
    assert {v["phase"] for v in report["violations"]} == {check_fixtures.EXPECTED_SCAN_PHASES[make_examples.PDF_SPEC]}


def test_the_pdf_example_is_the_pdf_of_that_report():
    # Its text is compressed, so only the title (from the HTML) can be read here.
    pdf = (EXAMPLES / f"{PDF_STEM}.pdf").read_bytes()
    assert pdf.startswith(b"%PDF")
    assert f"/Title (Sandglass report: {PDF_STEM})".encode() in pdf


def test_the_pdf_is_made_from_the_html_without_host_paths(tmp_path, monkeypatch):
    # (#276) A PDF can't be searched like the text files, so check what it is made from.
    root = str(PROJECT_ROOT)
    report = load(f"{PDF_STEM}.json")
    report["package"]["source"] = f"local test registry {root}/test_packages/dist"
    seen = []

    def fake_write_pdf(html):
        seen.append((html.name, html.read_text(encoding="utf-8")))
        pdf = html.with_suffix(".pdf")
        pdf.write_bytes(b"%PDF fake")
        return pdf, "PDF made with a fake"

    monkeypatch.setattr(html_report, "write_pdf", fake_write_pdf)
    others = [load(f"{stem}.json") for stem in POSTMARK_STEMS.values()]
    diff_report = load(f"{make_examples.DIFF_STEM}.json")
    written = make_examples.write_examples([report, *others], diff_report, tmp_path / "out")
    [(name, html)] = seen  # only this report gets one
    assert name == f"{PDF_STEM}.html" and root not in html and "test_packages/dist" in html
    assert tmp_path / "out" / f"{PDF_STEM}.pdf" in written


def test_without_a_pdf_engine_nothing_is_run_or_written(monkeypatch, capsys):
    monkeypatch.setattr(html_report, "write_pdf", lambda html: (None, "no PDF engine worked (...)"))
    monkeypatch.setattr(make_examples, "run_fixtures", lambda: pytest.fail("ran the fixtures"))
    assert make_examples.main() == 1
    assert "examples/ not written: no PDF engine worked (...)" in capsys.readouterr().out


def test_each_postmark_example_has_its_expected_verdict_violations_and_requests():
    for spec_, stem in POSTMARK_STEMS.items():
        want_verdict, want_violations, want_domains = check_fixtures.EXPECTED_POSTMARK_SCANS[spec_]
        report = load(f"{stem}.json")
        assert report["verdict"] == want_verdict, spec_
        assert {(v["mode"], v["target"]) for v in report["violations"]} == want_violations, spec_
        assert sorted((d["method"], d["host"], d["port"]) for d in report["domains"]) == sorted(want_domains)


def test_the_diff_example_matches_expected_and_points_at_the_examples():
    d = load(f"{make_examples.DIFF_STEM}.json")
    want_exit, want_added, want_removed = make_examples.POSTMARK_WANT
    assert diff.exit_code(d) == want_exit

    def records(which):
        return {(c, *(r[f] for f in diff.FIELDS)) for c in diff.CATEGORIES for r in d[which][c]}
    assert records("added") == want_added and records("removed") == want_removed
    for side in ("a", "b"):
        assert d[side]["report"] == f"examples/{POSTMARK_STEMS[d[side]['spec']]}.json"
        assert (PROJECT_ROOT / d[side]["report"]).is_file()
    # The Markdown is the one diff.markdown makes from that JSON.
    assert (EXAMPLES / f"{make_examples.DIFF_STEM}.md").read_text(encoding="utf-8") == diff.markdown(d)


def test_every_example_report_has_its_recomputable_finding_score():
    # (#209) The score in each JSON is the one worked out again from that
    # JSON; the fixtures in EXPECTED_SCORES have their expected value.
    for stem in ALL_STEMS:
        report = load(f"{stem}.json")
        assert report["score"] == score.finding_score(report), stem
    for fixture, stem in zip(check_fixtures.EXPECTED, FIXTURE_STEMS):
        if fixture in check_fixtures.EXPECTED_SCORES:
            assert load(f"{stem}.json")["score"]["value"] == check_fixtures.EXPECTED_SCORES[fixture], fixture


@pytest.mark.parametrize("path, is_host", [
    ("/home/user/.aws/credentials", False), ("/home/user", False), ("/home/user/.claude.json", False),
    ("/home/user/.config/Claude/claude_desktop_config.json", False), ("/home/user/.config/other", True),
    ("/home/user/Library/Keychains", True), ("/home/user/Projects/x", True), ("/home/someone/x", True),
    ("/Users/someone/x", True), ("/root/x", True),
])
def test_what_counts_as_a_host_home_path(path, is_host):
    assert bool(HOST_HOME_RE.search(f"read {path} once")) == is_host


def test_every_example_report_has_an_exercise_record():
    # (#272) The renderers leave the section out when it's missing, so only this
    # notices examples made before it: run scripts/make_examples.py again.
    for stem in ALL_STEMS:
        assert load(f"{stem}.json")["exercise"]["tools"]["ran"] >= 1, stem


def test_no_example_holds_a_host_home_path():
    for path in EXAMPLES.iterdir():
        if path.suffix == ".pdf":
            continue  # see test_the_pdf_is_made_from_the_html_without_host_paths
        found = HOST_HOME_RE.findall(path.read_text(encoding="utf-8"))
        assert not found, f"{path.name} holds a host path: {found}"


def test_each_html_example_passes_the_fixture_html_checks(tmp_path, monkeypatch):
    # check_fixtures.html_failures looks for <server>_<timestamp>.html in client.REPORTS_DIR.
    monkeypatch.setattr(client, "REPORTS_DIR", tmp_path)
    for html in EXAMPLES.glob("*.html"):
        report = load(html.with_suffix(".json").name)
        shutil.copy(html, tmp_path / f"{report['server']}_{report['timestamp']}.html")
        assert check_fixtures.html_failures(html.name, report) == []


def test_markdown_examples_are_written_from_their_json():
    # The script writes every file from the same dict, never by editing text.
    for md in EXAMPLES.glob("*.md"):
        if md.name == "README.md" or md.stem == make_examples.DIFF_STEM:
            continue
        assert md.read_text(encoding="utf-8") == compare._markdown(load(md.with_suffix(".json").name)), md.name


def test_html_examples_are_written_from_their_json():
    for html in EXAMPLES.glob("*.html"):
        assert html.read_text(encoding="utf-8") == html_report.render(load(html.with_suffix(".json").name)), \
            html.name
