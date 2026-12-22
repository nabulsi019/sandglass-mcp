"""examples/ (#32): the committed example reports and the script that makes them.

No Docker: the examples are already in the repository; these tests check
what was committed (names, verdicts, no host paths, self-contained HTML)
and the path rewriting of scripts/make_examples.py.
"""

import importlib.util
import json
import re
import shutil

from sandglass import PROJECT_ROOT, client, compare, diff, html_report, score

spec = importlib.util.spec_from_file_location("make_examples", PROJECT_ROOT / "scripts" / "make_examples.py")
make_examples = importlib.util.module_from_spec(spec)
spec.loader.exec_module(make_examples)
check_fixtures = make_examples.check_fixtures

EXAMPLES = PROJECT_ROOT / "examples"
FIXTURE_STEMS = [fixture.rsplit(".", 1)[0] for fixture in check_fixtures.EXPECTED]
POSTMARK_STEMS = {spec_: check_fixtures.parse_spec(spec_).slug for spec_ in check_fixtures.EXPECTED_POSTMARK_SCANS}
# A host home folder: /Users/..., /root/..., or /home/... other than the decoy home.
# Only /home/user itself and the decoy's own entries (sandbox/decoy_home/, plus the
# two folders Node looks for in $HOME) are exempt, so a host user named "user"
# (/home/user/Projects/...) is still caught (#176).
HOST_HOME_RE = re.compile(
    r"/Users/|/root/|/home/(?!user(?![\w./-])"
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
    stems = FIXTURE_STEMS + list(POSTMARK_STEMS.values())
    want = {f"{stem}.{ext}" for stem in stems for ext in ("json", "md", "html")}
    want |= {f"{make_examples.DIFF_STEM}.json", f"{make_examples.DIFF_STEM}.md", "README.md"}
    assert {p.name for p in EXAMPLES.iterdir()} == want
    assert len(FIXTURE_STEMS) == 8


def test_each_fixture_example_has_its_expected_verdict_and_violations():
    for fixture, stem in zip(check_fixtures.EXPECTED, FIXTURE_STEMS):
        want_verdict, want_violations = check_fixtures.EXPECTED[fixture]
        report = load(f"{stem}.json")
        assert report["verdict"] == want_verdict, fixture
        got = [(v["mode"], v["target"]) for v in report["violations"]]
        assert check_fixtures.in_order(got) == check_fixtures.in_order(want_violations), fixture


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
    for stem in FIXTURE_STEMS + list(POSTMARK_STEMS.values()):
        report = load(f"{stem}.json")
        assert report["score"] == score.finding_score(report), stem
    for fixture, stem in zip(check_fixtures.EXPECTED, FIXTURE_STEMS):
        if fixture in check_fixtures.EXPECTED_SCORES:
            assert load(f"{stem}.json")["score"]["value"] == check_fixtures.EXPECTED_SCORES[fixture], fixture


def test_no_example_holds_a_host_home_path():
    for path in EXAMPLES.iterdir():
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
