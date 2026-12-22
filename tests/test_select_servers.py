"""scripts/select_servers.py (#204): the server-selection rule, on hand-written
registry answers (tests/data/selection/, invented names only). No test ever
reaches the network: an autouse fixture makes every connection fail, and
fetch_json is replaced by a lookup in the test data."""

import gzip
import hashlib
import http.client
import importlib.util
import json
import re
import socket
import urllib.error
import urllib.request
from datetime import date

import pytest

from sandglass import PROJECT_ROOT
from sandglass.scan import parse_spec

SCRIPT = PROJECT_ROOT / "scripts" / "select_servers.py"
spec = importlib.util.spec_from_file_location("select_servers", SCRIPT)
select_servers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(select_servers)

DATA = PROJECT_ROOT / "tests" / "data" / "selection"
RANKING = DATA / "pypi-mcp-30d.csv"
SNAPSHOT = "2026-06-01"


def load(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def registry_answers():
    """URL -> JSON answer, built from the test data with the script's own URL rules."""
    answers = {}
    for keyword, page in load("npm_search.json").items():
        answers[select_servers.npm_search_url(keyword, 0)] = page
    for name, document in load("npm_packages.json").items():
        answers[select_servers.npm_url(name)] = document
    for name, document in load("pypi_projects.json").items():
        answers[select_servers.PYPI_PROJECT_URL.format(name=name)] = document
    for key, document in load("pypi_releases.json").items():
        name, version = key.split("/")
        answers[select_servers.PYPI_RELEASE_URL.format(name=name, version=version)] = document
    return answers


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("a test reached the network")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(urllib.request, "urlopen", refuse)


@pytest.fixture
def fetched(monkeypatch):
    """Replace fetch_json; returns the list of URLs asked for, in order.
    An unknown URL raises, so a test sees every request the script makes."""
    answers = registry_answers()
    urls = []

    def fake_fetch(url):
        urls.append(url)
        if url not in answers:
            raise AssertionError(f"unexpected URL {url}")
        return answers[url]
    monkeypatch.setattr(select_servers, "fetch_json", fake_fetch)
    return urls


def run(tmp_path, *extra, ranking=RANKING):
    out = tmp_path / "servers.txt"
    args = ["--date", SNAPSHOT, "--fetched-on", SNAPSHOT, "--out", str(out), *extra]
    if ranking is not None:
        args += ["--pypi-ranking", str(ranking)]
    code = select_servers.main(args)
    return code, (out.read_text(encoding="utf-8") if out.exists() else None)


def specs(text):
    return [line for line in text.splitlines() if line and not line.startswith("#")]


def reasons(text):
    """'# considered' lines -> {shown name: reason (with any spec after it)}."""
    found = {}
    for line in text.splitlines():
        match = re.match(r"# (npm|pypi) \d+ (.+) downloads \d+: (.*)$", line)
        if match:
            found[match.group(2)] = match.group(3)
    return found


# ----- the whole selection -----------------------------------------------------

def test_the_picks_in_rank_order_npm_first(tmp_path, fetched):
    code, text = run(tmp_path)
    assert code == 0
    assert specs(text) == [
        "npm:@fixture-example/files-server@1.1.0",
        "npm:fixture-example-mcp-weather@0.3.0",
        "npm:@fixture-example/also-tail@1.0.0",   # ties at 100 downloads: by name
        "npm:@fixture-example/tail@1.0.1+build.7",
        "pypi:fixture-example-mcp-notes@1.0.0",
        "pypi:fixture-example-mcp-later@0.1.0",
    ]


def test_every_exclusion_has_its_fixed_reason(tmp_path, fetched):
    _, text = run(tmp_path)
    found = reasons(text)
    assert found["@fixture-example/no-bin"] == "no server entry point npm:@fixture-example/no-bin@1.0.0"
    assert found["@fixture-example/no-sdk"] == "no MCP SDK dependency npm:@fixture-example/no-sdk@1.0.0"
    assert found["@fixture-example/old"] == "deprecated npm:@fixture-example/old@1.0.0"
    assert found["fixture-example-mcp-stale"].startswith("no release in 12 months")
    assert found["@modelcontextprotocol/inspector"] == "SDK/tool, not a server"
    assert found["sandglass-test-notes"] == "our own test package"
    assert found["fixture-example-mcp-dup"] == ("duplicate of npm:fixture-example-mcp-weather@0.3.0 "
                                                "npm:fixture-example-mcp-dup@1.0.0")
    assert found["fixture-example-mcp-future"] == "no stable release on or before the date"
    assert found["mcp"] == "SDK/tool, not a server"
    assert found["fixture_example_mcp_wheelless"].startswith("no wheel")
    assert found["fixture-example-mcp-yanked"] == "yanked"
    assert found["fixture-example-mcp-nodeps"].startswith("no dependency metadata")
    assert found["fixture-example-mcp-nosdk"].startswith("no MCP SDK dependency")
    assert found["fixture-example-mcp-inactive"].startswith("deprecated")
    # Same github repo as the npm pick (case, .git and trailing / don't matter).
    assert found["fixture-example-weather-mcp"].startswith("duplicate of npm:fixture-example-mcp-weather@0.3.0")


def test_a_monorepo_folder_is_not_a_duplicate(tmp_path, fetched):
    # files-server and tail share github.com/fixture-example/servers, in different folders.
    _, text = run(tmp_path)
    assert "npm:@fixture-example/tail@1.0.1+build.7" in specs(text)


def test_untrusted_names_are_never_fetched_and_only_shown_escaped(tmp_path, fetched):
    _, text = run(tmp_path)
    assert "'fixture-example-mcp-bad\\nname' downloads 2000: invalid spec" in text
    assert "'../fixture-example' downloads 1900: invalid spec" in text
    assert "'fixture-example-mcp-a\\nb' downloads 12000: invalid spec" in text
    assert "'mcp-x/../fixture-example' downloads 11000: invalid spec" in text
    assert not any("bad" in url or ".." in url or "mcp-x" in url or "mcp-a" in url for url in fetched)
    # Registry text (a deprecation message, a yank reason) never reaches the file.
    assert "not a comment" not in text and "instead" not in text and "broken" not in text
    # Every line is a comment or a spec: nothing a registry sends can add a row.
    for line in text.splitlines():
        assert line.startswith("#") or parse_spec(line)


def test_exactly_these_urls_are_fetched(tmp_path, fetched):
    run(tmp_path)
    npm = "https://registry.npmjs.org"
    assert fetched[:3] == [f"{npm}/-/v1/search?text=keywords%3Amcp&size=250&from=0",
                           f"{npm}/-/v1/search?text=keywords%3Amcp-server&size=250&from=0",
                           f"{npm}/-/v1/search?text=keywords%3Amodelcontextprotocol&size=250&from=0"]
    assert f"{npm}/@fixture-example%2Ffiles-server" in fetched
    assert "https://pypi.org/pypi/fixture-example-mcp-notes/json" in fetched
    assert "https://pypi.org/pypi/fixture-example-mcp-notes/1.0.0/json" in fetched
    # Excluded by name, or without an mcp token: never fetched.
    for name in ("inspector", "sandglass-test-notes", "fixture-example-unrelated", "fixture-examplemcp",
                 "pypi/mcp/"):
        assert not any(name in url for url in fetched), name
    # A fully yanked project: only its project page, never a release page.
    assert "https://pypi.org/pypi/fixture-example-mcp-yanked/1.0.0/json" not in fetched


def test_the_union_of_keywords_counts_a_package_once(fetched):
    ranked, notes = select_servers.npm_candidates()
    names = [name for name, _ in ranked]
    assert names.count("fixture-example-mcp-weather") == 1
    assert len(names) == 14
    assert notes == ["# npm search keywords:mcp: total 12, fetched 12",
                     "# npm search keywords:mcp-server: total 3, fetched 3",
                     "# npm search keywords:modelcontextprotocol: total 0, fetched 0"]


# ----- version choice -------------------------------------------------------------

def test_the_newest_stable_version_on_or_before_the_date(fetched):
    snapshot = date.fromisoformat(SNAPSHOT)
    # 2.0.0 is after the date, 1.2.0-rc.1 is a pre-release: 1.1.0.
    assert select_servers.npm_pick("@fixture-example/files-server", snapshot)[:2] == ("included", "1.1.0")
    # 1.2.0 is after the date, 1.1.0a1 a pre-release; 1.0.0 counts although its sdist is yanked.
    assert select_servers.pypi_pick("fixture-example-mcp-notes", snapshot)[:2] == ("included", "1.0.0")
    # A day later, the npm package released just after midnight UTC counts.
    assert select_servers.npm_pick("fixture-example-mcp-future", date(2026, 6, 2))[:2] == ("included", "1.0.0")


@pytest.mark.parametrize("version, key", [
    ("1.0.0", (1, 0, 0)),
    ("1.0.0+build", (1, 0, 0)),     # build metadata: still a stable release
    ("10.2.3", (10, 2, 3)),
    ("1.0.0-rc.1", None),           # pre-release
    ("1.0.0-0", None),
    ("01.0.0", None),               # not semver
    ("1.0", None),
    ("latest", None),
])
def test_npm_version_compare(version, key):
    assert select_servers.semver_key(version) == key


def test_semver_orders_numbers_not_text():
    assert select_servers.semver_key("1.10.0") > select_servers.semver_key("1.9.0")


@pytest.mark.parametrize("url, folder, key", [
    ("git+https://github.com/Owner/Repo.git", "", "owner/repo"),
    ("git@github.com:owner/repo.git", "", "owner/repo"),
    ("github:owner/repo", "", "owner/repo"),
    ("https://github.com/owner/repo/", "", "owner/repo"),
    ("https://github.com/owner/repo", "packages/a/", "owner/repo/packages/a"),
    ("https://github.com/owner/repo/tree/main/src/fetch", "", "owner/repo/src/fetch"),
    ("https://gitlab.com/owner/repo", "", None),
    ("https://notgithub.com/owner/repo", "", None),      # the host is anchored
    ("https://www.github.com/owner/repo", "", "owner/repo"),
    ("https://github.com/sponsors/owner", "", None),     # a sponsor page, not a repo
    (None, "", None),
])
def test_github_repo_keys(url, folder, key):
    assert select_servers.github_repo(url, folder) == key


# ----- PyPI ranking ------------------------------------------------------------------

def test_pypi_ranking_keeps_mcp_names_in_download_order():
    ranked = select_servers.read_pypi_ranking(RANKING)
    names = [name for name, _ in ranked]
    assert names[0] == "mcp" and names[1] == "fixture-example-mcp-notes"
    assert "fixture-example-unrelated" not in names and "fixture-examplemcp" not in names
    assert [count for _, count in ranked] == sorted((count for _, count in ranked), reverse=True)


@pytest.mark.parametrize("content", ["name,count\nx-mcp,1\n", "project,downloads\nx-mcp,lots\n",
                                     "project,downloads\nx-mcp,1,2\n", "project,downloads\nx-mcp,\u00b2\n"])
def test_a_malformed_ranking_is_a_usage_error(tmp_path, fetched, content):
    bad = tmp_path / "ranking.csv"
    bad.write_text(content, encoding="utf-8")
    code, text = run(tmp_path, ranking=bad)
    assert code == 2 and text is None and fetched == []


# ----- caps, dates, header -----------------------------------------------------------

def test_caps(tmp_path, fetched):
    code, text = run(tmp_path, "--npm", "2", "--pypi", "1")
    assert code == 0
    assert specs(text) == ["npm:@fixture-example/files-server@1.1.0", "npm:fixture-example-mcp-weather@0.3.0",
                           "pypi:fixture-example-mcp-notes@1.0.0"]
    # The walk stops at the cap: nothing after the second npm pick is fetched.
    assert not any("no-bin" in url for url in fetched)


@pytest.mark.parametrize("extra", [("--npm", "60", "--pypi", "50"), ("--npm", "-1"),
                                   ("--date", "2026-05-30"), ("--date", "June 1")])
def test_usage_errors_exit_2_before_any_request(tmp_path, fetched, extra):
    code, text = run(tmp_path, *extra)
    assert code == 2 and text is None and fetched == []


def test_pypi_needs_a_ranking_unless_its_cap_is_0(tmp_path, fetched):
    assert run(tmp_path, ranking=None)[0] == 2
    code, text = run(tmp_path, "--pypi", "0", ranking=None)
    assert code == 0 and all(s.startswith("npm:") for s in specs(text))


def test_the_date_may_be_one_day_from_the_fetch(tmp_path, fetched):
    assert run(tmp_path, "--date", "2026-05-31")[0] == 0


def test_header_and_byte_identical_reruns(tmp_path, fetched):
    # Two folders: a run never overwrites a list or its saved responses (#271).
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    code_a, first = run(tmp_path / "a")
    code_b, second = run(tmp_path / "b")
    assert (code_a, code_b) == (0, 0) and first == second
    assert "# snapshot date 2026-06-01, fetched on 2026-06-01" in first
    assert hashlib.sha256(RANKING.read_bytes()).hexdigest() in first
    assert "# caps: npm 50, pypi 50" in first
    assert "# picked: npm 4, pypi 2; considered 25" in first
    # The #205 list format: a spec alone on its line, everything else a full-line comment.
    for line in specs(first):
        assert len(line.split()) == 1 and str(parse_spec(line)) == line


def test_npm_search_pages_until_total_and_stops_at_the_cap(monkeypatch):
    def page(keyword, start, total):
        count = max(0, min(select_servers.NPM_PAGE_SIZE, total - start))
        return {"total": total, "objects": [
            {"package": {"name": f"fixture-example-mcp-gen-{keyword}-{start + i}"}, "downloads": {"monthly": i}}
            for i in range(count)]}
    totals = {"mcp": 600, "mcp-server": 10_000, "modelcontextprotocol": 0}
    urls = []

    def fake_fetch(url):
        urls.append(url)
        query = dict(part.split("=") for part in url.split("?")[1].split("&"))
        keyword = query["text"].split("%3A")[1]
        return page(keyword, int(query["from"]), totals[keyword])
    monkeypatch.setattr(select_servers, "fetch_json", fake_fetch)
    ranked, notes = select_servers.npm_candidates()
    assert sum("keywords%3Amcp&" in url for url in urls) == 3          # from 0, 250, 500
    assert sum("keywords%3Amcp-server&" in url for url in urls) == 20  # 5,000 / 250
    assert notes[0] == "# npm search keywords:mcp: total 600, fetched 600"
    assert notes[1] == ("# npm search keywords:mcp-server: total 10000, fetched 5000 "
                        "(stopped at the cap of 5000)")
    assert len(ranked) == 5600


# ----- no network -----------------------------------------------------------------------

def test_fetch_json_is_the_only_network_call_in_the_script():
    source = SCRIPT.read_text(encoding="utf-8")
    assert source.count("urlopen(") == 1
    assert re.search(r"def fetch_json\(url: str\):\n(.*\n){0,3}.*urlopen\(", source)
    for word in ("socket", "http.client", "requests", "subprocess"):
        assert f"import {word}" not in source


def test_importing_the_script_makes_no_request():
    again = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(again)  # with the autouse fixture, any request would raise


# ----- review fixes: trailing newlines, repo labels, fetch errors ----------------------

def test_a_name_ending_in_a_newline_is_invalid(tmp_path, monkeypatch, fetched):
    # scan.py's patterns end in `$`, which matches before a final "\n": fullmatch is needed.
    assert not select_servers.valid_name("evil-mcp\n", "npm")
    assert not select_servers.valid_name("evil-mcp\n", "pypi")
    monkeypatch.setattr(select_servers, "npm_candidates", lambda: ([("evil-mcp\n", 5)], []))
    code, text = run(tmp_path, "--pypi", "0", ranking=None)
    assert code == 0 and specs(text) == []
    assert "# npm 1 'evil-mcp\\n' downloads 5: invalid spec" in text
    assert fetched == []


def fake_registry(monkeypatch, answers, failing=()):
    urls = []

    def fake_fetch(url):
        urls.append(url)
        if url in failing:
            raise failing[url]
        if url not in answers:
            raise AssertionError(f"unexpected URL {url}")
        return answers[url]
    monkeypatch.setattr(select_servers, "fetch_json", fake_fetch)
    return urls


def wheel(day):
    return [{"packagetype": "bdist_wheel", "upload_time_iso_8601": f"{day}T10:00:00Z", "yanked": False}]


def test_a_pypi_version_with_a_newline_never_reaches_a_url(monkeypatch):
    name = "fixture-example-mcp-nl"
    release = {"info": {"classifiers": [], "requires_dist": ["mcp"], "project_urls": None},
               "urls": wheel("2026-05-01")}
    urls = fake_registry(monkeypatch, {
        select_servers.PYPI_PROJECT_URL.format(name=name):
            {"releases": {"1.0\n": wheel("2026-05-02"), "0.9": wheel("2026-05-01")}},
        select_servers.PYPI_RELEASE_URL.format(name=name, version="0.9"): release})
    assert select_servers.pypi_pick(name, date(2026, 6, 1))[:2] == ("included", "0.9")
    assert not any("\n" in url for url in urls)


def test_the_pypi_repo_prefers_source_labels_and_skips_sponsors(monkeypatch):
    name = "fixture-example-mcp-labels"
    release = {"info": {"classifiers": [], "requires_dist": ["mcp"], "project_urls": {
        "Funding": "https://github.com/sponsors/fixture-example",
        "Changelog": "https://github.com/fixture-example/changelog-repo",
        "Docs": "https://notgithub.com/fixture-example/docs",
        "Source": "https://github.com/fixture-example/real-repo"}}, "urls": wheel("2026-05-01")}
    fake_registry(monkeypatch, {
        select_servers.PYPI_PROJECT_URL.format(name=name): {"releases": {"1.0.0": wheel("2026-05-01")}},
        select_servers.PYPI_RELEASE_URL.format(name=name, version="1.0.0"): release})
    assert select_servers.pypi_pick(name, date(2026, 6, 1)) == ("included", "1.0.0", "fixture-example/real-repo")


@pytest.mark.parametrize("error", [
    urllib.error.HTTPError("https://registry.npmjs.org/x", 503, "Service Unavailable", None, None),
    TimeoutError("timed out"),
    json.JSONDecodeError("bad", "", 0),
])
def test_a_failed_fetch_is_recorded_and_the_run_goes_on(tmp_path, monkeypatch, error):
    answers = registry_answers()
    failing = {select_servers.npm_url("@fixture-example/files-server"): error}
    fake_registry(monkeypatch, answers, failing)
    code, text = run(tmp_path)
    assert code == 0
    assert reasons(text)["@fixture-example/files-server"] == "fetch failed"
    assert specs(text)[0] == "npm:fixture-example-mcp-weather@0.3.0"
    assert "Service Unavailable" not in text and "timed out" not in text


@pytest.mark.parametrize("picked, considered", [
    (["npm:fixture-example-mcp-x@1.0.0\nnpm:other@1.0.0"], []),
    (["npm:fixture-example-mcp-x@^1.0.0"], []),
    ([], ["# npm 1 a\nb"]),
])
def test_write_list_refuses_line_breaks_and_bad_specs(tmp_path, picked, considered):
    out = tmp_path / "list.txt"
    with pytest.raises((ValueError, select_servers.SpecError)):
        select_servers.write_list(out, ["# header"], picked, considered)
    assert not out.exists()


# ----- the saved responses and --rebuild (#271) -------------------------------------
# These tests replace urlopen, not fetch_json, so the real fetch_json saves the
# bytes. Every answer is still hand-written; no test reaches a registry.

class FakeResponse:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, size=-1):
        return self.body[:size] if size >= 0 else self.body


def web(monkeypatch, changes=None):
    """urlopen answering from the test data, as bytes; `changes` maps a URL to
    other bytes, or to an exception to raise. Returns the bytes per URL."""
    bodies = {url: json.dumps(answer, indent=2).encode() for url, answer in registry_answers().items()}
    bodies.update(changes or {})

    def fake_urlopen(request, timeout):
        answer = bodies[request.full_url]
        if isinstance(answer, Exception):
            raise answer
        return FakeResponse(answer)
    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    return bodies


def no_web(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("--rebuild reached the network")
    monkeypatch.setattr(urllib.request, "urlopen", refuse)


FILES = "@fixture-example/files-server"  # the first npm pick
NOTES = select_servers.PYPI_PROJECT_URL.format(name="fixture-example-mcp-notes")  # the first PyPI pick


def saved(tmp_path):
    folder = tmp_path / "servers.txt.responses"
    return folder, json.loads((folder / "index.json").read_text(encoding="utf-8"))


def rebuild(tmp_path, monkeypatch, *extra):
    """--rebuild with every network call refused -> (exit code, the list or None)."""
    no_web(monkeypatch)
    out = tmp_path / "rebuilt.txt"
    code = select_servers.main(["--rebuild", str(tmp_path / "servers.txt.responses"), "--out", str(out), *extra])
    return code, (out.read_text(encoding="utf-8") if out.exists() else None)


def test_a_list_is_rebuilt_offline_byte_for_byte(tmp_path, monkeypatch):
    # With an HTTP error, a timeout, a cut connection and unreadable JSON among the answers.
    web(monkeypatch, {
        select_servers.npm_url("@fixture-example/no-bin"):
            urllib.error.HTTPError("https://registry.npmjs.org/x", 503, "Secret text", None, None),
        select_servers.npm_url("@fixture-example/no-sdk"): urllib.error.URLError(TimeoutError("timed out")),
        select_servers.npm_url("@fixture-example/old"): http.client.IncompleteRead(b"half"),
        select_servers.npm_url("fixture-example-mcp-stale"): b"{not json"})
    code, text = run(tmp_path)
    assert code == 0
    found = reasons(text)
    for name in ("no-bin", "no-sdk", "old"):
        assert found[f"@fixture-example/{name}"] == "fetch failed"
    assert found["fixture-example-mcp-stale"] == "fetch failed"
    folder, index = saved(tmp_path)
    errors = [entry["error"] for entry in index["responses"] if "error" in entry]
    assert errors == ["HTTP 503", "timeout", "connection failed"]  # fixed texts, never the exception's
    assert "Secret" not in (folder / "index.json").read_text(encoding="utf-8")

    assert rebuild(tmp_path, monkeypatch) == (0, text)


def test_every_body_is_saved_exactly_as_received(tmp_path, monkeypatch):
    bodies = web(monkeypatch)
    _, text = run(tmp_path)
    folder, index = saved(tmp_path)
    assert len(index["responses"]) > 20
    for number, entry in enumerate(index["responses"], start=1):
        assert entry["file"] == f"{number:05d}.json.gz"  # never a name from a URL
        body = gzip.decompress((folder / entry["file"]).read_bytes())
        assert body == bodies[entry["url"]]
        assert (entry["bytes"], entry["sha256"]) == (len(body), hashlib.sha256(body).hexdigest())
    # The list vouches for the index, the index for the ranking and every body.
    digest = hashlib.sha256((folder / "index.json").read_bytes()).hexdigest()
    assert f"# registry responses: {len(index['responses'])} requests, index.json sha256 {digest}" in text
    assert (folder / "ranking.csv").read_bytes() == RANKING.read_bytes()
    assert index["ranking"] == {"name": RANKING.name, "sha256": hashlib.sha256(RANKING.read_bytes()).hexdigest()}


def change_index(folder, change):
    index = json.loads((folder / "index.json").read_text(encoding="utf-8"))
    change(index, {entry["url"]: entry for entry in index["responses"]})
    (folder / "index.json").write_text(json.dumps(index), encoding="utf-8")


def drop(index, url):
    index["responses"] = [entry for entry in index["responses"] if entry["url"] != url]


SEARCH = select_servers.npm_search_url("mcp", 0)


# Each for a package's own answer, not only a search page: _judge records a
# failed fetch and goes on, and must not do that here.
@pytest.mark.parametrize("url", [SEARCH, select_servers.npm_url(FILES), NOTES])
@pytest.mark.parametrize("damage, message", [
    ("changed", "doesn't match its size and sha256"),
    ("longer", "doesn't match its size and sha256"),
    ("not gzip", "can't read"),
    ("cut", "can't read"),
    ("missing", "can't read"),
    ("not saved", "no saved response"),
])
def test_a_damaged_or_missing_response_stops_the_rebuild(tmp_path, monkeypatch, capsys, url, damage, message):
    web(monkeypatch)
    run(tmp_path)
    folder, index = saved(tmp_path)
    path = folder / next(entry["file"] for entry in index["responses"] if entry["url"] == url)
    body = gzip.decompress(path.read_bytes())
    if damage == "changed":
        path.write_bytes(gzip.compress(body.replace(b"0", b"1", 1)))
    elif damage == "longer":
        path.write_bytes(gzip.compress(body + b" " * 1000))
    elif damage == "not gzip":
        path.write_bytes(body)
    elif damage == "cut":
        path.write_bytes(path.read_bytes()[:-12])
    elif damage == "missing":
        path.unlink()
    else:
        change_index(folder, lambda index, by_url: drop(index, url))
    assert rebuild(tmp_path, monkeypatch) == (2, None)
    assert message in capsys.readouterr().err


@pytest.mark.parametrize("change", [
    lambda index, by_url: by_url[NOTES].update(file="../00001.json.gz"),
    lambda index, by_url: by_url[NOTES].update(file="/etc/passwd"),
    lambda index, by_url: by_url[NOTES].update(file="00001.json.gz\n"),
    lambda index, by_url: by_url[NOTES].update(bytes=select_servers.MAX_RESPONSE_BYTES + 1),
    lambda index, by_url: by_url[NOTES].update(sha256="x"),
    lambda index, by_url: index["responses"].append(dict(by_url[NOTES])),       # the same URL twice
    lambda index, by_url: index["responses"].append({"url": "https://x.example", "error": "a\nb"}),
    lambda index, by_url: index["responses"].append(5),
    lambda index, by_url: index.update(format=2),
    lambda index, by_url: index.update(npm="50"),
    lambda index, by_url: index.update(date=5),
    lambda index, by_url: index.pop("ranking"),
    lambda index, by_url: index["ranking"].update(sha256=None),
])
def test_an_invalid_index_is_refused(tmp_path, monkeypatch, capsys, change):
    web(monkeypatch)
    run(tmp_path)
    change_index(tmp_path / "servers.txt.responses", change)
    assert rebuild(tmp_path, monkeypatch) == (2, None)
    assert "is not a valid index" in capsys.readouterr().err


def test_a_changed_ranking_or_an_unused_response_stops_the_rebuild(tmp_path, monkeypatch, capsys):
    web(monkeypatch)
    run(tmp_path)
    folder, _ = saved(tmp_path)
    original = (folder / "ranking.csv").read_bytes()
    (folder / "ranking.csv").write_bytes(original + b"x-mcp,1\n")
    assert rebuild(tmp_path, monkeypatch) == (2, None)
    assert "ranking.csv doesn't match its sha256" in capsys.readouterr().err
    (folder / "ranking.csv").write_bytes(original)
    # The rule changed since: it no longer asks for one of the saved answers.
    monkeypatch.setattr(select_servers, "EXCLUDED_NAMES", select_servers.EXCLUDED_NAMES | {FILES})
    assert rebuild(tmp_path, monkeypatch) == (2, None)
    assert "1 saved responses were not used" in capsys.readouterr().err


def test_a_rebuild_unpacks_no_more_than_the_index_says(tmp_path, monkeypatch):
    web(monkeypatch)
    run(tmp_path)
    asked = []
    real_open = gzip.open

    def counting_open(path):
        handle = real_open(path)
        real_read = handle.read
        handle.read = lambda size=-1: asked.append(size) or real_read(size)
        return handle
    monkeypatch.setattr(select_servers.gzip, "open", counting_open)
    assert rebuild(tmp_path, monkeypatch)[0] == 0
    sizes = [entry["bytes"] + 1 for entry in saved(tmp_path)[1]["responses"]]
    assert sorted(asked) == sorted(sizes)


def test_nothing_is_ever_overwritten(tmp_path, monkeypatch, capsys):
    web(monkeypatch)
    _, text = run(tmp_path)
    no_web(monkeypatch)
    # --rebuild onto the original list would destroy what it is compared with.
    out = tmp_path / "servers.txt"
    folder = tmp_path / "servers.txt.responses"
    before = {path.name: path.read_bytes() for path in folder.iterdir()}
    assert select_servers.main(["--rebuild", str(folder), "--out", str(out)]) == 2
    assert run(tmp_path)[0] == 2                 # the list exists
    assert out.read_text(encoding="utf-8") == text
    out.unlink()
    assert run(tmp_path) == (2, None)            # only the saved responses exist
    assert "delete or rename it" in capsys.readouterr().err
    assert {path.name: path.read_bytes() for path in folder.iterdir()} == before


@pytest.mark.parametrize("extra", [("--date", SNAPSHOT), ("--npm", "3"), ("--pypi", "0"),
                                   ("--fetched-on", SNAPSHOT), ("--pypi-ranking", str(RANKING))])
def test_rebuild_takes_no_other_argument(tmp_path, monkeypatch, extra):
    web(monkeypatch)
    run(tmp_path)
    assert rebuild(tmp_path, monkeypatch, *extra) == (2, None)


def test_a_full_disk_stops_the_run(tmp_path, monkeypatch, capsys):
    # Saving fails on a PACKAGE's answer: not "fetch failed", no list, exit 2.
    web(monkeypatch)
    real_write = select_servers.Path.write_bytes

    def write_bytes(self, data):
        if self.name == "00005.json.gz":
            raise OSError(28, "No space left on device")
        return real_write(self, data)
    monkeypatch.setattr(select_servers.Path, "write_bytes", write_bytes)
    assert run(tmp_path) == (2, None)
    error = capsys.readouterr().err
    assert "can't save" in error and "delete or rename" in error
    assert not (tmp_path / "servers.txt.responses" / "index.json").exists()
    assert rebuild(tmp_path, monkeypatch) == (2, None)  # an unfinished folder can't be rebuilt from


@pytest.mark.parametrize("answer, message", [
    (urllib.error.HTTPError("https://registry.npmjs.org/x", 429, "Slow down", None, None), "HTTP 429"),
    (b"{not json", "unreadable JSON"),
    (b"[" * 200_000, "unreadable JSON"),
    (b"[1]", "not a search answer"),
    (b'{"total": 3}', "not a search answer"),
    (b'{"objects": 5}', "not a search answer"),
])
def test_an_unreadable_search_page_stops_the_run(tmp_path, monkeypatch, capsys, answer, message):
    web(monkeypatch, {SEARCH: answer})
    assert run(tmp_path) == (1, None)
    error = capsys.readouterr().err
    assert message in error and "no list written" in error and "Slow down" not in error


# ----- one odd package never stops the selection (#271) ---------------------------------

def odd(**fields):
    """FILES' document with fields of its picked version (1.1.0) replaced."""
    document = json.loads(json.dumps(load("npm_packages.json")[FILES]))
    document["versions"]["1.1.0"].update(fields)
    return json.dumps(document).encode()


@pytest.mark.parametrize("answer, kind", [
    (odd(repository=["x"]), "AttributeError"),
    (odd(repository=5), "AttributeError"),
    (odd(dependencies=5), "TypeError"),
    (b'{"time": {"1.0.0": "2026-05-01T00:00:00Z"}, "versions": ["1.0.0"]}', "TypeError"),
    (b"[]", "AttributeError"),
    (b"[" * 200_000, "RecursionError"),
])
def test_an_odd_package_is_named_and_the_run_goes_on(tmp_path, monkeypatch, capsys, answer, kind):
    web(monkeypatch, {select_servers.npm_url(FILES): answer})
    code, text = run(tmp_path)
    assert code == 0
    assert reasons(text)[FILES] == "unreadable metadata"
    assert specs(text)[0] == "npm:fixture-example-mcp-weather@0.3.0"  # the next one is still picked
    assert "pypi:fixture-example-mcp-notes@1.0.0" in specs(text)
    error = capsys.readouterr().err
    assert f"unreadable metadata: npm {FILES} ({kind})" in error
    assert "1 of 25 candidates had unreadable metadata" in error
    assert rebuild(tmp_path, monkeypatch) == (0, text)


def test_an_odd_pypi_project_is_named_too(tmp_path, monkeypatch):
    web(monkeypatch, {NOTES: b'{"releases": ["1.0.0"]}'})
    _, text = run(tmp_path)
    assert reasons(text)["fixture-example-mcp-notes"] == "unreadable metadata"
    assert "pypi:fixture-example-mcp-later@0.1.0" in specs(text)


def test_a_date_that_cannot_be_moved_to_utc_is_unreadable():
    assert select_servers.released_on("0001-01-01T00:00:00+23:00") is None


def test_search_entries_without_a_name_are_counted(tmp_path, monkeypatch):
    page = load("npm_search.json")["mcp"]
    page["objects"][0:0] = [5, {"package": "x"}, {"package": {"name": None}}, {}]
    page["objects"][4]["downloads"] = ["lots"]  # FILES: named, so kept, with 0 downloads
    page["total"] += 4
    web(monkeypatch, {SEARCH: json.dumps(page).encode()})
    code, text = run(tmp_path)
    assert code == 0
    assert "# npm search keywords:mcp: total 16, fetched 16, 4 without a readable name (skipped)" in text
    assert f"npm:{FILES}@1.1.0" in specs(text)
    assert rebuild(tmp_path, monkeypatch) == (0, text)
