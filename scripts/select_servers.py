"""Server selection (#204): pick the MCP servers for the study by a stated rule.

    uv run python scripts/select_servers.py --date 2026-12-01 \\
        --pypi-ranking ~/sandglass-study/pypi-mcp-30d.csv --out ~/sandglass-study/servers.txt

The rule, its limits and the BigQuery query that makes the PyPI ranking are
in docs/research/selection.md. In short:

- npm: every package the registry search finds for the keywords in
  NPM_KEYWORDS, ranked by monthly downloads (ties by name).
- PyPI: PyPI has no search API, so the ranking is a CSV file
  (`project,downloads`) the owner makes with BigQuery; only names with an
  `mcp` token are kept, ranked by downloads (ties by name).
- For each candidate, in rank order: the newest stable version released on
  or before --date, then the exclusions (EXCLUDED_NAMES, deprecated, no
  entry point, no MCP SDK dependency, ...). The first --npm / --pypi that
  pass are picked.

The output is a list file for `sandglass batch` (#205): one exact spec per
line, full-line `#` comments for the header and for every candidate
considered, with the reason it was left out. The same registry answers and
the same arguments always give the same bytes.

Every answer is also saved as it was received, in the folder
<out>.responses/ (#271), so the same list can be built again without a
network (the arguments come from that folder):

    uv run python scripts/select_servers.py \\
        --rebuild ~/sandglass-study/servers.txt.responses --out ~/sandglass-study/rebuilt.txt

Never run this in CI or in tests against the real registries: the owner runs
it on his own machine. `fetch_json` is the only function that uses the
network, and the tests replace it.
"""

import argparse
import csv
import gzip
import hashlib
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import zlib
from datetime import date, datetime, timezone
from http.client import HTTPException
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from sandglass import __version__
from sandglass.scan import NPM_NAME_RE, PYPI_NAME_RE, PYPI_VERSION_RE, SpecError, parse_spec

NPM_SEARCH_URL = "https://registry.npmjs.org/-/v1/search"
NPM_PACKAGE_URL = "https://registry.npmjs.org/{name}"
PYPI_PROJECT_URL = "https://pypi.org/pypi/{name}/json"
PYPI_RELEASE_URL = "https://pypi.org/pypi/{name}/{version}/json"
USER_AGENT = "sandglass-select-servers"
FETCH_TIMEOUT_SECONDS = 30
MAX_RESPONSE_BYTES = 100 * 1024 * 1024  # a big npm package document is tens of MB

# The npm search keywords (an owner decision, see selection.md). A package
# found by several keywords is one candidate.
NPM_KEYWORDS = ("mcp", "mcp-server", "modelcontextprotocol")
NPM_PAGE_SIZE = 250            # the most the npm search returns per page
NPM_MAX_PER_KEYWORD = 5000     # hard cap of results read per keyword

DEFAULT_PER_ECOSYSTEM = 50
MAX_TOTAL = 100
STALE_DAYS = 365               # "no release in 12 months" (an owner decision)

# A PyPI name has an `mcp` token: "mcp" between start/end and - _ or .
PYPI_MCP_TOKEN_RE = re.compile(r"(^|[-_.])mcp([-_.]|$)", re.IGNORECASE)

# The MCP SDKs a server depends on (npm dependency names, PyPI project names).
NPM_SDKS = {"@modelcontextprotocol/sdk", "fastmcp"}
PYPI_SDKS = {"mcp", "fastmcp"}

# Hand-picked: SDKs and tools that match the search but are not servers,
# and Sandglass itself.
EXCLUDED_NAMES = {"mcp", "fastmcp", "@modelcontextprotocol/sdk",
                  "@modelcontextprotocol/inspector", "sandglass-mcp"}
OUR_TEST_PREFIX = "sandglass-test-"

# Every reason is a fixed string: no text from a registry ever reaches the list.
INCLUDED = "included"
R_INVALID = "invalid spec"
R_NOT_SERVER = "SDK/tool, not a server"
R_OURS = "our own test package"
R_NO_RELEASE = "no stable release on or before the date"
R_YANKED = "yanked"
R_NO_WHEEL = "no wheel"
R_DEPRECATED = "deprecated"
R_STALE = "no release in 12 months"
R_NO_ENTRY = "no server entry point"
R_NO_METADATA = "no dependency metadata"
R_NO_SDK = "no MCP SDK dependency"
R_DUPLICATE = "duplicate of {spec}"
R_FETCH_FAILED = "fetch failed"
R_UNREADABLE = "unreadable metadata"

PYPI_INACTIVE = "Development Status :: 7 - Inactive"

# github.com/<owner>/<repo>, from https, git+https, git@ (ssh) or "github:" forms.
# The host must start the URL or follow / @ or . (so "notgithub.com" is not it).
GITHUB_RE = re.compile(r"(?:(?:^|[/@.])github\.com[/:]|^github:)([A-Za-z0-9-]+)/([A-Za-z0-9._-]+)")
# PyPI project_urls labels that usually name the source repository, tried first.
PYPI_REPO_LABELS = ("source", "source code", "repository", "code", "homepage", "home")
# The folder inside a repository, from a ".../tree/<ref>/<folder>" URL.
GITHUB_TREE_RE = re.compile(r"github\.com/[^/]+/[^/]+/tree/[^/]+/(.+)$")


class SelectError(ValueError):
    """A usage error: bad arguments or a malformed ranking file (exit 2)."""


class SavedResponsesError(Exception):
    """The saved responses can't be written, or can't be trusted (exit 2).
    On purpose not an OSError or ValueError: _judge records those as one
    package's "fetch failed" and goes on, but this must stop the run."""


class SearchFailed(Exception):
    """An npm search page can't be read (exit 1). The run stops: a list made
    from only some of the candidates would be wrong."""


class FetchFailed(Exception):
    """One registry answer failed (HTTP error, timeout, unreadable JSON)."""


class ResponseTooLarge(ValueError):
    """A response over MAX_RESPONSE_BYTES."""


# Where this run's answers are saved to (Saver) or read from (Replay); set by main().
answers = None


def fetch_json(url: str):
    """GET a JSON document. The only network call in this script."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
        body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise ResponseTooLarge(f"{url}: response larger than {MAX_RESPONSE_BYTES} bytes")
    if answers is not None:
        answers.save_body(url, body)  # the bytes as received, before anything reads them
    return json.loads(body)


def ask(url: str):
    """One registry answer: from the network (and saved), or with --rebuild
    from the saved responses. FetchFailed if there is no readable answer."""
    try:
        if isinstance(answers, Replay):
            return answers.read_json(url)
        return fetch_json(url)
    except (OSError, HTTPException, ValueError) as exc:
        if isinstance(answers, Saver):
            answers.save_error(url, exc)
        raise FetchFailed(url) from exc


# ----- the saved responses (#271) ----------------------------------------------

INDEX_FILE = "index.json"      # written last: a folder without it is an unfinished run
RANKING_FILE = "ranking.csv"
INDEX_FORMAT = 1
BODY_FILE_RE = re.compile(r"[0-9]{5}\.json\.gz")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
# The only texts a failed request is saved with: never the exception's own text.
SAVED_ERROR_RE = re.compile(r"HTTP [0-9]{3}|timeout|too large|connection failed")


def error_kind(exc: Exception) -> str:
    """Why a request failed, as one of the fixed texts of SAVED_ERROR_RE."""
    if isinstance(exc, urllib.error.HTTPError) and 100 <= exc.code <= 999:
        return f"HTTP {exc.code}"
    if isinstance(exc, TimeoutError) or isinstance(getattr(exc, "reason", None), TimeoutError):
        return "timeout"
    return "too large" if isinstance(exc, ResponseTooLarge) else "connection failed"


class Saver:
    """Saves every answer of a run into a new folder: each body gzipped in a
    numbered file, then index.json with every URL and the body's sha256."""

    def __init__(self, folder: Path):
        self.folder = folder
        self.entries: list[dict] = []
        self.saved_bytes = 0
        try:
            folder.mkdir()
        except FileExistsError:
            raise SelectError(f"{folder} already exists: delete or rename it, or choose another --out "
                              "(saved responses are never overwritten)") from None
        except OSError as exc:
            raise SelectError(f"can't make the folder {folder}: {exc}") from None

    def _write(self, name: str, data: bytes) -> None:
        try:
            (self.folder / name).write_bytes(data)
        except OSError as exc:
            raise SavedResponsesError(f"can't save {self.folder / name}: {exc}") from exc
        self.saved_bytes += len(data)

    def save_body(self, url: str, body: bytes) -> None:
        # The name is a counter: nothing from a URL or a registry is in it.
        name = f"{len(self.entries) + 1:05d}.json.gz"
        self._write(name, gzip.compress(body, mtime=0))  # mtime=0: the same body, the same file
        self.entries.append({"url": url, "file": name, "bytes": len(body),
                             "sha256": hashlib.sha256(body).hexdigest()})

    def save_error(self, url: str, exc: Exception) -> None:
        if self.entries and self.entries[-1]["url"] == url:
            return  # the body is saved, only its JSON is unreadable: a rebuild finds that again
        self.entries.append({"url": url, "error": error_kind(exc)})

    def finish(self, run: dict, ranking: bytes | None) -> str:
        """Write the ranking's copy and the index; return the index's sha256."""
        if ranking is not None:
            self._write(RANKING_FILE, ranking)
        index = {"format": INDEX_FORMAT, "sandglass_version": __version__, **run, "responses": self.entries}
        data = (json.dumps(index, indent=1) + "\n").encode()
        self._write(INDEX_FILE, data)
        return hashlib.sha256(data).hexdigest()


class Replay:
    """Reads a Saver's folder back. Every body is checked against its sha256
    when it is used, and check_all_used() makes sure every one was used."""

    def __init__(self, folder: Path):
        self.folder = folder
        data = self._read(INDEX_FILE)
        self.sha256 = hashlib.sha256(data).hexdigest()
        try:
            self.run = json.loads(data)
            self._check_index()
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            raise SavedResponsesError(f"{folder / INDEX_FILE} is not a valid index: {exc}") from None
        self.by_url = {entry["url"]: entry for entry in self.run["responses"]}
        self.used: set[str] = set()

    def _read(self, name: str) -> bytes:
        try:
            return (self.folder / name).read_bytes()
        except OSError as exc:
            raise SavedResponsesError(f"can't read {self.folder / name}: {exc}") from None

    def _check_index(self) -> None:
        if self.run["format"] != INDEX_FORMAT:
            raise ValueError(f"format {self.run['format']!r}, expected {INDEX_FORMAT}")
        for key in ("npm", "pypi"):
            if type(self.run[key]) is not int:
                raise ValueError(f"{key!r} is not a number")
        for key in ("date", "fetched_on"):
            if not isinstance(self.run[key], str):
                raise ValueError(f"{key!r} is not a date")
        ranking = self.run["ranking"]
        if ranking is not None and not (isinstance(ranking["name"], str) and SHA256_RE.fullmatch(ranking["sha256"])):
            raise ValueError("the ranking needs a name and a sha256")
        urls = set()
        for entry in self.run["responses"]:
            url = entry["url"]
            if not isinstance(url, str) or url in urls:
                raise ValueError(f"missing or repeated URL {url!r}")
            urls.add(url)
            if "error" in entry:
                if not SAVED_ERROR_RE.fullmatch(entry["error"]):
                    raise ValueError(f"unknown error for {url!r}")
            elif not (BODY_FILE_RE.fullmatch(entry["file"]) and SHA256_RE.fullmatch(entry["sha256"])
                      and type(entry["bytes"]) is int and 0 <= entry["bytes"] <= MAX_RESPONSE_BYTES):
                raise ValueError(f"bad file name, sha256 or size for {url!r}")

    def ranking(self) -> Path | None:
        """The saved ranking file, checked against its sha256 (None: the run had none)."""
        if self.run["ranking"] is None:
            return None
        if hashlib.sha256(self._read(RANKING_FILE)).hexdigest() != self.run["ranking"]["sha256"]:
            raise SavedResponsesError(f"{self.folder / RANKING_FILE} doesn't match its sha256 in the index")
        return self.folder / RANKING_FILE

    def read_json(self, url: str):
        entry = self.by_url.get(url)
        if entry is None:
            raise SavedResponsesError(f"no saved response for {url!r}: has the rule changed since? "
                                      f"(saved by Sandglass {self.run.get('sandglass_version')!r}, "
                                      f"this is {__version__})")
        self.used.add(url)
        if "error" in entry:
            raise OSError(entry["error"])
        path = self.folder / entry["file"]
        try:
            with gzip.open(path) as handle:
                body = handle.read(entry["bytes"] + 1)  # one more than the index says: never unpack a bomb
        except (OSError, EOFError, zlib.error) as exc:
            raise SavedResponsesError(f"can't read {path}: {exc}") from None
        if len(body) != entry["bytes"] or hashlib.sha256(body).hexdigest() != entry["sha256"]:
            raise SavedResponsesError(f"{path} doesn't match its size and sha256 in the index")
        return json.loads(body)

    def check_all_used(self) -> None:
        left = len(self.by_url) - len(self.used)
        if left:
            raise SavedResponsesError(f"{left} saved responses were not used: has the rule changed since? "
                                      f"(saved by Sandglass {self.run.get('sandglass_version')!r}, "
                                      f"this is {__version__})")


# ----- small helpers ---------------------------------------------------------

def show(name: str) -> str:
    """A name for a comment line: a valid name as is, anything else escaped
    (ascii() turns a newline, ../ or odd characters into plain visible text)."""
    return name if valid_name(name) else ascii(name)


def valid_name(name, ecosystem: str = "") -> bool:
    """fullmatch, not match: scan.py's patterns end in `$`, which also
    matches before a final newline ("evil-mcp\n")."""
    if not isinstance(name, str):
        return False
    if ecosystem == "pypi":
        return bool(PYPI_NAME_RE.fullmatch(name))
    if ecosystem == "npm":
        return bool(NPM_NAME_RE.fullmatch(name)) and len(name) <= 214
    return bool(PYPI_NAME_RE.fullmatch(name) or NPM_NAME_RE.fullmatch(name))


def released_on(timestamp) -> date | None:
    """'2026-05-01T12:00:00.000Z' -> the UTC date, or None if unreadable."""
    try:
        moment = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).date()
    except (ValueError, OverflowError):  # OverflowError: year 1 or 9999 moved to UTC
        return None


def semver_key(version: str) -> tuple[int, int, int] | None:
    """A stable npm version -> (major, minor, patch); None for a pre-release
    ('1.0.0-rc.1') or anything that isn't semver. Build metadata ('+build')
    is ignored, as semver says."""
    match = re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?",
                         str(version))
    if not match or match.group(4):
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def github_repo(url, folder: str = "") -> str | None:
    """A repository URL -> 'owner/repo' (lowercase, no .git), plus '/<folder>'
    when the package lives in a folder of it (a monorepo), else None."""
    if not isinstance(url, str):
        return None
    match = GITHUB_RE.search(url)
    if not match or match.group(1).lower() == "sponsors":  # github.com/sponsors/<who>: not a repo
        return None
    repo = match.group(2)
    repo = repo[:-4] if repo.endswith(".git") else repo
    key = f"{match.group(1)}/{repo}".lower()
    tree = GITHUB_TREE_RE.search(url)
    folder = folder or (tree.group(1) if tree else "")
    folder = folder.strip("/").removeprefix("./").lower()
    return f"{key}/{folder}" if folder else key


def stale(released: date, snapshot: date) -> bool:
    return (snapshot - released).days > STALE_DAYS


# ----- npm -------------------------------------------------------------------

def npm_search_url(keyword: str, start: int) -> str:
    query = urllib.parse.urlencode({"text": f"keywords:{keyword}", "size": NPM_PAGE_SIZE, "from": start})
    return f"{NPM_SEARCH_URL}?{query}"


def npm_candidates() -> tuple[list[tuple[str, int]], list[str]]:
    """Every package the keyword searches find, as (name, monthly downloads),
    ranked by downloads then name; and one header line per keyword."""
    downloads: dict[str, int] = {}
    notes = []
    for keyword in NPM_KEYWORDS:
        total, fetched, nameless = 0, 0, 0
        while fetched < NPM_MAX_PER_KEYWORD:
            where = f"npm search keywords:{keyword} from {fetched}"
            try:
                page = ask(npm_search_url(keyword, fetched))
            except FetchFailed as exc:
                raise SearchFailed(f"{where}: {error_text(exc.__cause__)}") from exc
            except RecursionError:
                raise SearchFailed(f"{where}: unreadable JSON") from None
            if not isinstance(page, dict) or not isinstance(page.get("objects"), list):
                raise SearchFailed(f"{where}: not a search answer (no list of objects)")
            total = page.get("total", 0) if isinstance(page.get("total"), int) else 0
            objects = page["objects"]
            for obj in objects:
                name = as_dict(as_dict(obj).get("package")).get("name")
                if not isinstance(name, str):
                    nameless += 1  # can't be a candidate; counted in the header, never dropped silently
                    continue
                monthly = as_dict(as_dict(obj).get("downloads")).get("monthly", 0)
                if not isinstance(monthly, int) or isinstance(monthly, bool):
                    monthly = 0
                downloads[name] = max(downloads.get(name, 0), monthly)
            fetched += len(objects)
            if not objects or fetched >= total:
                break
        note = f"# npm search keywords:{keyword}: total {total}, fetched {fetched}"
        if fetched < total:
            note += f" (stopped at the cap of {NPM_MAX_PER_KEYWORD})"
        if nameless:
            note += f", {nameless} without a readable name (skipped)"
        notes.append(note)
    ranked = sorted(downloads.items(), key=lambda item: (-item[1], item[0]))
    return ranked, notes


def as_dict(value) -> dict:
    """A registry value that should be a JSON object, or {} when it isn't."""
    return value if isinstance(value, dict) else {}


def error_text(exc: BaseException | None) -> str:
    """Why a request failed, in fixed words, for a message."""
    return "unreadable JSON" if isinstance(exc, (json.JSONDecodeError, UnicodeDecodeError)) else error_kind(exc)


def npm_url(name: str) -> str:
    """The package document URL; a scoped name is quoted as @scope%2Fname."""
    return NPM_PACKAGE_URL.format(name=name.replace("/", "%2F"))


def npm_pick(name: str, snapshot: date) -> tuple[str, str | None, str | None]:
    """Fetch one npm package -> (reason, version, repository key)."""
    document = ask(npm_url(name))
    times = document.get("time") or {}
    versions = document.get("versions") or {}
    best = None
    for version, when in times.items():
        key = semver_key(version)
        day = released_on(when)
        if key is None or day is None or day > snapshot or version not in versions:
            continue
        if best is None or (key, version) > best[0]:
            best = ((key, version), version, day)
    if best is None:
        return R_NO_RELEASE, None, None
    _, version, day = best
    manifest = versions[version] or {}
    repository = manifest.get("repository") or document.get("repository") or {}
    if isinstance(repository, str):
        repo = github_repo(repository)
    else:
        repo = github_repo(repository.get("url"), str(repository.get("directory") or ""))
    if manifest.get("deprecated"):
        return R_DEPRECATED, version, repo
    if stale(day, snapshot):
        return R_STALE, version, repo
    if not manifest.get("bin"):
        return R_NO_ENTRY, version, repo
    if not NPM_SDKS & set(manifest.get("dependencies") or {}):
        return R_NO_SDK, version, repo
    return INCLUDED, version, repo


# ----- PyPI ------------------------------------------------------------------

def read_pypi_ranking(path: Path) -> list[tuple[str, int]]:
    """The ranking CSV (`project,downloads`) -> (name, downloads) of the names
    with an `mcp` token, ranked by downloads then name, each name once."""
    try:
        with path.open(encoding="utf-8", newline="") as handle:  # newline="": csv's own rule
            rows = list(csv.reader(handle))
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise SelectError(f"can't read the PyPI ranking {path}: {exc}") from None
    if not rows or [cell.strip() for cell in rows[0]] != ["project", "downloads"]:
        raise SelectError(f"{path}: the first line must be 'project,downloads'")
    seen: dict[str, tuple[str, int]] = {}
    for number, row in enumerate(rows[1:], start=2):
        if not row:
            continue
        # ASCII digits only: str.isdigit() would accept "²", which int() refuses.
        if len(row) != 2 or not re.fullmatch(r"[0-9]+", row[1].strip()):
            raise SelectError(f"{path} line {number}: expected <project>,<downloads>")
        name, count = row[0].strip(), int(row[1])
        if not PYPI_MCP_TOKEN_RE.search(name):
            continue  # never fetched
        key = canonicalize_name(name) if valid_name(name, "pypi") else ascii(name)
        if key not in seen or count > seen[key][1]:
            seen[key] = (name, count)
    return sorted(seen.values(), key=lambda item: (-item[1], item[0]))


def pypi_pick(name: str, snapshot: date) -> tuple[str, str | None, str | None]:
    """Fetch one PyPI project, then the chosen version -> (reason, version,
    repository key)."""
    project = ask(PYPI_PROJECT_URL.format(name=name))
    best, any_release = None, False
    for version, files in (project.get("releases") or {}).items():
        if not isinstance(version, str) or not PYPI_VERSION_RE.fullmatch(version):
            continue  # checked before it goes into a URL ("1.0\n" is refused)
        try:
            parsed = Version(version)
        except InvalidVersion:
            continue
        days = [released_on(f.get("upload_time_iso_8601") or f.get("upload_time")) for f in files or []]
        days = [d for d in days if d is not None]
        if parsed.is_prerelease or not days or min(days) > snapshot:
            continue
        any_release = True
        if all(f.get("yanked") for f in files):  # yanked only when every file is
            continue
        if best is None or parsed > best[0]:
            best = (parsed, version, min(days))
    if best is None:
        return (R_YANKED if any_release else R_NO_RELEASE), None, None
    _, version, day = best
    release = ask(PYPI_RELEASE_URL.format(name=name, version=version))
    info = release.get("info") or {}
    repo = None
    labelled = list((info.get("project_urls") or {}).items())
    preferred = [url for label, url in labelled if str(label).strip().lower() in PYPI_REPO_LABELS]
    others = [url for label, url in labelled if str(label).strip().lower() not in PYPI_REPO_LABELS]
    for url in preferred + others + [info.get("home_page")]:
        repo = github_repo(url)
        if repo:
            break
    if PYPI_INACTIVE in (info.get("classifiers") or []):
        return R_DEPRECATED, version, repo
    if stale(day, snapshot):
        return R_STALE, version, repo
    if not any(f.get("packagetype") == "bdist_wheel" and not f.get("yanked")
               for f in release.get("urls") or []):
        return R_NO_WHEEL, version, repo
    requires = info.get("requires_dist")
    if requires is None:
        return R_NO_METADATA, version, repo
    names = set()
    for line in requires:
        try:
            names.add(canonicalize_name(Requirement(line).name))
        except (InvalidRequirement, TypeError):
            continue  # an unreadable requirement can't be the SDK
    if not PYPI_SDKS & names:
        return R_NO_SDK, version, repo
    return INCLUDED, version, repo


# ----- the selection -----------------------------------------------------------

def select(snapshot: date, npm_cap: int, pypi_cap: int,
           pypi_ranking: list[tuple[str, int]]) -> tuple[list[str], list[str], list[str]]:
    """Walk both rankings (npm first) -> (picked specs, npm search notes,
    one '# considered' line per candidate looked at)."""
    picked: list[str] = []
    considered: list[str] = []
    repos: dict[str, str] = {}  # repository key -> the spec picked from it
    npm_ranked, notes = npm_candidates() if npm_cap else ([], [])
    for ecosystem, ranked, cap, pick in (("npm", npm_ranked, npm_cap, npm_pick),
                                         ("pypi", pypi_ranking, pypi_cap, pypi_pick)):
        count = 0
        for rank, (name, downloads) in enumerate(ranked, start=1):
            if count >= cap:
                break
            reason, spec = _judge(ecosystem, name, snapshot, pick, repos)
            line = f"# {ecosystem} {rank} {show(name)} downloads {downloads}: {reason}"
            if reason == INCLUDED:
                picked.append(spec)
                count += 1
            if spec:
                line += f" {spec}"
            considered.append(line)
    return picked, notes, considered


def _judge(ecosystem, name, snapshot, pick, repos) -> tuple[str, str | None]:
    """One candidate -> (reason, spec). Names are checked before any URL is built."""
    if not valid_name(name, ecosystem):
        return R_INVALID, None
    if name in EXCLUDED_NAMES:
        return R_NOT_SERVER, None
    if name.startswith(OUR_TEST_PREFIX):
        return R_OURS, None
    try:
        reason, version, repo = pick(name, snapshot)
    except FetchFailed:  # HTTP error, timeout, bad JSON: recorded, the run goes on
        return R_FETCH_FAILED, None
    except (AttributeError, TypeError, KeyError, ValueError, OverflowError, RecursionError) as exc:
        # An answer in another shape than the rule reads (e.g. "repository": ["x"]):
        # one odd package never stops the run. Said on stderr too, since a changed
        # registry format, or a bug here, would look the same.
        print(f"{R_UNREADABLE}: {ecosystem} {show(name)} ({type(exc).__name__})", file=sys.stderr)
        return R_UNREADABLE, None
    if version is None:
        return reason, None
    try:
        spec = str(parse_spec(f"{ecosystem}:{name}@{version}"))
    except SpecError:
        return R_INVALID, None
    if reason != INCLUDED:
        return reason, spec
    if repo and repo in repos:
        return R_DUPLICATE.format(spec=repos[repo]), spec
    if repo:
        repos[repo] = spec
    return INCLUDED, spec


def write_list(out: Path, header: list[str], picked: list[str], considered: list[str]) -> None:
    """A backstop: no line may hold a line break, and every spec line must
    parse back to itself, or nothing is written."""
    for spec in picked:
        if str(parse_spec(spec)) != spec:
            raise ValueError(f"not an exact spec: {spec!r}")
    lines = header + picked + ["#", "# considered (rank, name, downloads: reason):"] + considered
    for line in lines:
        if "\n" in line or "\r" in line:
            raise ValueError(f"line break in a list line: {line!r}")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_day(text: str, flag: str) -> date:
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise SelectError(f"{flag} must be a date YYYY-MM-DD, not {text!r}") from None


def main(argv: list[str] | None = None) -> int:
    global answers
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--date", help="the snapshot date, YYYY-MM-DD")
    parser.add_argument("--fetched-on", help="the day the registries are read (default: today)")
    parser.add_argument("--npm", type=int, help=f"npm servers to pick (default {DEFAULT_PER_ECOSYSTEM})")
    parser.add_argument("--pypi", type=int, help=f"PyPI servers to pick (default {DEFAULT_PER_ECOSYSTEM})")
    parser.add_argument("--pypi-ranking", type=Path, help="CSV project,downloads (see selection.md)")
    parser.add_argument("--rebuild", type=Path, metavar="FOLDER",
                        help="build the list again from this <out>.responses folder, without a network")
    parser.add_argument("--out", type=Path, required=True, help="the list file to write (never overwritten)")
    args = parser.parse_args(argv)
    try:
        return run(args)
    except (SelectError, SavedResponsesError) as exc:
        print(f"select_servers: {exc}", file=sys.stderr)
        return 2
    except SearchFailed as exc:
        print(f"select_servers: {exc}; no list written", file=sys.stderr)
        return 1
    finally:
        if isinstance(answers, Saver) and not (answers.folder / INDEX_FILE).exists():
            print(f"select_servers: unfinished, delete or rename {answers.folder} before the next run",
                  file=sys.stderr)
        answers = None


def run(args) -> int:
    """main() after the arguments are parsed: read the registries (or the
    saved responses), select, write the list."""
    global answers
    if args.out.exists():
        raise SelectError(f"{args.out} already exists: a list is never overwritten")
    ranking_path, ranking_name = args.pypi_ranking, None
    replay = None
    if args.rebuild is not None:
        if any(value is not None for value in (args.date, args.fetched_on, args.npm, args.pypi,
                                               args.pypi_ranking)):
            raise SelectError("--rebuild takes its arguments from the saved run: give only --out with it")
        replay = Replay(args.rebuild)
        day, fetched, npm, pypi = (replay.run.get(key) for key in ("date", "fetched_on", "npm", "pypi"))
        ranking_path = replay.ranking()
        ranking_name = replay.run["ranking"] and replay.run["ranking"]["name"]
    else:
        if args.date is None:
            raise SelectError("--date is needed (or --rebuild)")
        day, fetched = args.date, args.fetched_on or date.today().isoformat()
        npm = DEFAULT_PER_ECOSYSTEM if args.npm is None else args.npm
        pypi = DEFAULT_PER_ECOSYSTEM if args.pypi is None else args.pypi
        ranking_name = ranking_path and ranking_path.name
    snapshot = parse_day(day, "--date")
    fetched_on = parse_day(fetched, "--fetched-on")
    if abs((fetched_on - snapshot).days) > 1:
        raise SelectError("run on the snapshot date: --date is more than one day "
                          "from --fetched-on (download counts can't be read for another day)")
    if npm < 0 or pypi < 0 or npm + pypi > MAX_TOTAL:
        raise SelectError(f"--npm and --pypi must be 0 or more, at most {MAX_TOTAL} in total")
    if pypi and ranking_path is None:
        raise SelectError("--pypi-ranking is needed (or --pypi 0)")
    ranking, ranking_bytes, ranking_record, source = [], None, None, "none"
    if ranking_path is not None:
        ranking = read_pypi_ranking(ranking_path)
        ranking_bytes = ranking_path.read_bytes()
        ranking_record = {"name": ranking_name, "sha256": hashlib.sha256(ranking_bytes).hexdigest()}
        source = f"{ascii(ranking_name)} sha256 {ranking_record['sha256']}"

    answers = replay or Saver(args.out.with_name(args.out.name + ".responses"))
    picked, notes, considered = select(snapshot, npm, pypi, ranking)
    if replay:
        replay.check_all_used()
        index_sha256, requests = replay.sha256, len(replay.by_url)
    else:
        index_sha256 = answers.finish({"date": snapshot.isoformat(), "fetched_on": fetched_on.isoformat(),
                                       "npm": npm, "pypi": pypi, "ranking": ranking_record}, ranking_bytes)
        requests = len(answers.entries)

    npm_count = sum(spec.startswith("npm:") for spec in picked)
    header = [
        "# Sandglass server selection (scripts/select_servers.py; rule: docs/research/selection.md)",
        f"# snapshot date {snapshot.isoformat()}, fetched on {fetched_on.isoformat()}",
        *notes,
        f"# pypi ranking: {source}",
        f"# registry responses: {requests} requests, {INDEX_FILE} sha256 {index_sha256}",
        f"# caps: npm {npm}, pypi {pypi}",
        f"# picked: npm {npm_count}, pypi {len(picked) - npm_count}; considered {len(considered)}",
        "# format: one spec per line, for `sandglass batch` (#205)",
    ]
    write_list(args.out, header, picked, considered)
    print(f"wrote {len(picked)} servers to {args.out}")
    unreadable = sum(line.endswith(f": {R_UNREADABLE}") for line in considered)
    if unreadable:
        print(f"{unreadable} of {len(considered)} candidates had {R_UNREADABLE} (named above)", file=sys.stderr)
    if not replay:
        print(f"saved {requests} registry responses in {answers.folder} ({answers.saved_bytes:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
