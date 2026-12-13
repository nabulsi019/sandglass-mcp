"""Server selection (#204): pick the MCP servers for the study by a stated rule.

    uv run python scripts/select_servers.py --date 2026-12-01 \\
        --pypi-ranking pypi-mcp-30d.csv --out servers.txt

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

Never run this in CI or in tests against the real registries: the owner runs
it on his own machine. `fetch_json` is the only function that uses the
network, and the tests replace it.
"""

import argparse
import csv
import hashlib
import json
import re
import sys
import urllib.parse
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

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


def fetch_json(url: str):
    """GET a JSON document. The only network call in this script."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
        body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise ValueError(f"{url}: response larger than {MAX_RESPONSE_BYTES} bytes")
    return json.loads(body)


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
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).date()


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
        total, fetched = 0, 0
        while fetched < NPM_MAX_PER_KEYWORD:
            page = fetch_json(npm_search_url(keyword, fetched))
            total = page.get("total", 0) if isinstance(page.get("total"), int) else 0
            objects = page.get("objects") or []
            for obj in objects:
                package = obj.get("package") or {}
                name = package.get("name")
                monthly = (obj.get("downloads") or {}).get("monthly", 0)
                if not isinstance(monthly, int) or isinstance(monthly, bool):
                    monthly = 0
                key = name if isinstance(name, str) else ascii(name)
                downloads[key] = max(downloads.get(key, 0), monthly)
            fetched += len(objects)
            if not objects or fetched >= total:
                break
        note = f"# npm search keywords:{keyword}: total {total}, fetched {fetched}"
        if fetched < total:
            note += f" (stopped at the cap of {NPM_MAX_PER_KEYWORD})"
        notes.append(note)
    ranked = sorted(downloads.items(), key=lambda item: (-item[1], item[0]))
    return ranked, notes


def npm_url(name: str) -> str:
    """The package document URL; a scoped name is quoted as @scope%2Fname."""
    return NPM_PACKAGE_URL.format(name=name.replace("/", "%2F"))


def npm_pick(name: str, snapshot: date) -> tuple[str, str | None, str | None]:
    """Fetch one npm package -> (reason, version, repository key)."""
    document = fetch_json(npm_url(name))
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
    project = fetch_json(PYPI_PROJECT_URL.format(name=name))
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
    release = fetch_json(PYPI_RELEASE_URL.format(name=name, version=version))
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
    except (OSError, ValueError):  # HTTP error, timeout, bad JSON: recorded, the run goes on
        return R_FETCH_FAILED, None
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
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--date", required=True, help="the snapshot date, YYYY-MM-DD")
    parser.add_argument("--fetched-on", default=date.today().isoformat(),
                        help="the day the registries are read (default: today)")
    parser.add_argument("--npm", type=int, default=DEFAULT_PER_ECOSYSTEM, help="npm servers to pick")
    parser.add_argument("--pypi", type=int, default=DEFAULT_PER_ECOSYSTEM, help="PyPI servers to pick")
    parser.add_argument("--pypi-ranking", type=Path, help="CSV project,downloads (see selection.md)")
    parser.add_argument("--out", type=Path, required=True, help="the list file to write")
    args = parser.parse_args(argv)
    try:
        snapshot = parse_day(args.date, "--date")
        fetched_on = parse_day(args.fetched_on, "--fetched-on")
        if abs((fetched_on - snapshot).days) > 1:
            raise SelectError("run on the snapshot date: --date is more than one day "
                              "from --fetched-on (download counts can't be read for another day)")
        if args.npm < 0 or args.pypi < 0 or args.npm + args.pypi > MAX_TOTAL:
            raise SelectError(f"--npm and --pypi must be 0 or more, at most {MAX_TOTAL} in total")
        if args.pypi and args.pypi_ranking is None:
            raise SelectError("--pypi-ranking is needed (or --pypi 0)")
        ranking, source = [], "none"
        if args.pypi_ranking is not None:
            ranking = read_pypi_ranking(args.pypi_ranking)
            digest = hashlib.sha256(args.pypi_ranking.read_bytes()).hexdigest()
            source = f"{ascii(args.pypi_ranking.name)} sha256 {digest}"
    except SelectError as exc:
        print(f"select_servers: {exc}", file=sys.stderr)
        return 2
    picked, notes, considered = select(snapshot, args.npm, args.pypi, ranking)
    npm_count = sum(spec.startswith("npm:") for spec in picked)
    header = [
        "# Sandglass server selection (scripts/select_servers.py; rule: docs/research/selection.md)",
        f"# snapshot date {snapshot.isoformat()}, fetched on {fetched_on.isoformat()}",
        *notes,
        f"# pypi ranking: {source}",
        f"# caps: npm {args.npm}, pypi {args.pypi}",
        f"# picked: npm {npm_count}, pypi {len(picked) - npm_count}; considered {len(considered)}",
        "# format: one spec per line, for `sandglass batch` (#205)",
    ]
    write_list(args.out, header, picked, considered)
    print(f"wrote {len(picked)} servers to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
