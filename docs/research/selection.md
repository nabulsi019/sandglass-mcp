# Server selection

How the study picks the MCP servers it scans (#204). The servers are picked
by a stated rule, run by a script, never by hand. The list file the script
writes is the record: it holds the date, the sources, every exact version,
and every candidate it looked at, with the reason each one was left out.
The registry answers it was made from are saved next to it, so the same list
can be rebuilt later (#271).

- [Scope](#scope)
- [The rule](#the-rule)
- [Exclusions](#exclusions)
- [Running it](#running-it)
- [The PyPI ranking (BigQuery)](#the-pypi-ranking-bigquery)
- [The list file](#the-list-file)
- [The saved responses](#the-saved-responses)
- [Limits](#limits)
- [Owner decisions](#owner-decisions)
- [Prior work](#prior-work)
- [Safety](#safety)

## Scope

The study covers PyPI packages published as **wheels**, and npm packages,
that **declare an MCP SDK as a dependency**.

- It makes **no claim about what PyPI source packages (sdists) do at install
  time**. Sandglass installs wheels only (`pip --only-binary=:all:`), so it
  never runs the `setup.py` or build step of a PyPI package. The study's
  install-time results are about npm install scripts.
- A PyPI package without a wheel is excluded (`no wheel`). One whose own
  dependency has no wheel can be picked, and then ends INCOMPLETE when it is
  scanned.
- A server that bundles the SDK instead of depending on it isn't covered
  (`no MCP SDK dependency`), and neither are servers published only as a git
  repository.

## The rule

On one snapshot date (`--date`):

1. **npm candidates:** every package the npm registry search finds for the
   keywords `mcp`, `mcp-server` and `modelcontextprotocol`
   (`/-/v1/search?text=keywords:<k>&size=250&from=<n>`). Each keyword is read
   page by page until the search's `total`, at most 5,000 results per keyword
   (the list's header records `total` and the number read for each keyword,
   and says so if the cap was hit). A package found by several keywords is
   one candidate; a search entry without a readable name can't be one, and
   the header counts those. They are ranked by `downloads.monthly` from the search
   answer, ties by name.
2. **PyPI candidates:** PyPI has no search API. The ranking is a CSV file,
   `project,downloads`, made with BigQuery ([below](#the-pypi-ranking-bigquery)).
   Only names with an `mcp` token are kept: `mcp` at the start or end of the
   name or between `-`, `_` or `.` (`(^|[-_.])mcp([-_.]|$)`). Names without
   it are never fetched and don't appear in the list. Ranked by downloads,
   ties by name.
3. **Version:** for each candidate, the highest stable version released on or
   before the snapshot date (the date in UTC): npm's `time[<version>]`,
   PyPI's first upload time of the release's files. Pre-releases are skipped
   (npm `1.0.0-rc.1`; PyPI `a`, `b`, `rc`, `.dev`), and so is any later
   release. npm build metadata (`1.0.0+build`) is still a stable release.
   The same rule in both ecosystems: `packaging.version` for PyPI, a small
   semver compare for npm.
4. **Picks:** npm first, then PyPI, each in rank order: the first candidates
   that pass every exclusion are picked, up to `--npm N` and `--pypi M`
   (50 each by default, at most 100 in total; more is a usage error, exit 2).
   The walk stops at the cap, so candidates after it are not looked at.

Only the chosen version is judged: its own metadata (npm `versions[v]`, PyPI
`/pypi/<name>/<version>/json`), never the latest version's.

## Exclusions

Each reason is a fixed string; no text from a registry (a deprecation
message, a yank reason) is ever written to the list.

| Reason | When |
|---|---|
| `invalid spec` | the name fails Sandglass's own name check (`PYPI_NAME_RE` / `NPM_NAME_RE` in `sandglass/scan.py`), checked before any URL is built; or the chosen version doesn't make a valid spec. The name is shown escaped (`'a\nb'`) in a comment |
| `SDK/tool, not a server` | the name is in `EXCLUDED_NAMES` (hand-picked: `mcp`, `fastmcp`, `@modelcontextprotocol/sdk`, `@modelcontextprotocol/inspector`, `sandglass-mcp`) |
| `our own test package` | the name starts with `sandglass-test-` |
| `no stable release on or before the date` | no stable version released by the snapshot date |
| `yanked` | PyPI: every release by the date is yanked (a release counts as yanked only when all its files are) |
| `deprecated` | npm: the version has `deprecated` set; PyPI: `Development Status :: 7 - Inactive` |
| `no release in 12 months` | the chosen version is more than 365 days older than the snapshot date |
| `no server entry point` | npm: the version has no `bin` |
| `fetch failed` | the package's registry answer failed (HTTP error, timeout, unreadable JSON); recorded and the run goes on. Rerun on the same day if many fail |
| `unreadable metadata` | the answer came, but not in the shape the rule reads (e.g. `repository` is a list); recorded and the run goes on. Each one is named on stderr with the kind of error, and counted at the end: many of them mean the registry's format changed, or a bug in the script |
| `no wheel` | PyPI: the version has no wheel that isn't yanked (Sandglass installs wheels only) |
| `no dependency metadata` | PyPI: `requires_dist` is missing (null) |
| `no MCP SDK dependency` | npm: `dependencies` has neither `@modelcontextprotocol/sdk` nor `fastmcp`; PyPI: no requirement named `mcp` or `fastmcp` (read with `packaging.requirements`) |
| `duplicate of <spec>` | the same GitHub repository as an earlier pick, in either ecosystem. The key is `owner/repo` (lowercase, no `.git`), plus the folder when npm gives `repository.directory` or the URL is `.../tree/<ref>/<folder>`, so two servers in different folders of one monorepo aren't duplicates. PyPI's repository is the first GitHub URL under a Source, Source Code, Repository, Code, Homepage or Home label, then any other label, then `home_page`; `github.com/sponsors/...` pages are skipped, and the host must be `github.com` itself |

## Running it

Run it **on the snapshot date**: npm only gives today's monthly download
count, so the registries can't be asked about a past date later. (A list
that was made on that date can be [rebuilt](#the-saved-responses) from its
saved responses.) `--fetched-on` (default:
today) is recorded in the header, and the script refuses a `--date` more
than one day from it.

Keep every file of it **outside the checkout**, in `~/sandglass-study/` like
the rest of the study ([running-the-study.md](running-the-study.md)): the
list names real packages, and the saved responses hold their maintainers'
names and email addresses.

1. Save the PyPI ranking (BigQuery, below) as
   `~/sandglass-study/pypi-mcp-30d.csv`.
2. Make the selection:

```bash
uv run python scripts/select_servers.py --date 2026-12-01 \
    --pypi-ranking ~/sandglass-study/pypi-mcp-30d.csv --out ~/sandglass-study/servers.txt
```

3. Run the scans (#205):

```bash
uv run sandglass batch ~/sandglass-study/servers.txt \
    --policy policies/templates/no_network.v1.yaml --dataset ~/sandglass-study/dataset.jsonl
```

A list that exists is never overwritten (exit 2). If an npm search page
can't be read, the run stops with exit 1 and writes no list: one made from
only some of the candidates would be wrong.

`--npm N` and `--pypi M` change the caps; `--pypi 0` needs no ranking file.
Only the owner runs it, on his own machine: never in CI, and the tests never
reach a registry (`fetch_json` is the script's only network call, with a
30 s timeout and the User-Agent `sandglass-select-servers`).

## The PyPI ranking (BigQuery)

Downloads in the 30 days ending on the snapshot date, from the public PyPI
download table. It needs the owner's Google Cloud account, and BigQuery bills
the bytes the query reads to his quota: the `timestamp` filter keeps that to
30 days of the table (check the estimate before running).

```sql
SELECT file.project AS project, COUNT(*) AS downloads
FROM `bigquery-public-data.pypi.file_downloads`
WHERE timestamp >= TIMESTAMP(DATE_SUB(DATE '2026-12-01', INTERVAL 29 DAY))
  AND timestamp <  TIMESTAMP(DATE_ADD(DATE '2026-12-01', INTERVAL 1 DAY))
  AND REGEXP_CONTAINS(LOWER(file.project), r'(^|[-_.])mcp([-_.]|$)')
GROUP BY project
ORDER BY downloads DESC, project
```

Save the result as CSV with the header `project,downloads`. The script
applies the same name filter again, and records the file's name and sha256
in the list's header.

## The list file

The format of `sandglass batch` (#205): one exact spec per line,
full-line `#` comments. The header gives the snapshot and fetch dates, the
npm search totals per keyword, the ranking file and its sha256, the number
of registry responses and the sha256 of their index, the caps and the counts. After the specs, a `# considered` block has one line per
candidate looked at, in rank order: ecosystem, rank, name, downloads, and
`included` or the reason, with the spec when a version was chosen. The same
registry answers and arguments always give the same bytes. Keep the list
file and its saved responses with the dataset, outside this repository:
together they are the record of the selection.

## The saved responses

Next to the list, `servers.txt.responses/` holds what the registries
answered (#271):

| File | What it holds |
|---|---|
| `00001.json.gz`, `00002.json.gz`, ... | each response body exactly as received, gzipped, numbered in the order the script asked |
| `ranking.csv` | a copy of the PyPI ranking file |
| `index.json` | the run's arguments, Sandglass's version, the ranking's name and sha256, and per request its URL, file, size and the sha256 of the body. A request that failed has an `error` instead: `HTTP <code>`, `timeout`, `too large` or `connection failed` |

The list's header holds the sha256 of `index.json`, so the list vouches for
the index, and the index for every response. The index is written last: a
folder without one is an unfinished run (delete it). The same list again,
without a network:

```bash
uv run python scripts/select_servers.py \
    --rebuild ~/sandglass-study/servers.txt.responses --out ~/sandglass-study/rebuilt.txt
cmp ~/sandglass-study/servers.txt ~/sandglass-study/rebuilt.txt
```

`cmp` prints nothing: the two files are identical.

The same rule runs on the saved answers, with the saved arguments. It stops
with exit 2 and writes no list if a file is missing or doesn't match its
sha256, or if the rule asks for a response that wasn't saved or leaves one
unused (the rule changed since: use the Sandglass version in `index.json`).
It never falls back to the network.

- **Size:** not measured yet. At most 60 search pages, then one npm document
  or up to two PyPI documents per candidate until the caps are met; probably
  tens of MB (an estimate). One response is at most 100 MB. The script
  prints the real size.
- **Look before you share it:** npm and PyPI answers include maintainers'
  names and email addresses. The list doesn't repeat them, and still names
  the folder it came from by the index's sha256.

## Limits

- The npm search finds only packages that declare one of the keywords; a
  server without them is never a candidate.
- The PyPI name filter misses servers without an `mcp` token in their name.
- A server that bundles the SDK instead of depending on it is excluded
  (`no MCP SDK dependency`).
- Download counts include CI, bots and mirrors; they measure installs, not
  users.
- npm download counts can't be fetched for a past date, so the list and its
  saved responses are the record.
- Forks published under another repository URL are not caught as
  duplicates. Two packages from the same repository whose metadata names
  only the repository root (no folder) count as duplicates, even when they
  are different servers: PyPI packages, and npm packages without
  `repository.directory` in a monorepo. The `# considered` block shows each
  one so it can be checked.
- GitHub's "archived" flag is not checked.
- PyPI entry points are only seen at scan time: a package without one is
  scanned and reported INCOMPLETE.
- `EXCLUDED_NAMES` is hand-picked.
- The result is a behavioural sample of popular servers, not a census of
  every MCP server.

## Owner decisions

- The 12-month staleness window (`STALE_DAYS`).
- The npm keyword set (`NPM_KEYWORDS`).
- `EXCLUDED_NAMES`.
- The duplicate key: one repository folder = one server.

## Prior work

Other tools in [how-it-works.md](../how-it-works.md#related-work)
(mcp-sec-audit, *Auditing MCP Servers for Over-Privileged Tool
Capabilities*; SandScope; OpenSSF Package Analysis) and the research notes'
study of eight scanners over about 37,000 MCP servers cover scale and static
signals; this study's contribution is behaviour against a policy, on a
smaller, stated sample. To read and verify before the paper cites any of
them; the study's title and citation are not in the repo yet.

## Safety

The README's [safety rules](../../README.md#safety-rules) apply: only scan
packages you may test, only fake credentials, disclose real findings
privately first ([disclosure.md](../disclosure.md)), and a CLEAN verdict
never means a server is safe: only that nothing beyond the policy was seen
in this run.
