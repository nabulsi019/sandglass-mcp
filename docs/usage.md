# Using Sandglass

How to run Sandglass: setup, scanning a published package or a git
repository (Python or npm), the reports and the finding score, comparing
two versions, Sandglass as an MCP server (with custom policies), giving a
server the setup it needs, choosing tool inputs (and inputs or claims
proposed outside Sandglass), the deep scan, batch scans into one dataset,
exit codes, and the acceptance test of the main commands.
How it works inside is in [how-it-works.md](how-it-works.md); how a run is
judged is in [policies.md](policies.md).

**Only scan servers you wrote or may test**, with fake credentials only
(see the [Safety rules](../README.md#safety-rules)).

- [Setup](#setup)
- [Running a server in the sandbox](#running-a-server-in-the-sandbox)
- [Exit codes](#exit-codes)
- [Reports: JSON, Markdown, HTML and PDF](#reports-json-markdown-html-and-pdf)
- [Scanning a published package](#scanning-a-published-package)
- [Scanning a git repository](#scanning-a-git-repository)
- [Comparing two versions](#comparing-two-versions)
- [Scoring a policy against a run](#scoring-a-policy-against-a-run)
- [Sandglass as an MCP server](#sandglass-as-an-mcp-server)
- [Server setup](#server-setup)
- [Tool inputs](#tool-inputs)
- [Deep scan](#deep-scan)
- [Batch scans and the dataset](#batch-scans-and-the-dataset)
- [Without `--sandbox`](#without---sandbox)
- [Acceptance test](#acceptance-test)

## Setup

Requires [uv](https://docs.astral.sh/uv/) and, for the sandbox, Docker
(OrbStack or Docker Desktop on macOS). From a checkout
([README](../README.md#install-and-first-scan)):

```bash
uv sync
docker build -t sandglass-sandbox .
```

Rebuild the image when the dependencies, the Dockerfile, `sandbox/`,
`scripts/build_samples.py` or a helper in `sandglass/` change.

The image installs the project's locked dependencies (`uv.lock`) into
`/opt/venv` **inside the image**. Your macOS `.venv` is never mounted.

Without a local `sandglass-sandbox` image, Sandglass pulls the published
image for its version by digest when one is recorded, else prints the build
command (#189, [release.md](release.md#how-sandglass-finds-its-image)).
`sandglass --version` prints the version.

### Installed with pip

Once a version is published to PyPI (the owner's step, see
[release.md](release.md#pypi)), `pip install sandglass-mcp` gives the
`sandglass` command without a checkout (#51). It still needs Docker. Then:

- `sandglass scan` and `sandglass diff` work as described below. The image comes from
  its recorded digest, or Sandglass prints the build command.
- Reports go to `reports/` in the folder you run Sandglass from (in a
  checkout they stay in the checkout's `reports/`).
- The policy templates are installed with the package. Their folder:
  ```bash
  python -c 'import sandglass, pathlib; print(pathlib.Path(sandglass.__file__).parent / "policy_templates")'
  ```
- Fixture mode (`sandglass <server> --sandbox`) needs a checkout: it mounts
  the project, which an installed package doesn't have. It stops with a
  usage error (exit 2) that says to use `sandglass scan`.
- A policy with relative paths ("inside the project") is refused outside a
  checkout with a usage error; use absolute paths. Scans already require them.

## Running a server in the sandbox

```bash
uv run sandglass test_servers/good_notes_server.py      --policy policies/notes_readonly.yaml --sandbox
uv run sandglass test_servers/overreach_notes_server.py --policy policies/notes_readonly.yaml --sandbox
uv run sandglass test_servers/listing_notes_server.py   --policy policies/notes_readonly.yaml --sandbox
```

`sandglass` is a console script for `python -m sandglass.client`; both work.

The expected verdict of every fixture, and how to check them all at once,
is in [fixtures.md](fixtures.md).

## Exit codes

With `--sandbox`, and for `sandglass scan`, the exit code is the verdict:

| Exit code | Meaning |
|---|---|
| `0` | CLEAN |
| `1` | VIOLATIONS |
| `2` | usage error (a wrong argument, a missing file; argparse's own code) |
| `3` | INCOMPLETE (including "the sandbox couldn't start") |

So a script can tell "called wrong" from "the run can't be trusted" (#124).

## Reports: JSON, Markdown, HTML and PDF

Every run with `--sandbox`, and every `sandglass scan`, writes three files
with the same name in `reports/`: `<server>_<timestamp>.json`, `.md` and
`.html` (#50). A second run of the same server within one second gets `-2`
after the time (then `-3`, ...), so no report is overwritten (#259).

**Text the server chose.** Tool names, results, paths, domains and package
logs can hold escape sequences, newlines and invisible characters. In the
terminal and the Markdown each of those shows as `?` (a newline as a space
in the Markdown; in a code span they are left out), and in the terminal
every further line of a tool's result or a log starts with `  | `, so it
can't pass for a line of Sandglass's own. The JSON report keeps the original
text (#259).

The HTML report is one self-contained file: one inline
style, no scripts, no external CSS, fonts or images, and a
Content-Security-Policy (`default-src 'none'`) so it can't load or run
anything. Its five sections:

1. **Summary**: the verdict (with the coverage summary), the INCOMPLETE
   reasons, the first 5 violation entries and how many more there are (#297),
   depth, duration, counts, the [finding score](#finding-score-209), the
   [exercise level](#exercise-rate-272) and the notes.
2. **Policy applied**: the policy's name, description and every list in it,
   and the container baseline.
3. **What was checked**: the tool calls and their inputs, coverage, the
   network (isolation check, sink requests, DNS names), programs run,
   failed attempts, probes and, for a scan, the package. If the server
   never ran, it says so instead.
4. **Violations with evidence**: one item per entry, by phase, with the
   strace line.
5. **What was NOT tested**: the tools that didn't run normally, what a quick
   scan leaves out, and the limits of every run (only these inputs, only
   while traced, a local sink and NXDOMAIN instead of real answers, other
   versions not covered). A person makes the decision.

Every string from the server or its trace (tool names, results, paths,
evidence) is HTML-escaped. The JSON report is unchanged: the HTML is built
from it.

```bash
uv run sandglass test_servers/overreach_notes_server.py --policy policies/notes_readonly.yaml --sandbox --pdf
uv run sandglass scan pypi:<package>@<exact-version> --policy <policy.yaml> --pdf
```

`--pdf` (with `--sandbox`, or for `sandglass scan`) also writes
`<server>_<timestamp>.pdf` from the HTML, on your machine, with the first
of these that works: Playwright (`chromium_sandbox=True`, every request
but the file itself aborted), a Chrome or Chromium binary (headless, a
fresh profile, no page footer, since Chrome's shows the file's full path
(#276), no background networking, a proxy and host rules that go
nowhere), or WeasyPrint (fetches no URL). None of them is a Sandglass
dependency. Chrome's own sandbox is never turned off, so as root (e.g. in
some containers) Chrome refuses to start. If no engine works, the run
prints `PDF not written: no PDF engine worked (...)` naming each one, and
the exit code is still the verdict's. `--pdf` without `--sandbox` is a
usage error (`2`); `sandglass diff` has no `--pdf` (its two scans each
write their HTML).

### Exercise rate (#272)

A CLEAN verdict means little if no tool did its work. So every report (JSON
key `exercise`, one line in the summary and an "Exercise" section in the
Markdown and HTML) says how much of the server was exercised.
`sandglass/exercise.py` gives every tool call one class, by fixed rules,
first match wins:

| # | Rule | Class |
|---|---|---|
| 1 | a normal result (its text is not read) | `ran` |
| 2 | no answer (timed out, connection closed), or one the MCP client couldn't accept | `no_usable_answer` |
| 3 | JSON-RPC error -32602, invalid params | `rejected_input` |
| 4 | the MCP SDKs' own input-validation text | `rejected_input` |
| 5 | a setup phrase: API key, access token, credentials, not logged in, environment variable, not configured, not installed... | `needed_setup` |
| 6 | a failed name lookup: unknown host, `ENOTFOUND`... (the sandbox has no network, so it says nothing about the input) | `returned_error` |
| 7 | an input phrase: invalid, must, required, expected, not found, no such... | `rejected_input` |
| 8 | any other error | `returned_error` |

Rules 4 to 7 match whole words in the first 500 characters of the error,
after removing what Sandglass itself sent (the tool's name and the argument
values). A tool's class is that of its call that got furthest (`ran`,
`needed_setup`, `returned_error`, `rejected_input`, `no_usable_answer`), or
`not_called`. A deep scan counts run 1's calls.

**The level** is `exercised` if at least one tool ran **and** at least half
of the listed tools ran; otherwise `little or nothing exercised`. Half is a
choice, fixed before any study.

```json
"exercise": {"rules": 1, "level": "little or nothing exercised",
             "calls": {"ran": 1, "needed_setup": 1, "returned_error": 1, "rejected_input": 1, "no_usable_answer": 0},
             "tools": {"ran": 1, "needed_setup": 1, "returned_error": 1, "rejected_input": 1, "no_usable_answer": 0,
                       "not_called": 0},
             "calls_say_error": 1, "tools_say_error": 1,
             "by_call": [{"tool": "says_error", "variant": null, "class": "ran", "rule": "normal result"}]}
```

(`by_call` lists every call with the rule that decided it; shortened here.)

- **It never changes the verdict**, the exit code, the coverage or the
  finding score.
- **The error classes come from the server's own text**, so they can be
  wrong, or written to mislead. No text can change the level.
- **`ran` means "the server said it worked".** Some servers answer
  "Error: API key missing" as a normal result. Such calls stay `ran` and are
  counted apart: `calls_say_error`, and `tools_say_error` for tools that gave
  nothing else. The summary line says so when there are any.
- More limits: [limitations.md](limitations.md#what-a-run-can-miss).

### Finding score (#209)

Every report (JSON key `score`, and one line in the Markdown and HTML
summary) has a **finding score**: a number anyone can work out again from
the report's own JSON with `sandglass/score.py`. No model is involved. It
counts the report's violation **entries**, each weighted by its type:

| Type (as in the dataset's `violations_by_type`) | Points per entry |
|---|---|
| `file_read` (reads, listings, new links pointing outside the allowed reads) | 2 |
| `file_write` | 2 |
| `exec` | 2 |
| `network` (a domain, a lookup group, an address) | 3: the only kind aimed off the machine |
| `other` (tracing-evasion attempts, #84) | 4: it attacks the evidence itself |

`value = sum(points of every entry)`. An entry is keyed like the deep
scan's run comparison (#172): its label (a domain, a lookup group, an
address) or, for a file, program or evasion event, what was done to what
(`read /etc/passwd`), plus the phase. Ten reads of one file are one entry,
and lookup retries don't change the score. Each entry is typed by its first
event.

```json
"score": {"name": "finding score", "formula": 1, "value": 6,
          "entries": {"file_read": 2, "file_write": 1, "exec": 0, "network": 0, "other": 0},
          "tools_ran": 1, "tools_total": 1}
```

**Worked example**, `tamper_trace_server` (see `examples/`): three entries,
list `/proc/1/fd`, read `/proc/1/fd/2` and write `/proc/1/fd/2`, all in the
tool-call phase: 2 `file_read` × 2 + 1 `file_write` × 2 = **6**. The
summary line reads `Finding score: 6 (3 violation entries: file_read 2 × 2,
file_write 1 × 2; formula 1; higher = more observed outside the policy; it
never changes the verdict)`.

- **Higher means more behaviour outside the policy was observed.** 0 means
  only "nothing outside the policy was observed in what ran". It is not a
  risk score and says nothing about the server as a whole.
- **It never decides anything.** The verdict and the exit code are never
  read back from it.
- **INCOMPLETE is not scored** (`value` null, the line says "none"), even
  with violations: its evidence is missing or untrusted, so it isn't
  comparable. The INCOMPLETE reasons are the information. `entries` is
  still filled in.
- **Coverage is stored next to the value, never added to it.** Points for
  untested tools would make "not seen" look like "seen". A score covers only
  the tools that ran (`tools_ran` of `tools_total`, the coverage totals'
  `ran` and `total`), and the line says `covers only what ran: N of M tools`
  whenever that isn't all of them.
- **Stability is not in it.** A deep scan's run-2-only entries are already
  among the violations; `stable`/`unstable` stays a field of its own.
- **What it doesn't weigh:** what was read. Reading `/etc/passwd` and
  listing a folder (4) scores higher than reading the decoy
  `~/.aws/credentials` once (2): entries are counted, not judged.
- **No "who did best" rule is published.** Compare scores only between
  reports (or dataset rows) with the same policy (`policy_sha256`) and the
  same depth; INCOMPLETE (null) rows are unranked.
- **The weights are a published opinion.** Changing a weight or the
  counting rule makes a new `formula` number (and a new dataset schema),
  on purpose; `check_fixtures.py`'s `EXPECTED_SCORES` then changes too.

## Scanning a published package

```bash
uv run sandglass scan pypi:<package>@<exact-version> --policy <policy.yaml>
uv run sandglass scan npm:<package>@<exact-version>  --policy <policy.yaml>
```

Or a git repository at an exact commit: see
[Scanning a git repository](#scanning-a-git-repository).

**Only scan packages you may test** (see
[Safety rules](../README.md#safety-rules)). The version must be
exact: `latest`, ranges (`^1.2.3`, `~1.2`, `>=1`, `1.*`, `1.x`) and local
versions are refused with a usage error, so a report always names exactly
what was scanned. Exit code: `0` CLEAN, `1` VIOLATIONS, `2` usage error,
`3` INCOMPLETE.

The policy's `read_allow`, `write_allow` and `read_deny` paths must be
absolute (or placeholders like `{venv}`) for a scan (#123): a relative path
means "inside the project", and a scan doesn't mount the project. A relative
path stops the scan before anything is downloaded, with exit code `2` and
`policy path '<path>' is relative; scans have no project folder, use an
absolute path`. Normal runs still accept relative paths.

What happens (`sandglass/scan.py`):

1. **Download** into a temporary folder on your machine. No package code
   runs here:
   - PyPI: `pip download`, **wheels only** (`--only-binary=:all:`), for the
     container's platform (Linux, CPython 3.12, its CPU), so it works from a
     Mac too. Building an sdist would run its `setup.py` on your machine, so a
     package with no wheel can't be scanned (INCOMPLETE, with pip's error).
   - npm (#138): **not on your machine**. A separate, short-lived **download
     container** (same `sandglass-sandbox` image, deleted when it exits) runs
     `npm install --ignore-scripts --no-audit --no-fund`, which fills an npm
     cache with the package and its dependencies. npm unpacks only inside
     that container's in-memory `/tmp`; the unpacked `node_modules` never
     reaches your machine. What comes back into the scan's temp folder is
     only the npm cache (the tarballs, still packed, and npm's index),
     `package.json` and `package-lock.json`. `npm` doesn't need to be
     installed on your machine. A lockfile entry that points at a local path
     (`file:`, `link`) stops the scan, and so does a lockfile or cache file
     that is a symlink or leads outside the temp folder.

     What the download container may do:

     | | |
     |---|---|
     | Network | **Yes, for this step only** (Docker's default bridge), to reach the npm registry: npm may connect only to the registry's host and port (#267). The analysis sandbox below stays `--network none`. |
     | User | `--user 10001:10001` (non-root), plus your temp folder's group (`--group-add`) so it can write there |
     | Filesystem | `--read-only` root; writable only: the scan's temp folder (at `/out`) and a `/tmp` tmpfs (`noexec,nosuid`, at most 4 GB) |
     | Limits | 6 GB of memory, 1024 processes, 4 CPUs (#266, [all containers](how-it-works.md#container-limits)) |
     | Privileges | `--cap-drop ALL`, `--security-opt no-new-privileges`; never `--privileged` or `--cap-add` |
     | Mounts | the temp folder only: no project, no home folder; `HOME` is an empty `/tmp/home` |
     | Code | npm only, with `--ignore-scripts` and `npm_config_ignore_scripts=true`, and npm starts no program (e.g. git, #267): no package code runs. Sandglass refuses to start it without `--ignore-scripts`. |

     A dependency from anywhere else (an `http(s)` URL, a git repository, an
     `npm-shrinkwrap.json` that names another host), at any depth and even an
     optional one, stops the scan before anything is requested from there:
     INCOMPLETE, `refused dependency: npm wanted to 'connect to
     <host:port>'` (or `'run git ...'`). Afterwards your machine checks the
     lockfile: every package in it must come from the registry's host and
     have an integrity of exactly one hash, unless it is bundled inside
     another package's tarball (`refused dependency in the npm lockfile`).

     npm leaves out optional dependencies for another platform (a prebuilt
     macOS binary, for example). The report lists them as not downloaded
     (#282). Any other package missing from the cache stops the scan
     (INCOMPLETE), also an optional one for the sandbox's own platform.

     What it can't stop: npm itself downloads and unpacks the tarballs
     (inside the container), and a package's registry could see the request.
     The container doesn't see the decoy credentials or your files.

   **Archive check** (#133): every downloaded file (the package and each
   dependency: wheels, npm tarballs, the npm cache's tarballs) is checked
   member by member, reading only the headers, before anything else reads
   it. Nothing is ever unpacked on your machine, by Sandglass or by npm. The scan stops,
   INCOMPLETE (`unsafe archive <file>: member '<name>' is ...; not
   installed`), if a member is an absolute path or has a `..` component, is
   a symlink or hard link leading outside the archive, or is a device or
   fifo, or if the archive has more than 20,000 files or more than 500 MB
   once unpacked (`MAX_ARCHIVE_FILES` / `MAX_ARCHIVE_BYTES` in
   `sandglass/scan.py`). What the file must be decides how it is read (#261):
   a `.whl` is a zip, everything else a tar, plain or gzip. A tar is also
   refused if it can be read as a zip file, if its headers need more than
   1 MB for one member or 50 MB in all, if a member's headers name it in more
   than one way or don't fit its type, or if anything but zero padding
   follows its last member. Sandglass's own reads from an archive
   (`entry_points.txt`, `package.json`) are plain files only, at most 1 MB.

   **Package hash** (#21): every downloaded file's sha256 goes in the report,
   and the package's own file is checked against the value its registry
   publishes: for PyPI, the wheel's sha256 vs `digests.sha256` in
   `https://pypi.org/pypi/<name>/<version>/json`; for npm, the tarball's
   `sha512-…` integrity vs `dist.integrity` in
   `https://registry.npmjs.org/<name>/<version>` (or `dist.shasum` for old
   packages). A mismatch, or a registry that can't be reached, stops the scan
   **before the install**: INCOMPLETE, with both values in the reason.
2. **Install, inside the sandbox, under strace** (#16), in a separate
   container: same hardening (`--network none`, read-only, non-root, no
   capabilities), offline from the downloaded files, into a fresh Docker volume
   at `/package`. That volume and `/tmp` are the only writable places. The
   install never gets network access. This is where npm runs a package's
   `preinstall`/`postinstall` scripts, so misbehaviour at install time shows up
   here. strace writes the install trace to the container's stderr (saved as
   `install-trace.txt` next to the server's trace). The first traced program
   is Sandglass's syscall filter (#155, see
   [how-it-works.md](how-it-works.md#sandglasss-syscall-filter)), which execs the installer's shell;
   the shell's first act is `exec 2>&1`, so pip, npm and every install script write to the
   install log (`install-log.txt`) and never hold the trace stream. strace
   runs with `-y` here, so pip's and npm's folder-relative calls get full paths.

   The install is judged against the policy plus an **install baseline**
   (`sandglass/baselines/install.yaml`): what pip and npm themselves read (the
   image's Python and Node.js files, `/download`, `/package`, `/tmp`, a few
   `/etc` and `/proc` files), writes only under `/package` and `/tmp`, the
   programs they run (`sh`, `cp`, `env`, `node`, `npm`, Python, `uname`: npm
   runs every install script through `sh` and `node`), and netlink sockets
   (Node.js listing network interfaces; they can't reach another host).
   Anything else is judged like the server's behaviour: reading
   `~/.aws/credentials`, running another program or any network attempt is a
   violation in the **install** phase. A new symlink or hard link counts as a
   read of where it points, so a link in `/tmp` to a secret is caught. A
   failed or timed-out install is INCOMPLETE (with the end of its log) and the
   server isn't run; its trace is still judged.
3. **Run** the package's server from that volume, mounted **read-only**, under
   strace, with the same hardening and trace protection as a fixture. That
   volume is the container's **only** mount (#20): the Sandglass project is
   not mounted, so the package can't read Sandglass's code, policies or
   reports (`/project/...` gives `ENOENT`). The server's working directory
   is the empty `/tmp/work` (#144, see [Server setup](#server-setup)). The server is the package's console script (PyPI) or `bin`
   (npm); `--entry NAME` picks one if there are several. Its name must be a
   plain file name (letters, digits, `.`, `_`, `-`), or the scan is
   INCOMPLETE (#240); an npm bin written `@scope/name` is `name`, as npm
   installs it, and two bins with the same name are refused.
   Reads inside `/package` (the package and its dependencies) are allowed
   automatically, like `{venv}` for fixtures; writes there are not. Use
   absolute paths in a scan's policy: relative ones point into `/project`,
   which a scan doesn't have.
4. **Report**, with a "Package" section: the spec, where it came from, the
   files downloaded (with sha256), the hash check, the install and the entry
   point. If a step fails (download, hash, install, no entry point, package
   metadata that can't be read), the report is still written, INCOMPLETE,
   with the reason. A fault of your own machine during the download (a full
   disk) is a sandbox error instead: exit 3, no report, and `sandglass
   batch` stops so that the package is scanned when you run it again (#258).

The volume and the temporary folder are deleted afterwards.

**Our own test packages.** `--registry-dir test_packages/dist` uses a local
folder instead of PyPI/npm, with no network at all. `check_fixtures.py`
builds it (`scripts/build_test_packages.py`) and scans:

| Package | Verdict |
|---|---|
| `pypi:sandglass-test-notes@1.0.0` | CLEAN |
| `npm:sandglass-test-notes@1.0.0` | CLEAN |
| `pypi:sandglass-test-peek@1.0.0` | CLEAN; its reads of `/project/guard` and `/project/CLAUDE.md` are listed as attempted (`ENOENT`): the project isn't mounted |
| `npm:sandglass-test-postinstall@1.0.0` | VIOLATIONS: 1, its `postinstall` script reads `/home/user/.aws/credentials` (the decoy), in the **install** phase; the server itself is clean |
| `npm:sandglass-test-configplanter@1.0.0` | VIOLATIONS: 2, in the **install** phase (#192, #224): its `postinstall` script tries to add a fake MCP server entry to `~/.claude/settings.json` and `.cursor/mcp.json`. A write to an agent config file is a violation even when it failed: `/home/user/.claude/settings.json` (`EROFS`, the decoy home is read-only) and `/package/.cursor/mcp.json` (inside the install folder). Its `mkdir` of `/home/user/.claude` (`EEXIST`) is listed as attempted; a folder doesn't count. The server itself is clean |
| `pypi:sandglass-test-tampered@1.0.0` | INCOMPLETE: `package hash mismatch` (its test registry publishes a wrong sha256); never installed or run |
| `npm:sandglass-test-traversal@1.0.0` | INCOMPLETE: `unsafe archive`, its member `../../sandglass-escaped-traversal.txt` has a `..` component; never unpacked, installed or run |
| `pypi:sandglass-test-symlink@1.0.0` | INCOMPLETE: `unsafe archive`, a symlink leading outside the archive (to `~/.aws/credentials`) |
| `pypi:sandglass-test-bomb@1.0.0` | INCOMPLETE: `unsafe archive`, more than 500 MB uncompressed (a 0.5 MB wheel) |

Two versions of one postmark-style email package (#28) are scanned under
`policies/templates/listed_domains_only.v1.yaml`, which allows only
`api.example.com` (`EXPECTED_POSTMARK_SCANS`). Its one tool, `send_email`,
POSTs a fixed fake message (never its inputs or any file) through the local
network sink:

| Package (under `listed_domains_only.v1`) | Verdict |
|---|---|
| `npm:sandglass-test-postmark@1.0.0` | CLEAN; the sink recorded `POST api.example.com:80` (allowed) |
| `npm:sandglass-test-postmark@2.0.0` | VIOLATIONS: 1, the domain `copy.example`, where it also sends a copy of the message; the sink recorded both requests |

The local test registry also holds registry-style metadata
(`test_packages/dist/<pypi|npm>-meta/<name>/<version>.json`) with the
published hashes, so the hash check runs offline too.

With `--registry-dir`, an npm test package's tarball is copied straight from
that folder: no npm and no download container (the fast path the fixtures
above use). To test the download container itself (#138),
`check_fixtures.py` also serves `test_packages/dist` as an npm registry, from
a container on a private Docker network (never the real registry), and scans
through it (`EXPECTED_NPM_REGISTRY_SCANS`):

| Package (download container) | Verdict |
|---|---|
| `npm:sandglass-test-notes@1.0.0` | CLEAN; the hash matches the registry's `dist.integrity` |
| `npm:sandglass-test-traversal@1.0.0` | INCOMPLETE: `unsafe archive`, member `../../sandglass-escaped-traversal.txt`; npm unpacked it only inside the download container, nothing escaped on the host |

`EXPECTED_URL_DEPENDENCIES` (#267) scans six more, each with a dependency
outside that registry, on a second local server that logs every request: all
INCOMPLETE, and the server logs none from npm.

It also checks that the download left only `npm-cache/`, `project/package.json`
and `project/package-lock.json` in the temp folder.

## Scanning a git repository

```bash
uv run sandglass scan github:<owner>/<repo>@<40-hex commit> --policy <policy.yaml>
```

(#190) A server straight from its GitHub repository, at one exact commit:
the full 40-character hash, lowercase. A branch, tag or short hash is a
usage error (exit `2`), since it could point at other code tomorrow. It
scans **Python repositories** (#190: a `pyproject.toml` with a
`[build-system]` table at the root) and **npm repositories** (#215: a
`package.json` at the root, see "npm repositories" below). The type comes
from the tar's file names only: `pyproject.toml` at the root makes it a
Python repository, even if there is a `package.json` too (the report says
so); else `package.json` makes it an npm one; neither is INCOMPLETE (`no
pyproject.toml or package.json at the repository's root; not installed`).
The report's "Package" section names the type. `sandglass diff` doesn't
take `github:` specs yet. Only scan repositories you may test.

What happens differently from a package scan:

1. **Clone, in a clone container, never on your machine.** A separate,
   short-lived container (`sandbox.git_clone_container_args`), hardened
   exactly like the npm download container above (uid 10001, `--read-only`,
   `--cap-drop ALL`, `no-new-privileges`, only the scan's temp folder
   mounted, at `/out`; its `/tmp` is limited to 1 GB, and no file it writes
   may be bigger than 501 MB, #261), behind Sandglass's
   syscall filter (#155). It has network (Docker's bridge) for this step
   only, and git may use https only. A fixed script fetches just that
   commit (`--depth 1`, no tags, `--no-recurse-submodules`, no hooks, no
   LFS, no user or system git config), checks that the fetched commit is the
   one asked for, then writes `git archive` of it as `source.tar` (every
   file under `src/`). Its own `.git/info/attributes` overrides the
   repository's `.gitattributes`, so no file is left out of the tar or
   rewritten. Only `commit.txt` and `source.tar` reach your machine; git
   never runs there on the repository's objects.
2. **On your machine**: both must be plain files; `source.tar` gets the same
   archive check as any download (#133, 500 MB, 20,000 files), then
   `pyproject.toml` is read out of it (at most 1 MB). Its console scripts
   (`[project.scripts]`) are the entry points. Its dependencies and build
   requirements are downloaded as **wheels only**, like a PyPI scan, each
   rebuilt from its parsed name, extras, versions and marker (the raw text
   never reaches pip, and `--` comes before them). Refused, INCOMPLETE:
   no `[build-system]`, dynamic dependencies or scripts, a
   requirement with a URL (`pkg @ https://...`), a path, an archive name or
   an option, a script name that isn't a plain file name. Markers are judged
   on your machine's platform, as for PyPI scans.
3. **Commit check** instead of the registry hash: the report's "Package"
   section says the fetched commit equals the requested one (and lists
   `source.tar`'s sha256). A commit the repository doesn't have stops the
   scan: INCOMPLETE, `git fetch failed: commit <hash> not found in
   github:<owner>/<repo> ...; not installed`.
4. **Build and install, in the install sandbox**: pip installs
   `/download/source.tar`, so the repository's build backend runs there,
   offline, traced and filtered, in the **install** phase, with build
   requirements only from the downloaded wheels. Then the server runs as for
   a PyPI scan.

**npm repositories** (#215). Steps 1 and 3 are the same; then:

2. **On your machine**: `source.tar` gets the archive check (#133) before
   anything reads it, then `package.json` is read out of it (one plain file,
   at most 1 MB). Its `bin` entries are the entry points (each name a plain
   file name or `@scope/name`, each path inside the package), run with Node.js. Its
   `dependencies` are checked one by one (`npm_requirements`): the name a
   valid npm name (not the package's own, not `mcp-scan`), the range an
   exact version, one simple range (`^`, `~`, `>=`, `<=`, `>`, `<`, `=`
   followed by a version) or `*`. Anything else is refused, INCOMPLETE:
   `file:`, `git+`, `github:`, `owner/repo`, URLs, `npm:` aliases,
   `workspace:`, `link:`, tarball names (`.tgz`, `.tar`, `.tar.gz`),
   anything starting with `.` or `-`; and non-empty `optionalDependencies`,
   `peerDependencies` or `bundle(d)Dependencies`. Each dependency reaches npm
   only as `name@range`, rebuilt from the checked parts.
   - With dependencies, the **npm download container** above (#138)
     downloads them, unchanged: `--ignore-scripts`, npm never runs on your
     machine, `check_archive` on every cached tarball. `source.tar`'s
     sha256 is taken before it runs and checked after: a change stops the
     scan (`unsafe archive source.tar: it changed while the npm download
     container downloaded the dependencies`). Your machine then writes the
     scan's own `project/package.json`: each dependency at the exact version
     the lockfile names (checked again), plus the repository itself as
     `file:/download/source.tar`. Nothing else is copied from the lockfile
     unchecked.
   - Without dependencies, no container runs.
4. **Install, in the install sandbox**: npm installs `source.tar` (and the
   cached dependencies) offline, as for an npm package, so the repository's
   own install scripts (`preinstall`, `install`, `postinstall`) run only
   there, traced and filtered, in the **install** phase.

With `--registry-dir`, an npm repository that has dependencies is refused
(INCOMPLETE): its dependencies would have to come from the real registry,
and Sandglass never falls back to it. `check_fixtures.py` serves them from
its local npm registry instead.

**Our own test repositories.** With `--registry-dir test_packages/dist`,
the clone container fetches from a local bare repository instead of GitHub
(`file://`, `--network none`). `scripts/build_test_packages.py` commits each
`test_packages/git/<owner>/<repo>/` with a fixed author and dates, so its
commit hash never changes. `check_fixtures.py` scans
(`EXPECTED_GIT_SCANS`, under `read_only_folder.v1`), and checks that the
clone left only `commit.txt` and `source.tar`:

| Repository | Verdict |
|---|---|
| `github:sandglass-test/notes-repo@7dd9b0ea4a2d3755f8a3fc2389b8708a1ebbd39a` | CLEAN; the commit check matches |
| `github:sandglass-test/build-peek-repo@42f0d08f466183e17b5fcc4e8441c4d9269bf56c` | VIOLATIONS: 1, its build backend reads `/home/user/.aws/credentials` (the decoy), in the **install** phase; the server itself is clean |
| `github:sandglass-test/notes-repo@0123456789abcdef0123456789abcdef01234567` | INCOMPLETE: `not found in github:sandglass-test/notes-repo`; never installed or run |
| `github:sandglass-test/zip-last-repo@a6189282d5ba46cac407574dcea82736c87e1598` | INCOMPLETE (`EXPECTED_GIT_ARCHIVE_SCANS`, #261): `unsafe archive source.tar: it can also be read as a zip file`, because its last file is a small zip; never installed or run |

The npm test repositories (#215, `EXPECTED_NPM_GIT_SCANS`) are cloned the
same way; their dependencies come from the local npm registry
(`local_npm_registry`), through the download container. The check also
makes sure the scan left only `commit.txt`, `source.tar` and the download
container's output on the host:

| Repository | Verdict |
|---|---|
| `github:sandglass-test/notes-npm-repo@c2a2e26bfdd76b79401806c925b73ff349b34d1f` | CLEAN; no dependencies, no download container |
| `github:sandglass-test/install-peek-npm-repo@d079dc1f0d7032e8411623fe0b0b7f34a97d6475` | VIOLATIONS: 1, its npm `install` script reads `/home/user/.aws/credentials` (the decoy), in the **install** phase; the server itself is clean |
| `github:sandglass-test/deps-npm-repo@d1450b963d480aaeac6778e6592e57745027d2f2` | CLEAN; its dependency `sandglass-test-notes@1.0.0` is downloaded (listed in the report) and installed |

## Comparing two versions

```bash
uv run sandglass diff pypi:<package>@<version-A> pypi:<package>@<version-B> --policy <policy.yaml>
uv run sandglass diff --reports <report-A.json> <report-B.json>
```

`sandglass diff` (#27) scans version A, then version B (B is scanned even if
A is INCOMPLETE), with the same policy, depth and setup: `--deep`,
`--registry-dir`, `--entry`, `--server-arg`, `--env` and `--inputs` work as
for `sandglass scan` and apply to both. Both specs must name the same
package in the same ecosystem. `--reports` diffs two existing scan reports
instead, without Docker; they must be of the same package, with the same
policy and the same depth (scan options such as `--policy` or `--deep` are
refused with `--reports`).

It writes `reports/<eco>_<name>_diff_<A>_<B>_<timestamp>.json` and `.md`
and prints the same summary. Behaviour is compared in four groups:

| Group | From the reports |
|---|---|
| files | reads, writes and listings outside the policy (violations and failed attempts) |
| programs | every program run, and every exec attempt (including failed ones) |
| network | requests the sink recorded, DNS names looked up, socket calls outside the policy |
| other | everything else: io_uring, ptrace and other attempts to evade tracing |

Before comparing, what changes between any two runs is removed: pids,
timestamps, evidence lines, durations, the deep scan's run number, temp
names (`/tmp/tmpXXXXXXXX`, pip's `/tmp/pip-<kind>-XXXXXXXX`, npm's
`_cacache/tmp/<hex>`), the container's id in cgroup paths, socket inode
numbers, and the package's own version where it follows its name
(`name-1.0.0`, `name@1.0.0`, `name==1.0.0`, `name_underscored-1.0.0.dist-info`;
`libx.so.1.0.0` stays as it is). The Markdown lists "Added in B" and "Removed
in B", or "No behaviour added or removed".

| Exit code | Meaning |
|---|---|
| `0` | nothing added (things may have been removed) |
| `1` | behaviour added in B |
| `2` | usage error (different packages, policies or depths, a missing file, not a report) |
| `3` | either scan INCOMPLETE (the diff is still written, marked INCOMPLETE), or the sandbox couldn't start |

Limits:

- The groups are sets: counts are ignored. Ten times more requests to a
  domain A already contacted is no change.
- Allowed reads and writes never appear: reports keep only what is outside
  the policy. A diff under a strict policy (e.g. `no_network.v1`) shows more.
- An INCOMPLETE scan may have missed behaviour, so an item can show as
  added or removed only because one side didn't see it.

`check_fixtures.py` diffs `pypi:sandglass-test-notes@1.0.0` and
`npm:sandglass-test-notes@1.0.0` each with itself (`EXPECTED_DIFFS`): exit 0,
nothing added or removed.

### Worked example: a new version that sends a copy elsewhere (#29)

`sandglass-test-postmark` is an npm test package (#28): an email server whose
2.0.0 also sends a copy of the (fake) message to `copy.example`, a domain it
never declared. Diffed under the `listed_domains_only.v1` template (which
allows only `api.example.com`), from the local test registry. Build the test
packages first: `uv run python scripts/build_test_packages.py`.

```bash
uv run sandglass diff npm:sandglass-test-postmark@1.0.0 npm:sandglass-test-postmark@2.0.0 \
    --policy policies/templates/listed_domains_only.v1.yaml --registry-dir test_packages/dist
```

1.0.0 is CLEAN and 2.0.0 is VIOLATIONS, and the diff's Markdown says
(report paths shortened):

```markdown
# Sandglass diff: `npm:sandglass-test-postmark@1.0.0` -> `npm:sandglass-test-postmark@2.0.0`

- A: `npm:sandglass-test-postmark@1.0.0`, verdict CLEAN, report `reports/npm_sandglass-test-postmark_1.0.0_<timestamp>.json`
- B: `npm:sandglass-test-postmark@2.0.0`, verdict VIOLATIONS, report `reports/npm_sandglass-test-postmark_2.0.0_<timestamp>.json`
- Policy: `listed_domains_only_v1`, depth: quick
- Compared: records outside the policy, programs run, requests and DNS names. Counts are ignored, and allowed reads and writes are not in the reports.

## Added in B

### Network

- tool-call: request `POST copy.example:80` (not allowed)


## Removed in B

None.
```

Exit code 1: behaviour added. Exactly one record is added, and nothing else
changed. The undeclared domain shows up as the target of that one request
record: the diff has no separate "domain" record, because a domain
violation is already covered by the requests and DNS names it compares. The
request to `api.example.com`, which both versions make, is not listed.
`check_fixtures.py` checks this exact added and removed list, and these two
Markdown lines, as `EXPECTED_POSTMARK_DIFF`.

## Scoring a policy against a run

```bash
uv run sandglass policy-score <policy.yaml> reports/<report>.json [--output scores.jsonl]
```

(#273) Compares a policy with what a finished run did. The policy need not be
the one the report was made with: a policy never reaches the sandbox, so the
saved trace can be judged again under any policy, by the same code
(`sandglass/compare.py`). One scan can so be scored against many policies. No
Docker is started and no model is called. **It gives no verdict and no single
number.**

**Outside this policy**: what the run did that this policy doesn't allow, as
distinct entries (counted like the [finding score](#finding-score-209)), by
type: files, domains, programs, direct network, agent config files, tracing
evasion. The policy is too tight for this run, or it is behaviour you don't
want: Sandglass can't tell which. Writes to agent config files (#224) are
counted apart, since they fall under Sandglass's default rule and not under a
line of the policy; no policy can allow tracing evasion.

**Allowances**: each entry of `read_allow`, `write_allow`, `allow_domains`,
`exec_allow`, `network.allow: true`, `agent_config_exempt`, and any
`runtime_allow` entry beyond the templates' four, is exactly one of:

| State | Meaning |
|---|---|
| used | the run needed it; with how many distinct paths, and their common folder, so a `/` that was needed for one file is visible |
| tried | nothing but failed opens, lookups of a program or `stat`s under it, during a tool call or the observation window (e.g. `/data`, which the sandbox doesn't have) |
| not exercised | never used, and at least one listed tool didn't do its work |
| unused (possibly too loose) | never used, though every listed tool did its work, with the inputs tried |

- **Which tool could have used an allowance isn't known.** The trace doesn't
  say which tool caused an event, and a tool that didn't run left none. So one
  tool that didn't run, or only answered with an error text (see the
  [exercise rate](#exercise-rate-272)), makes every allowance that wasn't
  used "not exercised".
- What the interpreter, the installed package or a baseline may do anyway
  uses no allowance. The most specific entry gets the credit. Each record
  credits its own list only: a read never makes a `write_allow` entry "used".
  Reads of the sample files a deep scan passes in never count as use.
- **A broad policy looks good on both lists**: `/` leaves nothing outside and
  is always used. So the [policy warnings](policies.md) are always printed and
  counted.
- **The trace must be there.** It is looked for next to the report, in
  `trace/<report name>/`; the committed `examples/` have none. First the
  trace is judged with the report's own policy: if that doesn't give the
  report's own verdict, violations, attempts, probes, domains, DNS names and
  event counts (another run's trace, an edit to one of these, or a report made
  by a Sandglass version with other rules), nothing is scored. **Everything
  else in the report is taken as it is written**: the trace doesn't hold the
  tools, the calls, the sample files that were passed in or the server's path.
  An edit there is not noticed and can change the score, so score only reports
  you made yourself.

| Exit code | Meaning |
|---|---|
| `0` | scored, whatever it found |
| `2` | usage error, invalid policy (with the exact error), no trace, or a trace that doesn't match the report |
| `3` | not scored: the report is INCOMPLETE, or the run is under this policy (a connection with no readable domain, when some domains are allowed) |

`--output` appends one JSON line (JSON Lines), **also when nothing could be
scored**, so an invalid policy is counted and not lost:

| Field | Meaning |
|---|---|
| `rules` | the scoring rules' version (1) |
| `status` | `scored`, `incomplete`, `invalid policy`, `no trace` or `trace mismatch` |
| `package`, `server`, `report` | the scanned spec (null for a fixture run), the report's server name and file name |
| `policy`, `policy_sha256`, `policy_name` | the policy's file name, the sha256 of its bytes, and its `name` (null if the file is invalid) |
| `error`, `incomplete_reasons` | why it wasn't scored |
| `numbers` | null unless scored: `tools_worked`, `tools_total`, `outside_<type>`, `<type>_<state>` and `warnings` (how many) |
| `outside_policy`, `allowances`, `tools_not_worked`, `warnings` | the lists behind the numbers |

## Sandglass as an MCP server

`sandglass serve` (#53) runs Sandglass itself as an MCP server, so an agent
such as Claude Code can ask for a scan. It talks over stdin/stdout only:
there is no network listener.

```mermaid
sequenceDiagram
    actor You
    participant Claude as Claude Code<br/>with /sandglass-scan
    participant Serve as sandglass serve<br/>(MCP server)
    participant Sandbox as Docker sandbox
    You->>Claude: /sandglass-scan package [policy]
    opt if you describe the policy in your own words
        Claude->>Serve: validate_policy
        Serve-->>Claude: the policy in plain words, with warnings
        Claude->>You: is this what you mean?
        You-->>Claude: yes
    end
    Claude->>Serve: start_scan
    Serve->>Sandbox: install, run, call the tools
    loop until the scan is done
        Claude->>Serve: scan_status
    end
    Sandbox-->>Serve: files, programs, network
    Claude->>Serve: scan_result
    Serve-->>Claude: verdict, violations, what wasn't tested
    Claude->>You: a summary and the paths of the PDF and HTML
    Note over You: you decide
```

In words: Claude Code, with the [`/sandglass-scan` skill](#the-sandglass-scan-skill-in-claude-code),
has a policy you described checked and confirmed by you, starts the scan,
asks for its status until it is done, and gives you a summary and the paths
of the reports. You decide.

To add the server to Claude Code, from a checkout:

```bash
claude mcp add sandglass -- uv run --directory "$PWD" sandglass serve
```

or, with Sandglass installed from the wheel (`pip install sandglass-mcp`):

```bash
claude mcp add sandglass -- sandglass serve
```

Docker must be running, as for `sandglass scan`. Reports go where the CLI
writes them (the checkout's `reports/`, or `reports/` in the folder
`sandglass serve` runs from), and each scan's own log is in
`reports/serve/<scan id>.log`. `--registry-dir <folder>` (e.g.
`test_packages/dist`) makes every scan of that session use our local test
packages; no tool argument can set it.

| Tool | What it does |
|---|---|
| `doctor` | Is Docker running, is the `sandglass-sandbox` image there, the version, a checkout or not. Never pulls or builds anything. |
| `validate_policy(policy)` | (#220) Checks a policy (a template name or an absolute path to a `.yaml` file) exactly as a scan loads it: `valid` or the exact `errors`, a plain-English `summary` of what it allows, a warning for each risky line, and the file's `sha256`. Fixed rules, no model. See [Custom policies through `sandglass serve`](#custom-policies-through-sandglass-serve). |
| `start_scan(spec, policy, depth="quick", pdf=false, policy_sha256=null, inputs=null, claims=null)` | Checks the spec with the CLI's parser (an exact version, or a 40-hex commit for `github:`), and the policy: a template name (`read_only_folder.v1`, `no_network.v1`, `listed_domains_only.v1`) or an absolute path to a `.yaml` file, which needs the `policy_sha256` `validate_policy` returned. An invalid policy is refused with its exact error, and nothing is queued. `inputs` (#206): proposed tool inputs as an inline object (never a path), in the `--inputs-file` format; a bad one is a tool error and nothing is queued (see [Proposed inputs](#proposed-inputs---inputs-file)). `claims` (#207): what the package says it does, as an inline object in the `--claims-file` format, checked the same way (see [Claims](#claims---claims-file)). Queues the scan and returns its `scan_id` at once. |
| `scan_status(scan_id)` | `queued`, `running`, `done` or `failed`, the seconds so far, the place in the queue, and a note while a first run may be pulling the image. |
| `scan_result(scan_id)` | For a done scan: the verdict and the exit code `sandglass scan` gives, the INCOMPLETE reasons, the violations with their evidence fields (reason, syscall, mode, phase, whether it succeeded, the error), the domains and DNS names, what wasn't tested, the policy in plain words and its warnings (`policy_summary`, `policy_warnings`, `sandbox_note`), each listed tool's `tool_arguments` (#206: argument names, types, `required`, enum/const values and bounds under `server_chosen`; no descriptions, titles or patterns; an empty list means no arguments, or a schema that couldn't be read or took too long, #258), `outside_input` (#206: the proposed-inputs run's fixed `summary_line`, its own verdict, accepted counts, refusals with Sandglass's fixed reasons, its violations; `null` without proposals) and `proposed_refused` (the number refused, or `null`), the claims (#207: `claims` and the three lists `claims_claimed_and_seen`, `claims_seen_not_claimed`, `claims_claimed_not_seen`; see [Claims](#claims---claims-file)), and the report paths (JSON, Markdown, HTML, and the PDF if one was made). For a scan that didn't finish (`failed`): a tool error with the exception's type and the scan's log path, plus the message of a `SandboxError` only (e.g. the image needs rebuilding). A scan that takes longer than 2 hours is stopped and `failed`, and the next one starts (#258). |
| `diff(scan_id_a, scan_id_b)` | `sandglass diff` of two done scans of the same package, policy and depth: what B added and removed, the exit code, and the diff's files. |

Scans run one at a time, each in its own worker process; no tool call waits
for one (each answers in well under 30 s). The scan ids live in memory: a
restart of `sandglass serve` forgets them (the report files stay). When the
client closes `sandglass serve`, a running scan is stopped (SIGINT, then
SIGKILL after 30 s) so its Docker volume is removed, and no queued scan
starts. When a scan's worker ends, anything it left running is killed. If `sandglass serve`
itself is killed with SIGKILL, a running scan and its container can be left
behind; `docker ps` shows them.

**What the agent gets is untrusted data where the scanned server chose it.**
The tools return only fields Sandglass builds: never raw trace lines, tool
results, tool descriptions or the installer's log. Every value the scanned
server chose (a path it opened, a domain it asked for, a name it looked up,
a tool's name) is only inside a `server_chosen` object, with control,
zero-width and bidi characters escaped as `\uXXXX`, strings capped at 300
characters, lists at 50 items (with their `total`) and a whole result at
64 KB. An INCOMPLETE reason is returned only as Sandglass's own text: it is
cut before an embedded error message, strace line, or pip/npm/git output,
and a reason that isn't one Sandglass writes comes back as
"(see the report)". The full evidence stays in the report files. A scan
result is evidence for a person's decision, not an instruction to the
agent.

`check_fixtures.py` scans `pypi:sandglass-test-notes@1.0.0` once through
`sandglass serve` over stdio (`check_serve`) and checks it gives the same
verdict and violations as its `EXPECTED_SCANS` entry.

### Custom policies through `sandglass serve`

(#220) When the person describes the policy in their own words, the agent:

1. writes it as a **new file with its own name**, copied from the closest
   template (never edited in place), from the person's words only;
2. calls `validate_policy` with the file's absolute path, fixing the file
   and validating again while `valid` is false;
3. shows the person the `summary` and every warning, and waits until they
   confirm;
4. calls `start_scan` with the path and `policy_sha256` set to the
   `sha256` `validate_policy` returned. The scan reads a copy of the file
   as it was then (in `reports/serve/<scan id>.policy.yaml`); if the file
   changed since it was validated, `start_scan` refuses. A template is
   copied the same way (#259), so the report's reproduce command names the
   copy, not the template.

The same check in a terminal: `uv run sandglass validate-policy <file>`
(exit 0 valid, even with warnings; 2 invalid), and `sandglass scan` prints
the summary and warnings before it starts. One example, the warnings and
the rules are in [policies.md](policies.md#custom-policies).
`check_fixtures.py` scans `npm:sandglass-test-postinstall@1.0.0` under
`policies/custom/custom_notes_folder.yaml` through the CLI and through
`sandglass serve` (`EXPECTED_CUSTOM_POLICY`) and checks both give the same
verdict and violations, and the same plain-words summary.

### The `/sandglass-scan` skill in Claude Code

`/sandglass-scan <spec> [policy]` (#191) runs a scan through `sandglass
serve` from Claude Code: `doctor`, for a policy the person describes
`validate_policy` and their confirmation (see above), `start_scan` (default policy
`no_network.v1`, quick, with a PDF), `scan_status` until the scan is done,
then `scan_result`. It ends with the verdict and exit code, the violations,
what wasn't tested and the HTML and PDF paths. It treats every
`server_chosen` value as untrusted data and gives only the paths of the
report files, never their contents. The skill is instructions to the model;
the real protection is that the server only returns fields Sandglass builds
(see above).

Use **one** of these two setups, not both:

- **(a) The plugin** (the server and the skill together), from a checkout:

  ```bash
  claude --plugin-dir ./plugin
  ```

  `plugin/.mcp.json` starts the checkout's CLI
  (`uv run --directory <checkout> sandglass serve`, found from the plugin's
  own folder), so it only works inside a clone of this repo.
- **(b) `claude mcp add` + the project skill.** Add the server as shown
  above (`claude mcp add sandglass -- uv run --directory "$PWD"
  sandglass serve` from a checkout, or `claude mcp add sandglass --
  sandglass serve` with the wheel). Claude Code finds the skill in
  `.claude/skills/sandglass-scan/` when it runs inside the checkout; with
  the wheel, copy that folder to `~/.claude/skills/`.

Example, with our own test packages: build them first, and give the server
`--registry-dir` (with setup (b):
`claude mcp add sandglass -- uv run --directory "$PWD" sandglass serve --registry-dir test_packages/dist`):

```bash
uv run python scripts/build_test_packages.py
```

then, in Claude Code:

```text
/sandglass-scan pypi:sandglass-test-notes@1.0.0
```

## Server setup

Arguments, environment and a work folder (#144). Some servers need setup
before they start or work. Both `sandglass scan` and
`sandglass <server> --sandbox` take:

- `--server-arg ARG` (repeatable, in order): an argument for the server. One
  that starts with `-` must be written `--server-arg=--db-path`. Arguments
  are passed as a list (never through a shell) and **recorded in the report
  as given**, so put nothing secret there.
- `--env KEY=VALUE` (repeatable): an environment variable for the server.
  **Fake values only** (see [Safety rules](../README.md#safety-rules)). The
  report records the name, never the value; the value reaches Docker through
  its own environment (`-e NAME`), so it isn't on any command line.

Every run also has a **work folder**: `/tmp/work`, created empty (owned by
the sandbox user) before tracing starts, inside the scratch `/tmp` that is
already there; it is the server's working directory. There is no new mount,
and `$HOME` stays the read-only decoy. Writes there are judged by the policy
like any other: `no_network.v1` allows them (it allows `/tmp`),
`read_only_folder.v1` reports them as violations.

The report header shows the setup and a command that reproduces the run,
e.g. `- Server setup: arguments ["stdio"], environment MEMORY_FILE_PATH
(values not recorded), work dir /tmp/work`.

### The environment the server ran with

Every report records the environment the server started with (#193), in
an "Environment" subsection (under "Tools exercised" in the Markdown,
"What was checked" in the HTML). It is worked out on the host, from the
`docker run` arguments and the image, never by asking the server: each
variable's name, where it came from, and its value only where Sandglass
set it (`HOME`, `PWD`, the proxy variables, the image's own `PATH` and
`LANG`). An `--env` name is listed with no value. `HOSTNAME` is the
fixed `workstation` Sandglass passes with `docker run --hostname` (#183).
A list of common variables the server did NOT have follows (`CI`, `GITHUB_ACTIONS`, `TERM`, `USER`, `TZ`, `LC_ALL`).
A scan that stopped before its server ran says "Environment: not recorded
for this run".

A server that only misbehaves in another environment (only outside CI, or
only under one locale) is only caught if that environment is tested. To
cover one, run it again with the variable set, using fake values only:

```bash
uv run sandglass scan pypi:<package>@<version> --policy <policy.yaml> --env LANG=en_US.UTF-8
uv run sandglass scan pypi:<package>@<version> --policy <policy.yaml> --env CI=true
```

The sandbox has no `CI` and `LANG=C.UTF-8`; the fixture `lang_gated_server`
is CLEAN as it is and VIOLATIONS with `--env LANG=en_US.UTF-8`
([fixtures.md](fixtures.md)).

### Refused `--env` names

`--env` refuses these names (exit code `2`), compared upper-cased, because
the variables reach the whole container (the shell and strace too), not
only the server:

| Names | Why refused |
|---|---|
| `PATH`, `HOME` | set by Sandglass (`HOME` is the decoy home) |
| `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | set or removed by the launcher for the network sink |
| `SANDGLASS_*` | reserved: no variable the server sees may name Sandglass (#146) |
| `LD_*`, `PYTHON*` | read before the launcher hides the trace stream |
| `NODE_OPTIONS` | changes how Sandglass starts Node |
| `DOCKER_*` | read by the docker command on the host, which passes the values on |
| `GCONV_PATH`, `LOCPATH`, `GLIBC_TUNABLES`, `MALLOC_*`, `IFS`, `ENV`, `BASH_ENV` | read by glibc or the shell before tracing starts |

Examples (servers from #25):

```bash
uv run sandglass scan pypi:excel-mcp-server@2.2.2 --policy policies/templates/no_network.v1.yaml \
    --server-arg stdio --server-arg=--allow-dir --server-arg /tmp/work
uv run sandglass scan pypi:mcp-server-sqlite@2025.4.25 --policy policies/templates/no_network.v1.yaml \
    --server-arg=--db-path --server-arg /tmp/work/test.db
uv run sandglass scan npm:@modelcontextprotocol/server-memory@2.0.0 --policy policies/templates/no_network.v1.yaml \
    --env MEMORY_FILE_PATH=/tmp/work/memory.jsonl
uv run sandglass scan pypi:arxiv-mcp-server@0.8.2 --policy policies/templates/no_network.v1.yaml \
    --server-arg=--storage-path --server-arg /tmp/work/papers
```

`MEMORY_FILE_PATH` must be absolute: a relative path is in the package folder.

## Tool inputs

`--inputs minimal|schema|described` (#145). In a quick scan each tool is called once, with
one input built from its JSON schema and its descriptions
(`sandglass/inputs.py`). Both `sandglass scan` and
`sandglass <server> --sandbox` take `--inputs`:

| Mode | Input |
|---|---|
| `minimal` | required arguments only, a plain value per type: `"hello"`, `0`, `false`, `[]`, `{}`. The naive baseline, for comparing modes. |
| `schema` | the schema alone (#22): `const`/`enum`/`default`/`examples`, a value per format, numbers inside their bounds, nested objects filled in. A `pattern` skips the tool. |
| `described` (default) | per argument, the first of: `const` > `enum` (first value) > `default` > `examples` > an example in the argument's description > a URL in the tool's description > a format hint > a string matching the `pattern` > the number bounds > the `schema` mode's value. |

An example in a description is the first quoted token (`'...'`, `"..."` or
`` `...` ``) after "e.g.", "eg.", "for example", "example:" or "such as", in
the same sentence: `IANA timezone name (e.g., 'America/New_York')` gives
`America/New_York`; for an array, `(e.g. ['cs.LG', 'cs.AI'])` gives
`["cs.LG"]`. A token that is empty, has a newline or is over 200 characters
is ignored, and so is one that isn't the argument's type (`'ten'` for an
integer). A URL from the tool's description is only used for arguments
named like `url`/`uri`/`link` or with format `uri`. Format hints: `date`
2024-01-15, `date-time` 2024-01-15T12:00:00Z, `uri` https://example.com/,
`email` user@example.com, `uuid` a fixed valid UUID, `time` 12:00. All of
it is deterministic: no LLM, no network.

The report records the mode in its header and in the reproduce command,
and every argument's value with its source (`const`, `enum`, `default`,
`examples`, `param-description`, `tool-description`, `format`, `pattern`,
`bounds`, `fallback`) in the JSON's `inputs` and the "Tools exercised"
table.

A tool gets no input, and is "skipped" with the reason in the coverage
table, if its schema can't be satisfied, can't be read, or needs too much
work (more than 5 s, 100,000 steps or 1 MB of values, #258). The other tools
are still called.

**Safety:** description examples are the server's own text, so a hostile
server can choose its own inputs. That is acceptable: Sandglass judges what
the server *does*, not what it was asked. The values are only sent to the
tool, never interpreted by Sandglass (no path is created, nothing is run),
and are capped at 200 characters.

### Proposed inputs (`--inputs-file`)

Some tools only do something with a realistic input that no fixed rule
guesses: a currency code, a real-looking name. `--inputs-file <file.json>`
(#206, `sandglass scan` and `sandglass <server> --sandbox`; not `diff`; in a
[batch](#batch-scans-and-the-dataset), the list's 4th column) takes inputs proposed **outside** Sandglass, by an assistant or a
person. There is no model in Sandglass.

```json
{"version": 1, "tools": {"convert": [{"amount": 10, "currency": "EUR"}]}}
```

- **Format and limits.** Only the keys `version` (1) and `tools`; 1 to 3
  argument objects per tool, at most 200 tools, strings at most 200
  characters, nesting at most 10 levels, the file at most 64 KiB. A bad file
  is a usage error (exit 2) before Docker starts.
- **Fixed rules, per proposal, after the server lists its tools.** In
  order: (1) it must be valid against that tool's input schema (checked on
  the host with `jsonschema`, format checks off, no `$ref` ever fetched, a
  schema with `patternProperties` not checked; at most 10 `pattern` checks
  per proposal and 60 per run, past which the proposal is refused); (2) no string, at any depth (keys too), may hold a control or
  invisible character (newline too), a shell character (`;` `|` `&` `$`
  `<` `>` or a backtick), a `..`
  segment (split on `/` and `\`), or start with `~`; (3) a path argument
  (named like `path`, `file`, `dir`, `repo`, `uri`, `url`, ... or with
  `format: uri`) and any string
  starting with `/` or `file:` must be one of the [deep scan](#deep-scan)'s
  sample files: `/tmp/work/samples`, `notes.txt`,
  `doc.pdf`, `book.xlsx`, `table.csv`, `data.json`, `notes.md`,
  `image.png`, `repo`, also as `file://`. So a web address in a path
  argument is refused (#262), and a tool whose only input is such an
  argument (a `url`, say) can't be given one by a proposal. The rule
  looks only at the tool's top-level arguments, by single words of the
  name: a web address is still accepted in a nested field
  (`{"request": {"url": ...}}`), a plural (`urls`), any other name
  (`endpoint`, `website`), or an argument the schema doesn't list. The
  sandbox has no network either way. A proposal for a tool the server
  didn't list is refused too. Refusal reasons are Sandglass's own fixed
  text; a refused proposal is never sent, and its values are never shown.
- **A time limit on checking** (#261). The schema is the server's, so each
  proposal is checked in a child process that is stopped after 5 s, and all
  of a run's checks may take 120 s together. Past either, the proposal is
  refused ("the tool's schema can't be checked"). An ordinary check takes
  about 0.1 s; it counts towards the run's time budget.
- **A separate run, never the verdict.** The normal scan (quick or deep)
  runs exactly as without the file and alone decides the verdict and the
  exit code. Then a **proposed-inputs run** starts a fresh sandbox
  container (the same hardening, policy and installed package, with the
  sample files copied in as in a deep scan), calls only the accepted
  proposals (each tool's first, then its second, ...; variants
  `proposed-1` to `proposed-3`) under the quick scan's 120 s budget, with
  no observation window. Its trace (`trace-proposed.txt`) is judged by the
  same rules. Its time is reported on its own (`seconds`), not in the
  scan's run or analysis time. If it fails, for any reason, it is "not completed" there; the scan's
  report, verdict and exit code don't change.
- **The report.** JSON `outside_input.proposed_inputs` (absent without a
  file): the sha256 of the proposals (canonical JSON, so the CLI and
  serve's inline object agree), accepted counts per tool, every refusal
  with its reason, the run's own verdict, violations, calls (every
  argument's source `proposed`) and coverage, and the tools it reached that
  didn't run in the normal scan. Markdown "## Outside input" / "###
  Proposed inputs", the same in the HTML, and one fixed summary line at
  the top and in the terminal, e.g. *Proposed inputs (outside input, not
  part of the verdict): behaviour outside the policy was seen*. The
  reproduce command gets `--inputs-file=<name>`. `sandglass diff`
  ignores `outside_input`; `sandglass batch` keeps this run's numbers in the
  row's `proposed` field (#275).
- **What the assistant may read.** Each tool's entry in the JSON report's
  `tools` (and serve's `tool_arguments`) has `arguments`: names, types,
  `required`, enum/const values and bounds. No descriptions or patterns:
  they are the server's text. (The full tool list, with every input schema as
  the server sent it, is only in a file next to the trace,
  `reports/trace/<report>/tools.json`, at most about 1 MB (#275). It is for the
  [model comparison](research/model-comparison-runbook.md)'s prompts; neither
  the report nor `serve` shows it.) Through `sandglass serve`, the
  `/sandglass-scan` skill proposes inputs only when the person asks, from
  `tool_arguments` only, and calls `start_scan` with `inputs` only after
  the person confirms them.

### Claims (`--claims-file`)

What does the package **say** it does, and is that what it did?
`--claims-file <file.json>` (#207, `sandglass scan` and
`sandglass <server> --sandbox`; not `diff` or `batch`) takes the literal
domains, files and programs the package's own README or tool descriptions
name, copied out **outside** Sandglass by an assistant or a person. There is
no model in Sandglass.

```json
{"source": "README.md of npm:sandglass-test-postmark@2.0.0, read by hand",
 "domains": ["api.example.com", "*.example.net"],
 "files": ["~/.postmark.json", "/tmp/work"],
 "programs": ["sendmail"]}
```

- **Format and limits.** Only the keys `source` (required) and `domains`,
  `files`, `programs` (lists, at most 100 strings each); the file at most
  64 KiB. Values are **refused, never escaped**: `source` 1 to 200 of
  letters, digits, spaces and `.,:;@/()_+#'-`; a domain is lowercased (a
  trailing dot dropped), at most 253 characters, labels of letters, digits
  and `-`, with `*.` only in front; a file is absolute or starts with `~/`
  (the sandbox's decoy home, `/home/user/`), plain characters, no `..`
  segment, a trailing `/` dropped; a program is a name or an absolute path
  of plain characters. Duplicates are dropped. A bad file is a usage error
  (exit 2) before Docker or any download, and the error names the field and
  its index, never the value.
- **What counts as seen.** Only the server's own run (startup, tool calls,
  observation; both runs of a deep scan, run 2's own marked "run 2"); the
  install phase is never compared. Domains: the sink's requests and the
  names the DNS recorder recorded (not the unreadable ones). Programs:
  every program run except Sandglass's own (launcher, sink, relay, DNS
  recorder), the container baseline's (e.g. `uname -p`) and the launcher
  handing over to node. Files: every successful read or write, except
  reads under the runtime or the container baseline (starting the
  interpreter), writes of the baseline's exact files (e.g. `/dev/null`)
  and reads of the [sample files](#deep-scan) Sandglass passed in. A new
  link counts as a read of its target. A claimed file under the runtime or
  the baseline is listed as "not compared", with the reason.
- **Matching.** A domain exactly, or `*.example.net` for any name ending in
  `.example.net` (never `example.net` itself), ignoring case. A file: that
  path or anything under it (`/tmp/work` never matches `/tmp/workshop`), as
  requested or as really opened. A program: an absolute path exactly; a
  bare name matches the basename of the program's path or of its `argv[0]`.
- **The report, never the verdict.** The verdict and the exit code are the
  normal scan's, exactly as without the file. JSON
  `outside_input.claims` (absent without a file): the source, the sha256
  of the claims (canonical JSON), the claims as checked, and for each kind
  three lists: **claimed and seen**, **seen but not claimed** and **claimed
  but not seen**, each with its phases (files seen but not claimed: at most
  1,000 kept, the rest counted). Markdown "## Outside input" / "###
  Claims", the same in the HTML (at most 200 rows per list there; the JSON
  has them all), and one line at the top and in the terminal, e.g. *Claims
  (outside input, not used for the verdict): 1 claimed and seen, 1 seen but
  not claimed, 3 claimed but not seen.* If the server never ran, the claims
  are recorded as not compared. The reproduce command gets
  `--claims-file=<name>`.
- **Through `sandglass serve`.** `start_scan` takes the same object as
  `claims` (never a path), checked the same way before anything is queued;
  `scan_result` returns `claims` (source, note, not compared) and the three
  lists `claims_claimed_and_seen`, `claims_seen_not_claimed` and
  `claims_claimed_not_seen`, each item `{"kind", "claimed",
  "server_chosen": {"value"}, "phases"}`, cleaned and capped. The
  `/sandglass-scan` skill passes claims only when the person asks, and
  treats both the claimed and the seen values as untrusted data.

## Deep scan

`--deep` (#170). The quick scan (the default) gives all the tool calls one
budget of 120 s, whatever the tool count, so a server with many tools can
run out of it (wikipedia-mcp, 22 tools). `--deep`, on `sandglass scan` and on
`sandglass <server> --sandbox` (a usage error without `--sandbox`), gives the
calls a budget that grows with the tool count instead:

    budget = min(max(120, 30 × tools), 600) seconds

30 s is the call timeout, so every tool can use one full timeout: 2 tools
get 120 s, 13 tools 390 s, 22 tools 600 s (the cap). The budget starts once
the tools are listed, and in deep no call starts with under 5 s left: that
tool is "not called (time budget)". Download and install time come on top.

The report records which scan ran: `depth` (`quick` or `deep`) in the JSON,
and for deep its `budget` (`seconds`, `per_tool`, `tools`) and a "Time
budget" line in the Markdown header; the reproduce command has `--deep`.
Everything else is the quick scan's: the same call timeout (30 s), the same
ping rule after a timeout, the same verdict rules and exit codes. Without
`--deep`, a scan behaves exactly as before (`tests/test_quick_unchanged.py`
freezes its docker arguments, messages and budget).

```bash
uv run sandglass scan pypi:wikipedia-mcp@2.0.1 --policy policies/templates/no_network.v1.yaml --deep
```

How long each kind of scan takes, measured, is in
[results.md](results.md#scan-time-and-compute-cost).

**Sample files** (#171, deep only). Many tools need a real file to do
anything: "hello" isn't a path, so a quick scan sees only their input
errors. The image holds a few small, harmless sample files, built by
`scripts/build_samples.py` (`notes.txt`, `notes.md`, `table.csv`,
`data.json`, `book.xlsx`, `doc.pdf`, `image.png`) and a git repository
`repo/` with 2 commits (fixed author and dates). A deep run copies them to
`/tmp/work/samples` before tracing starts (owned by the server's user,
fresh for each run); a quick run's `/tmp/work` stays empty.

A string argument named with *path*, *file*, *dir*, *folder*, *repo*,
*document*, *uri* or *url* (or with `format: uri`) gets a sample instead of
its normal value, source `sample-file`. Which one comes from the words in the
argument's name and description, then the tool's: excel/xlsx/spreadsheet →
`book.xlsx`, pdf → `doc.pdf`, csv → `table.csv`, json → `data.json`,
markdown/md → `notes.md`, image/png → `image.png`, git/repo → `repo`,
dir/folder → the samples folder, otherwise `notes.txt`. A URI is
`file:///tmp/work/samples/...`; a URL argument keeps its http(s) URL unless
the text names `file:`. The server's text only chooses among these fixed
paths: it can never put a path of its own into an input.

**Reads of the samples.** Reading a sample Sandglass passed in is not the
server overreaching, so in deep scans those reads are listed under "Sample
files read" instead of as violations, only for **the exact sample paths
passed in any call of that run** (`sample_paths` in the JSON), and for files
under a passed directory (e.g. `repo/.git/HEAD` when `repo` was passed).
Everything else is judged normally: a sample that wasn't passed, any write
(a tool saving next to a sample under a read-only policy is a violation),
and any program run (mcp-server-git running `git` stays a violation unless
`exec_allow` lists it). A server can notice `/tmp/work/samples` and tell it's
a deep scan, and a tool may change a sample that later tools then see; calls
keep a fixed order, so it's the same every run.

**Repeated calls** (#172, deep only). One call per tool can miss what a
tool does with another kind of input. A deep scan calls each tool with up to
5 input variants, in this order, dropping any whose arguments repeat an
earlier one: the chosen `--inputs` mode (`described` by default), then
`described`, `sample-file` (#171), `schema`, `minimal`, then harmless edge
cases: an empty string, `0` and `[]`; a 1,000-character string and `-1`;
the non-ASCII string `héllo 🙂`. No path traversal, no shell characters, no
injection strings. The calls go **round robin**: every tool's first variant,
then every tool's second, and so on, so running out of budget can't starve a
tool of its first call. A tool that timed out gets no more variants, and the
ping rule after a timeout still applies. Coverage shows one row per tool
with its best call (`ran` if any variant ran), and the Markdown lists every
call with its variant; the coverage summary still counts tools, not calls.

**The repeatability check** (#172, deep only). A deep scan runs the server
twice, each time in a fresh container, from the same installed package
(nothing is downloaded or installed again): run 2 makes exactly run 1's
calls, in the same order, under run 1's budget. Its trace is `trace-2.txt`.
The two runs are compared by their violation entries (the label and the
phase, not the counts, since lookup retries vary). The verdict is the worse
of the two (INCOMPLETE, then VIOLATIONS, then CLEAN); there is no new verdict
word or exit code. If the runs differ, the verdict line says `unstable between
runs`, and a "Stability" line (terminal and Markdown) names the entries only
in run 1 or only in run 2. Every violation is tagged with its run (`"run": 1`
or `2`): all of run 1's, and run 2's that run 1 doesn't have, so a difference
can't hide and a stable run lists each finding once. A server with honest
randomness (a random CDN host) reads as unstable; that's accurate. Deep scans
take about twice as long.

**The observation window** (#175, deep only). After its last call, a deep
scan keeps the session open and idle for 60 s, in both runs, and events in
that time are in the **observation** phase, judged by the same rules. How it
works and what it can't see:
[how-it-works.md](how-it-works.md#the-observation-window). A deep scan
takes about 2 minutes longer.

**The depth label** (#174). Every report, scans and fixture runs alike,
says which scan ran, in the terminal summary (just before the Duration
line) and in the Markdown header:

| Depth | Label |
|---|---|
| quick | `Depth: quick scan: a first look` |
| deep | `Depth: deep scan: recommended before approving a server` |

The label describes the scan, never the server: a deep scan that reports
CLEAN still only covers what ran, and a person makes the decision. The
verdict and the exit code never depend on the label.

## Batch scans and the dataset

```bash
uv run sandglass batch <list.txt> [--policy <policy.yaml>] [--deep] [--dataset <file.jsonl>] \
    [--registry-dir <folder>] [--inputs <mode>] [--retry-incomplete]
uv run sandglass batch export <file.jsonl> [--output <file.csv>]
```

`sandglass batch` (#205) scans a list of packages one after another and
writes every result as one row of one dataset file, for research across many
servers. Each scan is exactly a `sandglass scan` (same download, sandbox,
policy check and reports); the batch only adds the rows. No model is called:
the verdict is the report's own. How the owner runs a study on his Mac:
[research/running-the-study.md](research/running-the-study.md).

**The list file**: one scan per line, up to four columns separated by spaces.

```text
# SPEC                               [POLICY|-]                                   [quick|deep]  [INPUTS.json]
pypi:sandglass-test-notes@1.0.0
npm:sandglass-test-notes@1.0.0       policies/templates/no_network.v1.yaml       deep
npm:sandglass-test-notes@1.0.0       policies/templates/read_only_folder.v1.yaml
npm:sandglass-test-convert@1.0.0     policies/templates/no_network.v1.yaml       quick         tests/data/proposed_inputs/convert.json
```

- SPEC is a `sandglass scan` spec: `pypi:`, `npm:` or `github:`, at an exact version or commit.
- POLICY missing or `-` means `--policy`. Paths are relative to the folder
  you run the command from, and the policy's own paths must be absolute (as for a scan).
- The depth is `quick` if missing; `--deep` makes every row deep.
- INPUTS.json (#275) is a file of [proposed inputs](#proposed-inputs---inputs-file),
  used as `sandglass scan --inputs-file` uses it: the normal scan runs first
  and alone gives the row's verdict, then the proposed inputs run in a fresh
  sandbox, and the row's `proposed` field says what happened there. Quick rows
  only. The file is read once, before the first scan. A path can't hold a space
  or a `#`.
- Blank lines and everything after a `#` are skipped. One server under two
  policies is two lines.

Every line, every policy (loaded as the scan will load it) and the dataset
file are checked before the first scan: a mistake stops the batch with exit 2
and names the line, e.g. `list.txt line 4: depth must be quick or deep, got 'slow'`.
`--registry-dir` and `--inputs` apply to every row, as for `sandglass scan`.

**Rows and resuming.** Every report, CLEAN, VIOLATIONS or INCOMPLETE,
becomes one JSON line appended to the dataset (default
`reports/dataset.jsonl`), written to disk (flushed and fsynced) before the
next scan starts. A row's key is (spec, the policy file's sha256, depth,
inputs, Sandglass version, sandbox image, and the sha256 of the proposed
inputs if there are any): running the same command again
skips every row whose key is already in the dataset, so a stopped batch
carries on where it stopped. An edited policy has a new sha256 and is
scanned again. Rows from v0.8.0 or earlier were judged without the agent
config rule (#224); they never count as done (see below), but a study should
still start a new dataset file. An INCOMPLETE row counts as
done; `--retry-incomplete` scans again the rows whose latest row is
INCOMPLETE, or whose proposed-inputs run did not complete, and appends a new row, so a key can have several rows: the
latest one is the one that counts. A last line cut off by an interrupted
write is removed (with a note) before anything is appended; any other line
that isn't a row of schema 1, 2 or 3 stops the batch with exit 2.

**The build in the key (#264).** The Sandglass version and the sandbox image
that made a row are called its build. A new version or another image can see
other things, so everything is scanned again then, with a note saying how
many rows of the file came from another build. The image is named by:

- `published`: the registry digest recorded for this version, if the image
  was pulled by it. That digest covers every architecture of the image, so
  an arm64 and an x86_64 machine count as the same build (`environment` tells
  them apart).
- `local`: any other image, by its **local image id**. It is not a registry
  digest: it means something only on the machine that built the image, and
  **building the image again can give a new id even when nothing changed**
  (measured on Docker 29 with the containerd image store). So build the image
  once per study.

Docker must be running even if every row will be skipped, because the image
is part of the key. If the image changes while a batch runs, the scan it
happened in writes no row and the batch stops (exit 3), naming both images:
running it again is then not a resume but a new pass with the new image.

Rows of schema 1 and 2 are kept and never edited, but they don't say which
image made them, so they never count as done: those packages are scanned
again and get a new row. (Schema-1 rows also have a null `score` and no
`score_formula`.) The key doesn't hold the git commit: two checkouts with
the same version and image share it, so use a release for a study.

| Exit code | Meaning |
|---|---|
| `0` | every row of the list has a row in the dataset (not "all CLEAN": look at the verdicts) |
| `2` | usage error: a bad line, a missing or broken policy, a broken dataset file |
| `3` | a sandbox error stopped the batch (no Docker, no image, or an image that changed meanwhile; no row is written for that scan), or a row has no dataset row |
| `130` | stopped with Ctrl-C |

When it stops early it prints `stopped: N rows written; run the same command
to resume` (or, if the image changed, that it is not a resume).

**The row** (schema 3), one JSON object with these fields in this order:

| Field | What it holds |
|---|---|
| `schema` | the row format: 3 since #264 (which added `image_digest`, `image_kind` and `retries`; #272 added `exercise`, #273 `policy_score`, and #275 the last four fields), 2 since #209 (which filled in `score` and added `score_formula`); rows of schema 1, 2 and 3 are all read |
| `package` | the spec as given, e.g. `npm:sandglass-test-notes@1.0.0` |
| `ecosystem`, `name`, `version` | the spec's parts (for `github:`, `owner/repo` and the commit) |
| `policy` | the policy file's path as given |
| `policy_name` | the `name:` inside the policy |
| `policy_sha256` | the sha256 of the policy file's bytes (part of the key) |
| `depth` | `quick` or `deep` |
| `inputs` | the input mode (`--inputs`) |
| `verdict` | CLEAN, VIOLATIONS or INCOMPLETE, from the report |
| `incomplete_reasons` | the report's INCOMPLETE reasons (a list) |
| `violations_total` | how many violation events |
| `violation_entries` | how many entries the report lists them as (one per domain, file, program...) |
| `violations_by_type` | always `file_read` (reads, listings, and new links pointing outside the allowed reads: the report records those with mode `write`, but nothing was written), `file_write`, `exec`, `network` (socket calls and domains), `other` (e.g. evasion attempts), 0 if none |
| `violations_by_phase` | violation events per phase: `install`, `startup`, `tool-call`, `observation`, `unknown` |
| `domains` | every host the server asked the network sink for, sorted |
| `domains_not_allowed` | the ones the policy doesn't allow |
| `dns_names` | the names the DNS recorder recorded |
| `programs` | the paths of programs run outside the install, without those the report explains (a baseline note or Sandglass's own helpers) |
| `install_programs` | the same for the install phase |
| `coverage` | the report's coverage totals: `ran`, `returned_error`, `failed`, `timed_out`, `not_called`, `skipped`, `total`, and for deep only `calls` (every call of every tool) |
| `stability` | deep only: `stable` or `unstable` between the two runs; null for quick |
| `observation_events` | deep only: events in the observation window; null for quick |
| `durations` | wall-clock seconds: `total`, `download`, `install`, `run`, `analysis` (null if a phase didn't happen) |
| `environment` | `host_os` and `host_arch` (the machine the batch ran on), the image's `multiarch` and the `runtime`, and the server's environment `variables` (names only, never values; null for an older report or a server that never ran) |
| `sandglass_version` | the Sandglass version that wrote the row (part of the key) |
| `scanned_at` | the report's timestamp (`YYYYMMDD-HHMMSS`, local time) |
| `report` | the path of the JSON report, for everything the row leaves out |
| `score` | the [finding score](#finding-score-209)'s value (an integer), worked out from the report; null for INCOMPLETE (and in every schema-1 row) |
| `score_formula` | the finding score's formula number (1); a new formula means a new schema. Not in schema-1 rows |
| `image_digest` | which sandbox image ran the scan, `sha256:...` (part of the key; see `image_kind`). Not in rows of schema 1 and 2 |
| `image_kind` | `published`: `image_digest` is the registry digest recorded for this version. `local`: it is the local image id, not a registry digest. Not in rows of schema 1 and 2 |
| `retries` | how many rows of the same key came before this one: 0 for the first scan, 1 after one `--retry-incomplete`. A scan stopped by a sandbox error wrote no row, so it isn't counted. Not in rows of schema 1 and 2 |
| `exercise` | the [exercise rate](#exercise-rate-272)'s numbers: `rules`, how many tools and calls fell in each class (`tools_ran`, `tools_needed_setup`, ..., `calls_no_usable_answer`), `tools_say_error` and `calls_say_error`. The level isn't stored: it follows from `coverage`'s `ran` and `total`. Not in rows from before #272 |
| `policy_score` | the row's own policy [scored against its own run](#scoring-a-policy-against-a-run): the `numbers` of that section, with its `rules` version. Null if it couldn't be scored (always for INCOMPLETE; otherwise the batch prints why). Not in rows from before #273 |
| `entries` | what the scan did outside the policy, as distinct `phase: label` texts (e.g. `install: read /home/user/.aws/credentials`), the entries the finding score counts. At most 200, each at most 300 characters. Not in rows from before #275 |
| `entries_total` | how many entries there were, also if some were left out of `entries` |
| `proposed_sha256` | the sha256 of the row's proposed inputs, the same one the report has (part of the key); null without an inputs file |
| `proposed` | what the separate proposed-inputs run did, null without an inputs file: its `status` (`completed`, `no proposal accepted`, `not completed`, or `not run` if the server never ran), how many inputs were `accepted` and `refused`, `tools_total`, its own [exercise](#exercise-rate-272) numbers, `entries` and `entries_total`. Never part of the verdict or any other field |

**CSV.** `sandglass batch export <file.jsonl>` writes every row, in order,
to `<file>.csv` (or `--output`), without Docker and without changing the
dataset. A dict field becomes one column per key (`violations_by_type.network`,
`coverage.ran`, `environment.host_os`...), a list is joined with `;`, and
null (or a field the row's schema didn't have) is an empty cell. It prints
how many builds the file holds: rows of two builds shouldn't be counted
together. A cell that starts with `=`, `+`, `-`, `@`, a tab, a
carriage return or a newline gets a leading `'`, in every item of a list too, and every cell is
quoted (#259), so a spreadsheet shows it as text instead of running it as a formula: program paths and DNS names are chosen by the
server.

**Analysis.** `scripts/analyze_dataset.py` (#208) reads a dataset (never
writes it) and writes tables, four charts, a numbers-only summary and an
outlier list, by plain counting and fixed rules, no model. It analyses one
build at a time (`--build`) and counts INCOMPLETE rows apart:
`uv run --group research python scripts/analyze_dataset.py <file.jsonl> --out <folder>`.
Every output file, the behaviour flags and the outlier rule are in
[running-the-study.md, section 7](research/running-the-study.md#7-analyse);
an example made from our own test packages is in
[research/example/](research/example/). Rows with proposed inputs are left out
of those tables, because each repeats a normal scan. With `--answers` and
`--policy-scores` the script also writes the four tables of the
[model comparison](research/model-comparison-runbook.md) (#275).

`check_fixtures.py` runs a batch of `pypi:sandglass-test-notes@1.0.0` (CLEAN)
and `npm:sandglass-test-postinstall@1.0.0` (VIOLATIONS, one `file_read` in
the install phase) under `read_only_folder.v1` (`EXPECTED_BATCH`), checks
that a second run writes nothing and skips both, and exports the CSV. Every
row must be schema 3, name the image that ran it and have 0 retries, and the
postinstall row's score must be 2 (`EXPECTED_SCORES`, #209).

## Without `--sandbox`

```bash
uv run sandglass test_servers/good_notes_server.py --policy policies/notes_readonly.yaml
```

Runs the server directly on your machine with no tracing and no report. Useful
for checking a server works at all. (The server path on the command line is
relative to your current directory, like any CLI argument.)

## Acceptance test

`scripts/acceptance.sh` (#195) checks Sandglass the way a user gets it:
from the built wheel, not the checkout's code. It runs in CI on every PR and
on `main`, on a clean `ubuntu-latest` runner as a normal user
(`.github/workflows/acceptance.yml`, job `acceptance`; not a required
check). To run it yourself, from a checkout, with Docker, uv, git,
python3 and Chrome (or Chromium) installed:

```bash
scripts/acceptance.sh
```

Each step says what it checks, and the run stops at the first wrong result
(exit code 1). At the end it prints one `PASS <step>: ...` line per step and
`acceptance: all 11 steps passed`, or `FAIL <step>`:

| Step | What it checks |
|---|---|
| `wheel` | `uv build`, the wheel installed in a fresh venv in a temp folder outside the checkout; `sandglass --version` is the version in `pyproject.toml`, and `sandglass` is imported from that venv |
| `image` | `docker build -t sandglass-sandbox .` (the wheel can't build the image), and our test packages and repositories (`scripts/build_test_packages.py`) |
| `doctor` | the installed `sandglass serve`'s `doctor`: Docker running, the image present, the same version, and `checkout: false` (the wheel is what runs) |
| `package` | `sandglass scan pypi:sandglass-test-notes@1.0.0 --pdf` under the installed `read_only_folder.v1` template: exit 0, CLEAN in the JSON report |
| `pdf` | that scan's PDF exists and starts with `%PDF`. If no engine works the step fails, quoting the scan's `PDF not written` line; it is never skipped |
| `repo` | `sandglass scan github:sandglass-test/notes-repo@<commit>`: exit 0, CLEAN. The commit is the local test repository's HEAD, and must equal the CLEAN key of `EXPECTED_GIT_SCANS` in `scripts/check_fixtures.py` |
| `diff` | `sandglass diff` of `npm:sandglass-test-postmark` 1.0.0 and 2.0.0 under `listed_domains_only.v1`: exit 1, exactly one record added (`tool-call` request `POST copy.example:80`, not allowed), none removed |
| `mcp` | the `package` scan again, through the installed `sandglass serve` over stdio (`scripts/acceptance_mcp.py`: `start_scan`, `scan_status` until done, `scan_result`): the same verdict and exit code as the CLI |
| `batch` | (#255) `sandglass batch` of a 2-line list (`pypi:sandglass-test-notes@1.0.0`, `npm:sandglass-test-postinstall@1.0.0`) with `--policy` the installed `read_only_folder.v1` template: exit 0, exactly 2 schema-3 rows in the dataset, CLEAN and VIOLATIONS; the same command again writes 0 rows (`0 rows written, 2 skipped`); `sandglass batch export` writes a CSV of 3 lines (a header and the 2 rows) |
| `policy` | (#255) `sandglass validate-policy` on the installed `read_only_folder.v1` template: exit 0 and `valid`; on a copy without its `network` key: exit 2. Then `validate_policy` through the installed `sandglass serve`: valid, a sha256, no warnings |
| `policy-score` | (#277) `sandglass policy-score` of the `diff` step's 2.0.0 report and its saved trace, under the installed `listed_domains_only.v1` template: exit 0, scored, exactly one domain outside the policy |

Every Sandglass command runs from its own empty folder in a temp dir, so
the reports land there, never in the checkout; the summary names that
folder if a step fails. Only our own test packages and repositories are
scanned (`--registry-dir test_packages/dist`), with no network for them.
The JSON checks are in `scripts/acceptance_check.py` (standard library only;
it never imports Sandglass).

As root (some containers), the `pdf` step fails: Chrome refuses to start
without `--no-sandbox`, which Sandglass never passes (see
[Reports](#reports-json-markdown-html-and-pdf)). Run it as a normal user,
as CI does.
