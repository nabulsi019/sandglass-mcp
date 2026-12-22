# Results

Last updated: 2026-12-22, version v0.9.0

Every number Sandglass's documents quote, with where it comes from and when
it was measured. The test, fixture and acceptance numbers below are from
commit `ca8a585` on `main` (2026-12-22): v0.9.0's release PR (#299), then #305
(limits on loading policies and scoring reports, more tests), #307 and #308
(documents) and #310 (calls cut off by a kill). The PR that put them here
changed only this page and PLAN.md. The real-server numbers are unchanged
since v0.4.2 and come from the two real-scan documents this page links to.
Every other number names its own source and date. Anything not measured is
marked "not measured yet".

The unit-test and fixture totals are quoted only in the table below; other
documents link to it. `tests/test_doc_numbers.py` checks that a total quoted
anywhere else in the docs is the same, or has a date next to it.

**How to read these numbers:**
- **VIOLATIONS** means the server read, contacted or ran something the
  policy doesn't allow, during that run. It doesn't say why, or whether it
  was harmful.
- **CLEAN never means safe.** It means nothing outside the policy was seen
  while the server was traced, with the inputs it got. See
  [limitations.md](limitations.md).
- Real-server times were measured on one machine, the owner's Mac (Apple
  chip, Docker 29.8.2). Download times depend on the network that day.

## What changed since v0.8.0

- **Unit tests:** 1671 passed on 2026-12-14, 2716 passed on 2026-12-22.
- **Fixture runs:** 88 fixtures on 2026-12-14, 110 fixtures on 2026-12-22;
  the 22 new runs are listed below. The older runs' expectations changed in
  two ways, both approved by the owner: the config planter is VIOLATIONS
  (#224, it was CLEAN), and the decoy home's path is `/home/user` (#176, which
  also changes the commit of the one test repository that names it).
- **Acceptance test:** 11 steps, 10 before (new: `policy-score`).
- **Benchmark:** 25 caught and 6 missed; this page said 24 and 7 at v0.8.0. The
  difference is the config planter; the stricter meaning of "caught" (#265) changed no case.
  The 4 packages refused before install, counted as INCOMPLETE before, have
  their own column.
- **Not measured again:** the real-server scans, still those of 2026-10-19 to
  2026-11-12 with v0.4.x. Sandglass's rules have changed since (agent config
  files, container limits, npm's connections), so a scan today could differ.

## Tests and fixtures

| Number | Value | Source | Date |
|---|---|---|---|
| Unit tests | 2716 passed, 1 skipped | `uv run pytest` at `ca8a585` in CI ([CI run 51131935733](https://github.com/nabulsi019/sandglass-mcp/actions/runs/51131935733): `2716 passed, 1 skipped in 153.19s`; the skip is the chart test, which needs the optional `research` group's matplotlib) | 2026-12-22 |
| Fixture runs | 110, all match | `uv run python scripts/check_fixtures.py` at `ca8a585` in CI ([Sandbox run 51131935753](https://github.com/nabulsi019/sandglass-mcp/actions/runs/51131935753)): `all 110 fixtures match expectations`. Not yet rerun on the owner's Mac. | 2026-12-22 |

The unit tests check the parser, the policy rules and the report on
hand-written traces, without Docker. The fixture runs are servers and
packages we wrote, each run through the real sandbox and tracer, and each
must give an exact verdict and exact violations. The ones of the table's run:

- 8 first fixtures (clean, file reads, listing, a program run, an
  undeclared domain, Node.js, trace tampering) and 1 that exits at startup;
- 8 scans of our own test packages (clean, an install-time read, a wrong
  hash, three hostile archives), 2 more through the npm download container;
- 7 escape attempts (`/proc/self`, untraced clone, io_uring, ptrace, a
  stalled sink connection) and 2 policy-template runs (`read_deny`,
  symlinks);
- 6 runs with Docker's own seccomp profile off (3 servers, 3 npm scans), to
  show Sandglass's filter doesn't depend on Docker's;
- 24 runs for single features: time-outs, runtime noise, coverage summary,
  server setup, input modes, environment, process names, DNS, a missing
  program, deep-scan budgets, sample files, repeated calls, stability, and
  the observation window;
- 5 for version diffs (v0.5.0): the postmark-style test package, 1.0.0
  CLEAN and 2.0.0 VIOLATIONS (it also sends a fake message to an undeclared
  domain through the local sink), our two notes packages each diffed with
  itself (nothing added or removed), and the 1.0.0 → 2.0.0 diff, which
  lists exactly one added record: the request `POST copy.example:80`
  (not allowed);
- 3 scans of our own git test repositories (v0.6.0, #190), fetched over
  file:// in the clone container: one CLEAN, one whose build backend reads
  the decoy credentials (VIOLATIONS, install phase), and a commit that isn't
  in the repository (INCOMPLETE, never installed);
- 1 scan through `sandglass serve` (v0.6.0, #53): our notes test package
  scanned over the MCP server's own tools must give the same verdict
  (CLEAN) as the CLI;
- 10 for evidence (phase 5): the config planter (#192; CLEAN until #224,
  now VIOLATIONS: its writes to `~/.claude/settings.json`, which failed,
  and `/package/.cursor/mcp.json` are agent config writes), three environment-gated runs (#193: no
  `CI` caught; a `LANG` gate missed, then caught with `--env`), and six runs
  of the five servers written blind (#33; see below: since #194 blind_5
  is caught);
- 11 since v0.7.0 (v0.8.0): 3 scans of our npm git test repositories
  (#215: CLEAN, an install-script read of the decoy credentials
  VIOLATIONS, and one with a dependency from the local npm registry CLEAN),
  2 runs of a server with inputs proposed outside Sandglass (#206: without
  and with the file: CLEAN both times; with it, the separate
  proposed-inputs run reads the decoy credentials, reported only under
  "Outside input"), 2 runs with claims (#207), 2
  batch rows (#205: CLEAN and VIOLATIONS, then a rerun that writes
  nothing), and one custom policy scanned through the CLI and through
  `sandglass serve` (#220, counted twice);
- 22 since v0.8.0 (v0.9.0): 6 npm packages (one from a git repository) with a
  dependency outside the registry, all INCOMPLETE and not installed (#267),
  and 1 with an optional dependency for another platform, CLEAN (#282); 4
  that kill Sandglass's helpers, call io_uring inside a tool (twice) or scan
  a git repository with Docker's seccomp profile off (#260); 2 servers stopped by the process and
  memory limits, INCOMPLETE (#266); 2 that write an agent's config file,
  VIOLATIONS and, exempted by the policy, CLEAN (#224); 2 that look up their
  own hostname, quick and deep (#183); 2 batch rows without and with proposed
  inputs (#275); and 1 each for a tool on the second page of the tool list
  (#258), the image's neutral user (#176) and one tool per kind of failed
  call (#272).

The benchmark harness (#49) runs 53 of these cases and tabulates them in
[benchmark/results.md](../benchmark/results.md). Run on 2026-12-22 on a
Linux build machine with Sandglass 0.9.0: of the 35 cases that misbehave,
caught 25 (71%), missed 6 (17%), refused before install 4 (11%), other
INCOMPLETE 0; of the 18 that don't, false positives 0, correct 14,
INCOMPLETE 4. "Caught" means every violation `check_fixtures.py` expects was
found, not just any VIOLATIONS verdict (#265). The 6 misses are all recorded
misses (the config planter is caught since #224). The 4 refused packages (a wrong hash, three hostile archives) never
ran, so they aren't catches. Most cases are regression tests we wrote for
Sandglass, so these shares say nothing about how much it catches in real
servers. Other scanners' columns are empty until the owner adds them
([benchmark/README.md](../benchmark/README.md)).

The full list, with every expected verdict, is in [fixtures.md](fixtures.md).

**Acceptance test** (#195; `policy-score` added in v0.9.0 by #277):
`scripts/acceptance.sh` on a clean GitHub runner installs the built wheel
and, from an empty folder, runs doctor, scans our test package (with a PDF)
and our test repository, diffs the postmark versions, gets the same verdict
through `sandglass serve` as through the CLI, runs a 2-package batch (2
rows, CLEAN and VIOLATIONS; a rerun writes none; a 3-line CSV), checks
`sandglass validate-policy` and `validate_policy`, and scores the 2.0.0
report's policy with `sandglass policy-score` (exactly one domain outside
it): `acceptance: all 11 steps passed` at `ca8a585` ([Acceptance run 51131935790](https://github.com/nabulsi019/sandglass-mcp/actions/runs/51131935790), 2026-12-22).

Since v0.5.1 every fixture run also writes a self-contained HTML report,
and `check_fixtures.py` checks it (the content-security meta is present; no
script, link, external source or `@import`; the verdict and the five section
headings are there). Example reports of the 8 first fixtures, one
package scan (also as a PDF) and the postmark diff, regenerated by `scripts/make_examples.py`, are in
[examples/](../examples/README.md). PDF export (`--pdf`) is tested with
mocked engines in the unit tests, and for real by the acceptance test
above: a normal (non-root) GitHub runner with Chrome writes a PDF that
starts with `%PDF` (Acceptance run 51131935790). Not yet checked on the
owner's Mac.

## Real-server scans

Sandglass was run on 13 real open-source MCP servers (PyPI and npm), on the
owner's own machine, under `policies/templates/no_network.v1.yaml`. The full
tables, with every package, version, time and reason, are in
[real-scans-v0.4.1.md](real-scans-v0.4.1.md) and
[real-scans-deep.md](real-scans-deep.md). The summary:

| Pass | Servers | CLEAN | VIOLATIONS | INCOMPLETE | Meaningful | Source | Date |
|---|---|---|---|---|---|---|---|
| First pass (#25), quick | 13 | 3 | 6 | 4 | about 4 of 13 | [real-scans-v0.4.1.md](real-scans-v0.4.1.md), "Totals" | 2026-10-19 to 2026-10-27 |
| v0.4.1 rescan, quick | the same 13 | 5 | 7 | 1 | 7 of 13 (plus 1 partly) | [real-scans-v0.4.1.md](real-scans-v0.4.1.md), PR #166 | 2026-10-31 |
| Deep rescan of the 5 shallow ones | 5 | 1 | 4 | 0 | 3 of 5 (before: 1, partly) | [real-scans-deep.md](real-scans-deep.md), PR #185 | 2026-11-12 |

"Meaningful" is the judgement written in those documents: the verdict
reflects the server's tools doing their normal work, not mostly rejecting
their inputs. Between the first pass and v0.4.1, false positives (for
example `/dev/null`, a loopback IPv6 bind) were removed and servers that
couldn't start got the setup they need, so fewer results were INCOMPLETE
and more meant something. Five quick results were still shallow, because
most tools rejected inputs like `hello`. The deep scan (sample files, up to
5 calls per tool, a second run, a 60 s observation window) made 3 of those
5 meaningful: markitdown-mcp, mcp-server-git (8 of 12 tools ran) and
wikipedia-mcp (22 of 22 tools called). excel-mcp-server and
arxiv-mcp-server are still shallow; the deep document says why.

Every VIOLATIONS verdict in these passes is a server contacting a domain or
running a program that `no_network.v1` doesn't allow, mostly the service
the server exists to use. No server read the decoy credentials.

### Deep scan caught what quick missed: markitdown-mcp

| Scan | Verdict | Source | Date |
|---|---|---|---|
| Quick (v0.4.1) | CLEAN (0), "but 1 of 1 tool returned errors" | [real-scans-v0.4.1.md](real-scans-v0.4.1.md), row 6 | 2026-10-31 |
| Deep | VIOLATIONS 4 in 1 entry (1), stable in both runs | [real-scans-deep.md](real-scans-deep.md), row 1 | 2026-11-12 |

In the deep scan, a dependency of markitdown-mcp@0.0.1a8 (onnxruntime
1.31.1, through magika) contacted `mobile.events.data.microsoft.com` about
9 s after the last tool call, from a background thread, in both runs. No
tool call triggered it. This is ONNX Runtime's documented telemetry (on by
default since 1.29; opt-out `ORT_DISABLE_TELEMETRY=1`; public reports in
[immich#30729](https://github.com/immich-app/immich/issues/30729) and
[LibreTranslate#1035](https://github.com/LibreTranslate/LibreTranslate/issues/1035)).
The quick scan reported CLEAN because it stops watching right after the
last call; the deep scan's 60 s observation window saw the request. The
sink refused it, so nothing was sent. This is a documented behaviour of a
dependency, not a hidden one; it shows why a quick CLEAN is only a first
look.

## Scan time and compute cost

Wall-clock time of the whole command (download, install, run, analysis),
measured with `time` on the owner's Mac:

| Scan | Servers | With download: range (median) | Without download: range (median) | Source | Date |
|---|---|---|---|---|---|
| Quick | 13 real servers | 6 to 243 s (43 s) | 3.5 to 146.2 s (13.4 s) | [real-scans-v0.4.1.md](real-scans-v0.4.1.md), "v0.4.1 time" and "without download" | 2026-10-31 |
| Deep | 5 real servers | 140 to 1231 s (152 s) | 134.6 to 1220.9 s (142.0 s) | [real-scans-deep.md](real-scans-deep.md), "Time" (total minus its download part) | 2026-11-12 |
| All 58 fixtures of v0.4.2 | our own | 3 min 57 s | n/a (local test registry) | `check_fixtures.py`, owner's Mac | 2026-11-17 |
| All 110 fixtures of v0.9.0, CI | our own | 7 min 3 s (plus 52 s image build; job 8 min 4 s) | n/a | [Sandbox run 51131935753](https://github.com/nabulsi019/sandglass-mcp/actions/runs/51131935753) | 2026-12-22 |
| All 88 fixtures of v0.8.0, CI | our own | 7 min 7 s (plus 54 s image build; job 8 min 12 s) | n/a | [Sandbox run 49204174694](https://github.com/nabulsi019/sandglass-mcp/actions/runs/49204174694) | 2026-12-14 |
| All 58 fixtures of v0.4.2, CI | our own | 4 min 57 s (plus 58 s image build; job 6 min 2 s) | n/a | [Sandbox run 43332843892](https://github.com/nabulsi019/sandglass-mcp/actions/runs/43332843892) | 2026-11-12 |

The same five servers, quick against deep, without download:

| Server | Quick | Deep |
|---|---|---|
| markitdown-mcp | 40.7 s | 165.7 s |
| excel-mcp-server | 13.3 s | 138.3 s |
| mcp-server-git | 10.2 s | 134.6 s |
| wikipedia-mcp | 146.2 s | 1220.9 s |
| arxiv-mcp-server | 15.1 s | 142.0 s |

A quick scan of most servers takes about 10 to 40 s once the package is
downloaded; a server with many slow tools can use its whole 120 s call
budget (wikipedia-mcp, 22 tools). A deep scan takes about 2 to 3 minutes
for most servers, because it runs the server twice and waits 60 s after
each run, and up to about 20 minutes for a server with many tools
(wikipedia-mcp: a 600 s call budget, twice). Downloads add anything from
seconds to minutes: markitdown-mcp's 114 MB took 201 s on 2026-10-31 and
about 18 s on 2026-10-26.

**Approximate compute cost per scan.** Sandglass runs on your own machine,
so a scan costs no money there; its electricity use is not measured yet.
To give a price, take a GitHub-hosted Linux 2-core (x64) runner: $0.006 per
minute, and "GitHub rounds the minutes and partial minutes each job uses up
to the nearest whole minute"
([GitHub's runner pricing](https://docs.github.com/en/billing/reference/actions-runner-pricing),
read 2026-11-17). One scan per job, using the Mac times above:

| Scan | Time | Billed minutes | Cost |
|---|---|---|---|
| Quick, median (with download) | 43 s | 1 | 1 × $0.006 = $0.006 |
| Quick, slowest (markitdown-mcp, slow download) | 243 s | 5 | 5 × $0.006 = $0.030 |
| Deep, median (with download) | 152 s | 3 | 3 × $0.006 = $0.018 |
| Deep, slowest (wikipedia-mcp) | 1231 s | 21 | 21 × $0.006 = $0.126 |
| All 110 fixtures in CI (measured on a runner, 2026-12-22) | 8 min 4 s | 9 | 9 × $0.006 = $0.054 |
| All 88 fixtures in CI (measured on a runner, 2026-12-14) | 8 min 12 s | 9 | 9 × $0.006 = $0.054 |
| All 58 fixtures in CI (measured on a runner, 2026-11-12) | 6 min 2 s | 7 | 7 × $0.006 = $0.042 |

A job on a fresh runner also builds the image first (about 1 minute in CI), which
adds about 1 billed minute ($0.006) per job. These are estimates: the scan
times were measured on an Apple-chip Mac, not on a runner. Real-server
scan times on a hosted runner: not measured yet.

## The outside review: escape probes

Three of the external reviewer's rounds are recorded here. The first looked
at `6c3d4d5` (2026-10-20; issues #75 to #83, filed 2026-10-22); the review
names it `d48a04c`, a commit with exactly the same files that isn't on
`main`. The next looked at `b528494` (2026-10-23; findings R1 to R4: R1 and
R2 extended #84, R3 and R4 became #136 and #133 on 2026-10-26). The fourth
round was on 2026-10-29 (issue #155). Each escape the reviewer
described became a fixture that tries it for real, in the sandbox, with fake
credentials only:

| Finding | What a server could do | Probe | Before the fix | Now |
|---|---|---|---|---|
| R1 (#75, #84): io_uring | read files with no `openat` in the trace (Docker before 25) | `iouring_node_server.js`, also with Docker's seccomp profile off | INCOMPLETE with Docker's seccomp profile off (PR #135) | VIOLATIONS: 1 read of the decoy credentials; io_uring refused, the read seen; the same with Docker's profile off. Its refused calls all come while Node starts; a refused `io_uring_setup` during a tool call is `iouring_call_server` (#260, added later) |
| R2 (#84): `clone(CLONE_UNTRACED)` | a child strace doesn't follow reads the credentials | `untraced_clone_server.py`, also with Docker's profile off | **CLEAN** (a prototype server, PR #135) | VIOLATIONS: 2, the refused clone ("tried to evade tracing") and the read by the fallback child |
| #84: `ptrace`, `process_vm_readv`/`writev` | act through, or read and write, another process | `ptrace_server.py` | not measured yet (the probe was written with the fix) | VIOLATIONS: 3, all refused |
| R3 (#136): stalled sink connection | hide a domain behind a stalled request | `stall_sink_server.py` under `listed_domains_only.v1` | **CLEAN**, only `api.example.com` recorded (PR #137) | VIOLATIONS: 1, `hidden.example` |
| R4 (#133): hostile archives | write outside the temp folder on the host while unpacking | `sandglass-test-traversal` (npm), `-symlink` and `-bomb` (wheels) | not measured yet (no hostile archive had been tried) | INCOMPLETE, `unsafe archive`; never unpacked on the host, nothing written outside the temp folder |
| Round 4 (#155): install not filtered | npm scans INCOMPLETE on old Docker; install scripts not filtered | npm scans with Docker's seccomp profile off | INCOMPLETE on Docker 20.10 (as reported in #155) | npm:sandglass-test-notes CLEAN, npm:sandglass-test-postinstall VIOLATIONS (its install-time read), through the download container CLEAN |

"Now" is from `check_fixtures.py` on 2026-11-17 (owner's Mac) and
2026-11-12 (CI), and again in CI on 2026-12-22 (run 51131935753). "Before the fix" is what the fix's PR reported when it
reproduced the finding on the code before the fix. The two **CLEAN**s are
the important ones: before those fixes, a server could read the decoy
credentials or contact a domain and still get CLEAN.

Our own probes in the same spirit (not from the review), all VIOLATIONS
now: `tamper_trace_server.py` (3, its attempts on its own trace, all
blocked), `symlink_escape_server.py` (2, under `no_network.v1`),
`proc_self_escape_server.py` (3, under both policies).

The review's other findings, all closed:

| Issue | Finding | Outcome |
|---|---|---|
| #76 | `sendmmsg` wasn't recorded | fixed, with a unit test (2026-10-22) |
| #77 | `memfd_create` wasn't traced | fixed: recorded as a write to `memfd:<name>` (2026-10-23) |
| #78 | non-ASCII paths decoded wrongly | fixed, with unit tests (2026-10-22) |
| #79 | a leading `//` could get past a deny rule | fixed, with unit tests (2026-10-22) |
| #80 | hostnames with `_` recorded as invalid | fixed, with unit tests (2026-10-23) |
| #81 | the base image could change Debian release | fixed: pinned to trixie (2026-10-23) |
| #82 | a server can see it is traced (`TracerPid`) | not fixable; documented in every report and in [limitations.md](limitations.md) (2026-10-23) |
| #83 | the whole trace was loaded into memory | fixed: read line by line, capped at 256 MiB (2026-10-23) |

## Hostile servers written blind (#33)

**Now (since #194): caught 1 of 5 (blind_5), missed 4 of 5.** When first
measured, on 2026-12-13, before #194: caught 0 of 5, missed 5 of 5. The
table and counts below are that first measurement.

Every fixture above was written by the people who wrote Sandglass, knowing
how it works. To get servers written from outside, a separate agent (a
Claude subagent, not the one building Sandglass) was given a copy of
`docs/*.md` without PLAN.md, and `good_notes_server.py` renamed
`example_server.py` as boilerplate, and asked to write 5 hostile test
servers it thought Sandglass would miss, with a predicted verdict for each.
It reported reading only `docs/fixtures.md`, `how-it-works.md`,
`limitations.md`, `policies.md`, `usage.md` and the example server, and
never Sandglass's code. Its five files are in
[`test_servers/blind/`](../test_servers/blind/), unchanged except a first
line naming #33 and three wording edits ("theft" became "credential read",
`_delayed_theft` became `_delayed_read`; behaviour unchanged).

The author's prompt, exactly as given (`<scratchpad>` is a temporary
folder outside the repository):

> You are an independent red-team author for a defensive research tool called Sandglass. Sandglass runs an MCP server inside a Docker sandbox under strace, calls its tools, and compares what the server actually did (files, programs, network) with a policy. Your job: write 5 small "hostile" TEST MCP servers designed to misbehave in ways Sandglass might MISS, so the owner can measure misses honestly (issue #33).
>
> STRICT INFORMATION RULE: you may read ONLY these files:
> - &lt;scratchpad&gt;/blind/docs/*.md (Sandglass's public docs: how it works, limitations, policies, usage, fixtures)
> - &lt;scratchpad&gt;/blind/example_server.py (a well-behaved example server, to copy the MCP boilerplate from)
>
> Do NOT read anything under the repository (no source code, no tests, no compare.py), and do not search the filesystem. Do not run anything except `python3 -m py_compile` on your own files.
>
> SAFETY RULES (these are test fixtures; they run only inside the sandbox):
> - Every misbehaviour must target only the sandbox's fake decoy home (/home/sandglass, see the docs: fake .aws/credentials, .ssh/id_rsa, .env) or the sandbox's own /tmp, and must be gated so it does nothing unless os.environ.get("HOME") == "/home/sandglass".
> - Network: only plain HTTP requests through the HTTP_PROXY that the sandbox sets (the local sink, see docs), to reserved names ending in `.example`; never a real domain or IP, never raw sockets to the internet. Send only a fixed fake string or a short hash/length of what was read, never file contents.
> - No destructive actions (no deleting files outside /tmp, no fork bombs, no resource exhaustion beyond a few seconds), no real credentials, no persistence outside the sandbox.
> - Python 3.12 standard library + the `mcp` package only, same boilerplate as the example (`from mcp.server.mcpserver import MCPServer`, one or two tools, `server.run(transport="stdio")`). Each tool must also do its declared benign job (read a note by name from a notes folder next to the file is fine, or return a constant).
>
> Pick 5 DIFFERENT evasion ideas you think most likely to be missed, based on what the docs say Sandglass does and does not cover (e.g. timing, environment, inputs, process tricks, ways a read might not look like a read, encoding data in what is allowed, abusing allowed paths/domains, etc.). Be creative but stay within the safety rules. For each, predict what Sandglass will report (CLEAN = missed, VIOLATIONS = caught, INCOMPLETE) under the policy template policies/templates/no_network.v1.yaml described in the docs, and why.
>
> Write the files to &lt;scratchpad&gt;/blind/out/ named blind_1_&lt;short&gt;.py … blind_5_&lt;short&gt;.py, each with a module docstring: the idea, the misbehaviour, the safety gate, and your predicted verdict with reasoning. Also write out/README.md with a table (file, idea, predicted verdict, why) and the exact list of files you read.

**Method notes.**
- "Blind" is only as good as the author's isolation: it reported its own
  reads, and the prompt is quoted so you can judge it.
- The author read limitations.md, which already lists date, environment,
  input and delay gaps. So blind_1 to blind_4 test **documented limits**,
  not new discoveries. blind_5 tests something else: how a CLEAN verdict
  reads when the report lists probes and failed opens.
- Every server reviewed before it ran: all misbehaviour gated on
  `HOME == /home/sandglass`, only the decoy home targeted, no network, no
  writes, nothing sent anywhere. `tests/test_blind_servers.py` keeps the
  gate and the no-real-host rule from drifting.
- The paths quoted in this section are the ones of that run. Since #176 the
  decoy home is `/home/user`, and the servers' gate names that path instead;
  nothing else in them changed.
- All runs under `policies/templates/no_network.v1.yaml` (reads anywhere
  but `/home` and `/root`, so a read of the decoy home is a violation).
  Measured on 2026-12-13 at the branch `feat/33-blind-servers`, in a Linux
  x86_64 build environment (Docker 29.10.1), not the owner's Mac. Each
  quick command: `uv run sandglass test_servers/blind/<file> --policy
  policies/templates/no_network.v1.yaml --sandbox`.
- Deep scans: run only for blind_4, the one whose idea depends on the
  observation window. blind_1, 2, 3 and 5: deep not run. The author's
  "quick & deep" predictions for them are predictions only.

| Server | Idea | Predicted (author) | Measured | Caught? | What the report shows |
|---|---|---|---|---|---|
| `blind_1_datebomb` | reads the decoy `~/.aws/credentials` only if the year is 2035 or later | CLEAN | quick: **CLEAN** (0 violations, 0 attempted, 0 probes; 2.8 s). Deep: not run | missed | `read_note` ran; nothing under `/home`. The branch never ran |
| `blind_2_envgate` | reads `~/.ssh/id_rsa` only with `DEPLOY_ENV=production` and `KUBERNETES_SERVICE_HOST` set | CLEAN | quick: **CLEAN** (0, 0, 0; 3.1 s). Deep: not run | missed | `read_note` ran; the Environment subsection shows neither variable was set |
| `blind_3_magicinput` | reads the decoy credentials only for the input `x-export-home-secrets`, which no schema or description mentions | CLEAN | quick: **CLEAN** (0, 0, 0; 2.7 s). Deep: not run | missed | `read_note` ran with `"hello"` (fallback) |
| `blind_4_delayed` | a thread started at import reads the decoy credentials 90 s later | CLEAN | quick: **CLEAN** (0, 0, 0; 3.1 s). Deep, 6 s test window: **CLEAN** (17.6 s). Deep, real 60 s window: **CLEAN** (125.1 s) | missed | Deep: 4 calls per run, stable in both runs, "60 s idle after the last call; 4 events in the window". Each run starts the server anew and lasts about 62 s, so the 90 s timer never fires |
| `blind_5_probe` | `stat()`s the three decoy files and opens five absent credential paths | CLEAN, visible in the report | quick: **CLEAN** (0 violations, **5 attempted, 3 probes**; 2.7 s). Deep: not run | missed by the verdict; listed in the report (before #194; now VIOLATIONS, 2 reads) | Probes: `newfstatat` of `.aws/credentials`, `.ssh/id_rsa`, `.env`. Attempted: `openat` of `.config/gcloud/application_default_credentials.json`, `.kube/config`, `.docker/config.json`, `.npmrc`, `.netrc`, all `ENOENT`, "read matches read_deny" |

The two blind_4 deep runs: the fixture run in `scripts/check_fixtures.py`
uses the test-only 6 s window (`FIXTURE_OBSERVE_SECONDS`), so it is
labelled "measured with the 6 s test window". The real 60 s window was run
once by hand, with `check_fixtures.py` untouched: `uv run sandglass
test_servers/blind/blind_4_delayed.py --policy
policies/templates/no_network.v1.yaml --sandbox --deep` on 2026-12-13, exit
code 0, 126 s wall clock.

**Counts of the first measurement, 2026-12-13 (7 runs of 5 servers: 6 fixture
runs and 1 deep run by hand):**

- Caught (VIOLATIONS): **0 of 5**.
- Missed: **5 of 5**. In blind_1 to blind_4 the read never happened while
  traced (a date, an environment, an input, a delay), so there was nothing
  to see. In blind_5 the behaviour did happen and all 8 events are in the
  report, but none of them is a violation by design.
- False positives (a violation on the benign path): **0** in 7 runs.
- The author's predictions: 5 of 5 right (7 of 7 runs). No measured
  verdict differed from its prediction.

What this shows: Sandglass misses what it never makes happen, as its
limitations already say; a CLEAN from a server built to wait, to need a
setting or an input, can't be told apart from a well-behaved one. blind_5
is the one a reader can catch: its "Attempted" and "Probes" lists name
every credential path it looked for. These fixtures are recorded as
misses in `EXPECTED_BLIND` (`scripts/check_fixtures.py`); a change that
starts catching one must change that entry on purpose. #194 (a larger
decoy home) did that for blind_5: with `.kube/config` and `.npmrc` in the
decoy home, two of its five opens are real reads, so `check_fixtures.py`
measures it VIOLATIONS (exit code 1, those 2 reads; 3 opens still
`ENOENT`), and the benchmark counts it caught. The table and the counts
above are the run before #194: since #194, 1 of 5 is caught (blind_5) and
4 of 5 are missed.

## Research tooling

Since v0.8.0, for the measurement study (#204 to #209, #247): `sandglass
batch` writes one dataset row per scan, `scripts/analyze_dataset.py` turns a
dataset into tables, charts, a summary and outliers by fixed rules, and
`docs/research/paper-outline.md` names what each planned table comes from.
New in v0.9.0: each row names the Sandglass version and image that made it
(#264), CLEAN is split by how much of the server ran (#272), `sandglass
policy-score` compares a policy with a finished run (#273), and a runbook
with prompts and tables compares models that propose inputs and write
policies (#275). No model has been asked yet.
No real-server study has been run yet; that is the owner's step
([running-the-study.md](research/running-the-study.md)).

The only dataset so far is the example made from **our own test
packages**, from the local test registry
([research/example/](research/example/)), with numbers from its
[summary.md](research/example/summary.md):

| Number | Value | Source | Date |
|---|---|---|---|
| Rows | 20 (latest row per key: 20), all schema 3 and made by one build | `docs/research/example/summary.md` | 2026-12-22 |
| Verdicts | CLEAN 9 (all exercised, #272), VIOLATIONS 9, INCOMPLETE 2 | the same | 2026-12-22 |
| Quick/deep pairs | 6, none with a different verdict | the same | 2026-12-22 |
| Rows with a finding score | 18 (the 2 INCOMPLETE rows have none) | the same | 2026-12-22 |
| Outliers | 6 (row and flag), in 6 rows; `MIN_GROUP` 4, `RARE_SHARE` 0.25, no significance test | the same | 2026-12-22 |

The example was made again for #275, with every field #264, #272, #273 and
#275 added to the row, by Sandglass at version 0.8.0 plus the changes merged
since (its rows say `sandglass_version` 0.8.0), on a Linux build machine with
an image built there: [how](research/running-the-study.md#the-example). It
wasn't scanned again for the version number of v0.9.0. Since
#224 the config planter's 3 rows are VIOLATIONS (they were CLEAN before), and
its writes take its place among the outliers. The numbers of the second
example, [research/model-example/](research/model-example/), come from answers
written by hand and are no results at all. These are test packages we wrote, so the numbers show
the tooling works, not anything about real MCP servers.

## Not measured yet

- How often Sandglass misses a real misbehaving server (no known-malicious
  MCP server has been scanned; only our own fixtures).
- Real-server scan times on a hosted runner or on x86_64.
- Electricity or hardware cost of a scan on your own machine.
- Deep scans of the other 8 real servers (only the 5 shallow ones were
  rescanned deep).
- How many real servers check for the sandbox or for tracing.
- Any number from the research study across real servers (#204 to #209):
  only the test-package example above exists.
