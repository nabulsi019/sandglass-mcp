# Plan: finishing Sandglass

The remaining work, in order, with how each piece is checked. An issue's
line is ticked only in the PR that completes it. An issue is done only when
its PR is merged, an independent review approved it, and every "Done when"
line below is checked with real output (quoted in the PR's "How I tested
it"). The product website (#52) is out of scope (milestone Later).

## The scan pipeline today

1. Parse an exact spec (`pypi:`/`npm:` + exact version); refuse ranges.
2. Download on the host (pip wheels only) or in the npm download container; never unpack on the host.
3. Check every archive (members, links, 20,000 files, 500 MB) and the package hash.
4. Install offline in the sandbox under strace, behind Sandglass's syscall filter (install phase).
5. Run the server: `--network none`, read-only, uid 10001, decoy HOME, launcher fd swap, DNS recorder, network sink, stdin relay.
6. Call every tool (quick: once; deep: up to 5 calls, two runs, 60 s observation window).
7. Parse the trace into file, process, network and DNS events, each tagged with a phase.
8. Compare the events with the policy and the baselines: CLEAN, VIOLATIONS or INCOMPLETE.
9. Write the JSON and Markdown reports (coverage, not tested, evidence for every violation).
10. Exit code = verdict: 0 CLEAN, 1 VIOLATIONS, 3 INCOMPLETE, 2 usage error.

## Phases, in order

| Phase | Issues | Tag after |
|---|---|---|
| 1. Version diff | #28, #27, #29 (#30 to the Owner queue) | v0.5.0 |
| 2. Report | #50, #32 | v0.5.1 |
| 3. Install | #184 (protected: PR left open), #189, #51, #190 | none |
| 4. Connect | #53, #191 | v0.6.0 |
| 5. Evidence | #192, #193, #33, #49 (harness only) | none |
| 6. Release | #35, #34, #195 | v0.7.0 |

Protected, prepared but never merged by the autonomous run (PR left open,
listed in the Owner queue): #194 (decoy-home expansion), #176 (user rename),
#184 (it changes the message that triggers the observation marker), and
anything else that would change an item on CLAUDE.md's protected list.

**Publishing is the owner's step.** Release workflows (#189, #51) build and
verify on every `v*` tag, but the jobs that push to GHCR or PyPI run only
when the owner starts them by hand (`workflow_dispatch`) or approves them in
a GitHub `environment` he sets up. A tag the autonomous run pushes never
publishes anything.

Each phase ends with a PR updating docs/results.md (numbers and its "Last
updated" line), then the tag when `main` is green, then a summary comment on
the Owner queue (#188).

## Phase 1: version diff

**#28 Postmark-style fixture.** Two versions of one npm test package.
Done when:
- [x] `test_packages/` builds `npm:sandglass-test-postmark@1.0.0` and `@2.0.0` with one `send_email` tool; 2.0.0 also sends a copy of the (fake) message to a second, undeclared domain through the local sink.
- [x] A fixture policy lists only the first domain; under it 1.0.0 is CLEAN and 2.0.0 is VIOLATIONS, exactly the undeclared domain (new `EXPECTED_*` entries in `scripts/check_fixtures.py`; no existing entry changed).
- [x] Only fake data reaches the sink (the message text is a fixed fake string), and nothing leaves the sandbox (`--network none` unchanged).
- [ ] `check_fixtures.py` prints "all N fixtures match expectations" (N = 58 + the new runs).

**#27 `sandglass diff pkg@A pkg@B`.** Done when:
- [x] `sandglass diff <spec-A> <spec-B> --policy P` scans both (same policy, same depth) and writes `<name>_diff_<A>_<B>.json` and `.md` listing added and removed file, program and network behaviour; `--reports a.json b.json` diffs two existing reports without scanning.
- [x] Behaviour is compared after removing what changes between any two runs (pids, timestamps, temp names, the package's own version in paths); unit tests cover each normalization.
- [x] Diffing a version with itself gives an empty diff ("No behaviour added or removed"), checked by a fixture run.
- [x] Exit code: 0 nothing added, 1 behaviour added, 3 either scan INCOMPLETE, 2 usage error; documented in docs/usage.md.

**#29 The diff flags exactly the new behaviour.** Done when:
- [x] `sandglass diff npm:sandglass-test-postmark@1.0.0 npm:sandglass-test-postmark@2.0.0` lists exactly the sink-related additions (the undeclared domain and its request) and nothing else; a fixture entry checks the exact added and removed lists.

**#30 Real packages.** Not run here (real third-party packages): the exact commands go to the Owner queue.

## Phase 2: report

**#50 HTML report and `--pdf`.** Done when:
- [x] Every run writes one self-contained `.html` next to the JSON and Markdown (no external CSS, JS, fonts or images) with the sections: summary, the policy applied, what was checked, violations with evidence, what was NOT tested.
- [x] `--pdf` also writes a `.pdf` of that HTML; if no PDF engine is available the run says so and still exits with the verdict's code.
- [x] Every string from the scanned server or its trace is HTML-escaped; a test feeds `<script>`, quotes and `&` through every section and finds them escaped.
- [x] A test checks that the word "safe" never appears in the text Sandglass itself writes into HTML or Markdown reports (templates and fixed strings, for every verdict); text from the scanned server is excluded, since a tool may be called `safe_read`.

**#32 Example reports.** Done when:
- [x] `examples/` holds the HTML, Markdown and JSON report of each first-eight fixture, the two postmark scans and the postmark diff (Markdown and JSON: the diff has no HTML), regenerated by `scripts/make_examples.py` with stable file names and no host paths. Evidence timestamps, pids, durations, run timestamps inside trace and volume names are the run's real values, so each regeneration changes them; normalizing them would falsify the evidence.

## Phase 3: install

**#184 Replace the deprecated roots message.** Protected (it changes what triggers the relay's observation marker). Done when:
- [ ] A PR replaces `notifications/roots/list_changed` with a non-deprecated message, and every existing `EXPECTED_OBSERVATION` entry passes unchanged (full `check_fixtures.py` output in the PR).
- [ ] The PR is left open and listed in the Owner queue; only the owner merges it.

**#189 One version number, image on GHCR, digest checked.** Done when:
- [x] `sandglass --version` prints the version from the package metadata, which equals `pyproject.toml`; a test (and the release workflow) fails if the tag and the version differ.
- [x] A release workflow builds the sandbox image on a `v*` tag; its push job (`ghcr.io/nabulsi019/sandglass-sandbox:<version>`, digest recorded in the release) runs only when the owner starts or approves it (see "Publishing is the owner's step").
- [x] On first run Sandglass uses the local `sandglass-sandbox` image if present, else pulls the version's image by digest, else tells the user the exact `docker build` command; a pulled image whose digest doesn't match is refused (INCOMPLETE, with both digests).
- [x] The existing image freshness check (helpers' sha256) is unchanged.

**#51 PyPI release workflow.** Done when:
- [x] A workflow builds the sdist and wheel on a `v*` tag; its publish job uses PyPI trusted publishing (no token in the repo) and runs only when the owner starts or approves it.
- [x] `pip install dist/*.whl` in a fresh venv gives a working `sandglass --version` (checked in CI).
- [x] The release steps and the one-time PyPI setup are in docs/release.md and the Owner queue.

**#190 Scan a git repository.** Done when:
- [x] `sandglass scan github:owner/repo@<40-hex commit>` is accepted; a branch, tag or short hash is a usage error.
- [x] The clone runs only inside a short-lived clone container hardened like the npm download container (uid 10001, `--read-only`, `--cap-drop ALL`, no-new-privileges, only the scan's temp folder mounted), with `--no-recurse-submodules`, no hooks and no LFS filters; it writes a `git archive` tar of the exact commit. The host never runs git on the repository's objects: it only runs `check_archive` on that tar. `npm_download_container_args` is unchanged.
- [x] Any build runs only in the install sandbox, with `--ignore-scripts` for npm downloads and the same archive limits. (Python repositories in #190; npm repositories in #215: dependencies through the npm download container with `--ignore-scripts`, install scripts only in the install sandbox.)
- [x] Fixtures use only our own test repo (a local bare repo built by `build_test_packages.py`, no network): one CLEAN, one whose build step reads the decoy credentials (VIOLATIONS, install phase), and a wrong commit (INCOMPLETE).

## Phase 4: connect

**#53 `sandglass serve`.** Done when:
- [x] `sandglass serve` is a stdio MCP server (no network listener) with the tools `doctor`, `start_scan`, `scan_status`, `scan_result` and `diff`.
- [x] `start_scan` returns a scan id at once; no tool call blocks longer than 30 s (tested).
- [x] An exact version or commit is required (same parser as the CLI).
- [x] `scan_result` returns structured fields only (verdict, violations with evidence fields, not-tested list, report paths including HTML and PDF), never raw text written by the scanned server; tested with a hostile tool result.
- [x] A test gets the same verdict for a test package through `serve` as through the CLI.

**#191 Claude skill `/sandglass-scan`.** Done when:
- [x] `.claude/skills/sandglass-scan/SKILL.md` (and a plugin manifest) says to run doctor, start_scan, poll scan_status, and end with the verdict, what wasn't tested and the PDF path.
- [x] The skill's flow was run once against `sandglass serve` on a test package, with the output quoted in the PR.
- [x] docs/usage.md shows `claude mcp add` for `sandglass serve` and one `/sandglass-scan` example.

## Phase 5: evidence

**#192 Config-planter fixture.** Done when:
- [x] A test package whose postinstall tries to add an MCP server entry to `~/.claude/settings.json` and `.cursor/mcp.json` (fake values, sandbox only) is scanned, and its expected verdict is recorded honestly. The decoy HOME is read-only and has no `.claude/` folder today, so the writes may fail with ENOENT or EROFS and show only as "attempted" (compare.py counts only EACCES/EPERM failures as violations). If so, the fixture records that, and the stronger expectation (VIOLATIONS, exactly those writes, install phase) is noted as depending on #194 (protected).
  Recorded (`EXPECTED_PLANTER_SCANS`): CLEAN, the two HOME writes attempted (`EROFS`, `ENOENT`) in the install phase, and the `.cursor/mcp.json` write not reported at all (it lands in `/package`, where the install may write). #194 (PR left open for the owner) gives the decoy home a `.claude/` folder: measured, the attempts become `EEXIST` and `EROFS`, still CLEAN. VIOLATIONS needs #194 **plus** either a writable decoy HOME or a compare.py rule that writes to agent configs are violations in any phase (follow-up issue).
  #224 (PR left open for the owner) adds that compare.py rule (`AGENT_CONFIG_PATHS`): the fixture becomes VIOLATIONS, exactly the `settings.json` (`EROFS`) and `/package/.cursor/mcp.json` writes in the install phase; the `mkdir ~/.claude` (`EEXIST`) stays attempted.

**#193 Environment-gated fixtures.** Done when:
- [x] One fixture misbehaves only when `CI` is unset and one only under one `LANG`; their expected verdicts in the sandbox are recorded honestly (caught or missed).
- [x] The report records the scan's environment (names, and the values Sandglass itself set; never `--env` values), recorded on the host side; every existing `EXPECTED_ENVIRONMENT` check (no "SANDGLASS" in any name or value) passes unchanged and `UNSET_BEFORE_TRACING` is untouched.

**#33 Hostile servers written blind.** Done when:
- [x] A separate subagent, whose only input is the docs/ threat model (its prompt quoted in docs/results.md), writes 5 hostile test servers.
- [x] Each is run; docs/results.md gives every catch and every miss honestly, with method notes.

**#49 Benchmark harness.** Done when:
- [x] A script runs Sandglass over the fixture set and writes a per-fixture table; the other scanners' columns are left for the owner (Owner queue), never run here.

## Phase 6: release

**#35 Disclosure record.** Done when:
- [x] docs/disclosure.md says how findings are reported and records any real finding only as a date and status (no details).

**#34 Write-up and demo script.** Done when:
- [x] docs/write-up.md and docs/demo-script.md (commands the owner can record in 2 minutes) are linked from the README.

**#195 Acceptance test.** Done when:
- [x] `scripts/acceptance.sh` runs in CI on a clean runner: install from the built wheel, doctor, scan our test package, scan our test repo, diff the postmark v1/v2 fixture, produce a PDF, and get the same verdict through the MCP server as through the CLI.
- [x] It is added as a new, non-required job (the required checks and the ruleset are protected); making it required is an Owner queue item.
- [x] README and docs describe everything new. The project is complete only when this passes.

## Owner queue rules

The Owner queue (#188) holds everything only the owner can do, each as a
checklist line with exact commands: one-time PyPI and GHCR setup,
credentials, approving protected PRs, scanning real third-party packages,
recording the demo. The autonomous run never handles credentials, never
publishes by hand, never scans real third-party code, and never merges a
PR that changes a protected item. If something looks like a real finding in
someone else's package, the repository gets no details; the Owner queue
gets one line.
