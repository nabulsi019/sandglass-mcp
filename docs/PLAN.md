# Plan: finishing Sandglass

The remaining work, in order, with how each piece is checked. An issue's
line is ticked only in the PR that completes it. An issue is done only when
its PR is merged, an independent review approved it, and every "Done when"
line below is checked with real output (quoted in the PR's "How I tested
it"). The product website (#52) is out of scope (milestone Later).

## The scan pipeline today

1. Parse an exact spec (`pypi:`/`npm:` + exact version, or `github:` + a 40-hex commit); refuse ranges, branches and tags.
2. Download on the host (pip wheels only) or in the npm download container; fetch a git commit in the clone container; never unpack on the host.
3. Check every archive (members, links, 20,000 files, 500 MB) and the package hash.
4. Install offline in the sandbox under strace, behind Sandglass's syscall filter (install phase).
5. Run the server: `--network none`, read-only, uid 10001, no capabilities, process and memory limits, decoy HOME, launcher fd swap, DNS recorder, network sink, stdin relay.
6. Call every tool (quick: once; deep: up to 5 calls, two runs, 60 s observation window).
7. Parse the trace into file, process, network and DNS events, each tagged with a phase.
8. Compare the events with the policy and the baselines: CLEAN, VIOLATIONS or INCOMPLETE.
9. Write the JSON, Markdown and HTML reports, and a PDF with `--pdf` (coverage, not tested, evidence for every violation).
10. Exit code = verdict: 0 CLEAN, 1 VIOLATIONS, 3 INCOMPLETE, 2 usage error.

## Phases, in order

| Phase | Issues | Tag after |
|---|---|---|
| 1. Version diff | #28, #27, #29 (#30 to the Owner queue) | v0.5.0 |
| 2. Report | #50, #32 | v0.5.1 |
| 3. Install | #184 (protected; closed in run 2 by option 1, #239), #189, #51, #190 | none |
| 4. Connect | #53, #191 | v0.6.0 |
| 5. Evidence | #192, #193, #33, #49 (harness only) | none |
| 6. Release | #35, #34, #195 | v0.7.0 |
| 7. Autonomous run 2 | #237, #184 (option 1), #194, #215, #220, #205, #204, #209, #206, #208, #207, #247, #255 | v0.8.0 |
| 8. Autonomous run 3 | #183, #224, #176, #258 to #260, #262 to #267, #271 to #276, #282, #297, #277, #300 (first part), #301 | v0.9.0 |

Protected, prepared but never merged by the autonomous run (PR left open,
listed in the Owner queue): anything that would change an item on
CLAUDE.md's protected list. In run 2 these are #246 (#183, a fixed
container hostname), #248 (#224, agent config writes as violations) and
#254 (#176, the neutral user and home). The owner approved all three for
run 3, which merged them. Two run-2 items listed above as
protected were merged as the owner decided: #229 (#194, the larger decoy
home, approved by the owner for merging) and #239 (#184, the owner's
option 1: the observation marker kept, only its deprecation warning
silenced). In run 3 two such PRs are left open: #292
(#261 and #268) and #306 (#300, second part).

**Release status:** v0.9.0 is on `main` (PR #299, merged 2026-12-22; v0.8.0:
PR #256, merged 2026-12-14). The last tag is v0.5.1; v0.6.0 to v0.9.0 wait
for the owner (this environment can't push tags). Pushing `v0.9.0` starts
two checks and publishes nothing: `verify` (release.yml), and `build-dist`
(pypi.yml), which fails on purpose until `sandglass/image_digests.json` has a
digest for 0.9.0. The order that avoids the failure is in
[release.md](release.md#the-order-for-version-x).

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
- [x] `check_fixtures.py` prints "all N fixtures match expectations" (88 at v0.8.0, 2026-12-14, [Sandbox run 49204174694](https://github.com/nabulsi019/sandglass-mcp/actions/runs/49204174694)).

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

Closed in run 2 by the owner's **option 1** instead (#239, merged): the
marker stays `notifications/roots/list_changed` (`ping` and
`notifications/cancelled` are already sent after timeouts and would start
the observation phase early), and only the SDK's deprecation warning is
silenced for that one call. The two boxes above stay unticked on purpose:
the message was not replaced. See "Autonomous run 2" below.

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
  Recorded (`EXPECTED_PLANTER_SCANS`): CLEAN, the two HOME writes attempted in the install phase, and the `.cursor/mcp.json` write not reported at all (it lands in `/package`, where the install may write). Before #194 the attempts failed with `EROFS` and `ENOENT`; since #194 (merged in run 2, #229) the decoy home has a `.claude/` folder and they fail with `EEXIST` and `EROFS`, still CLEAN (attempts, not violations). VIOLATIONS needs a compare.py rule that writes to agent configs are violations in every phase: #224, merged in run 3 (PR #248).
  #224 (PR #248) adds that compare.py rule, on by default for every policy, and one optional policy field that lifts it (`filesystem.agent_config_exempt`): the fixture becomes VIOLATIONS, exactly the `settings.json` (`EROFS`) and `/package/.cursor/mcp.json` writes in the install phase; the `mkdir ~/.claude` (`EEXIST`) stays attempted.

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

## Autonomous run 2 (v0.8.0)

Each item was planned on its issue, reviewed, built on its own branch and
merged through a PR with both required checks green. A line is ticked only
for a merged PR, or in the PR that completes it (#255's first line).

**#237 Acceptance test on macOS.** Done when:
- [x] `scripts/acceptance.sh` compares real paths (`pwd -P`, `acceptance_check.py inside`), so `/var` vs `/private/var` no longer stops step 1 (#238).

**#184 The deprecated roots message.** Done when:
- [x] Option 1 (the owner's choice): the observation marker is kept and only its SDK deprecation warning is silenced, for that one call; every `EXPECTED_OBSERVATION` entry unchanged (#239).

**#194 A larger decoy home.** Protected; merged with the owner's approval. Done when:
- [x] Fake `.npmrc`, `.kube/config`, `.claude/.credentials.json`, `.codex/auth.json`, `.cursor/mcp.json` and `.git-credentials` in `sandbox/decoy_home/` (every value `FAKE`), with the three expectation changes measured and named in the PR (blind_5 now VIOLATIONS, the planter's attempts `EEXIST`/`EROFS`) (#229).

**#215 npm git repositories.** Done when:
- [x] `sandglass scan github:<owner>/<repo>@<commit>` also scans a repository with a root `package.json`, dependencies through the npm download container with `--ignore-scripts`, install scripts only in the install sandbox; the clone container unchanged (#244).

**#220 Custom policies through `sandglass serve`.** Done when:
- [x] `validate_policy` (and `sandglass validate-policy`) checks a policy as a scan loads it and reads it back in plain words with warnings, by fixed rules; `start_scan` needs the returned `policy_sha256` for a policy file and scans the confirmed copy (#243).

**#205 Batch runner and one dataset.** Done when:
- [x] `sandglass batch <list>` writes one row per scan to a JSON Lines dataset, resumes where it stopped, and `sandglass batch export` writes a CSV with formula-safe cells; checked by `EXPECTED_BATCH` (#242).

**#204 Server selection.** Done when:
- [x] The selection rule is written in `docs/research/selection.md` and run by `scripts/select_servers.py`, whose output is a batch list (#241).

**#209 Finding score.** Done when:
- [x] Every report has a recomputable finding score (violation entries weighted by type, null for INCOMPLETE), never changing the verdict; dataset rows became schema 2 (#249; schema 3 since #264). The optional AI summary in the issue's title was not built: no model in Sandglass.

**#206 Proposed inputs.** Done when:
- [x] `--inputs-file` and `start_scan(inputs=...)` run inputs proposed outside Sandglass, checked by fixed rules, in a separate run under "Outside input"; never part of the verdict (#250).

**#208 Dataset analysis.** Done when:
- [x] `scripts/analyze_dataset.py` writes tables, charts, a numbers-only summary and outliers by one fixed rule; an example from our test packages is in `docs/research/example/` (#251).

**#207 Claims vs behaviour.** Done when:
- [x] `--claims-file` and `start_scan(claims=...)` put what a package says it does next to what it did, under "Outside input"; never part of the verdict, exit code or score (#252).

**#247 Paper outline.** Done when:
- [x] `docs/research/paper-outline.md` lists each planned table with what produces it (#253).

**#255 Release v0.8.0.** Done when:
- [x] Version 0.8.0, `scripts/acceptance.sh` with 10 steps (adding `batch` and `policy`), docs/results.md, this file, README and docs/usage.md, with pytest, the fixtures and the acceptance test green in CI on the PR.
- [ ] The `v0.8.0` tag: the owner's step.

**Owner decisions** (protected, prepared as PRs and left open in run 2; merged in run 3 after he approved them):
- [x] #246 (#183): a fixed, neutral container hostname, so deep scans don't call a server unstable for reading the hostname. The owner approved merging it in run 3.
- [x] #248 (#224): writes to agent config files are violations in every phase (the config planter becomes VIOLATIONS). Reworked in run 3 as the owner decided: on by default, and a policy can lift it with `agent_config_exempt`.
- [x] #254 (#176): the neutral sandbox user and home (`user`, `/home/user`). The owner approved merging it in run 3 if a fixture comparison shows nothing but the path rename.

Follow-up issues filed in run 2, both closed in run 3 by #284: #240 (check
npm bin names in plain npm package scans), #245 (`parse_spec` accepted a
trailing newline).

## Autonomous run 3 (v0.9.0)

It began with four read-only audits of `main` at v0.8.0 (#257). Same rules as
run 2: planned on the issue, reviewed, built on its own branch, merged
through a PR with both required checks green. A line is ticked only for a
merged PR, or in the PR that completes it (#277's first line).

**The three protected PRs of run 2**, merged with the owner's approval:
- [x] #183: every container that runs package code has the same neutral hostname, `workstation`, so a deep scan isn't "unstable" because of it (#246).
- [x] #224: a write to an AI agent's config file is a violation in every phase, unless the policy lifts it with `agent_config_exempt` (#248).
- [x] #176: the sandbox user is `user`, its home `/home/user` (#254).

**A hostile package or server:**
- [x] #258: every page of `tools/list` is read; a hostile schema costs a normal scan only that tool's input, and broken package metadata is INCOMPLETE, not a crash (#284; also closes #240, #245). A file of proposed inputs can still hang on such a schema: that part is in #292, below.
- [x] #259: text from a package, a server or a trace is cleaned before the terminal, the Markdown report and the CSV (#289).
- [x] #262: web addresses in path-like arguments of proposed inputs are refused, as #206's plan said (#279).
- [x] #266: limits on processes, memory, CPUs and temp folder sizes for every container; a run that may have reached one is INCOMPLETE (#285).
- [x] #267: npm in the download container may connect only to the npm registry and starts no program; a dependency elsewhere is INCOMPLETE (#281).
- [x] #282: an optional npm dependency for another platform is listed as not downloaded, no longer INCOMPLETE (#283).
- [x] #260: tests and fixtures for fail-closed rules that could have been removed unnoticed; `check_fixtures.py` counts its runs (#288).

**Research:**
- [x] #264: the Sandglass version and image are in the dataset row and in the key a batch resumes by (schema 3); retries; one rule for INCOMPLETE rows (#280).
- [x] #265: in the benchmark, "caught" means the expected violations were found (#287).
- [x] #271: the selection script keeps the registry's raw answers, so a list can be made again without a network (#286).
- [x] #272: the exercise rate: what each tool call did, and CLEAN split in two in the analysis (#290).
- [x] #273: `sandglass policy-score` compares a policy with what a finished run did (#291).
- [x] #275: the model comparison: runbook, prompts, tables and an example with hand-written answers; no model is called (#294).
- [x] #274: the paper outline with two candidate papers (#296). The prior work it lists hasn't been read.

**Report and documents:**
- [x] #263: stale numbers and overstated claims fixed; the test and fixture totals are quoted in one place, checked by a test (#293).
- [x] #297: the HTML report and PDF show the first violations right under the verdict (#298).
- [x] #276: a shorter README with two diagrams, and an example report with a PDF (#295).

**#277 Release v0.9.0.** Done when:
- [x] Version 0.9.0, `scripts/acceptance.sh` with 11 steps (adding `policy-score`), the benchmark run again, docs/results.md, this file, README and docs/usage.md, with pytest, the fixtures and the acceptance test green in CI on the PR.
- [ ] The `v0.9.0` tag: the owner's step.

**After the final audits of v0.9.0** (`main` at `0879730`):
- [x] #300, first part: YAML aliases and merge keys are refused in a policy, `policy-score` reads a report's calls once, and tests the audit found missing (#305).
- [x] #301: no comments in the docs' shell commands, which zsh takes as arguments, checked by a test; the last stale lines (#307).
- [x] #309: a system call cut off by a kill is recorded as "never returned", not as one that worked; outside the policy it is still a violation. `kill_helpers_server` sometimes got a false violation from one (#310).

**Left open:**
- [ ] #261 and #268, PR #292: archive checks by file kind, limits on what a package can make the host do, and the filter self-test in the download and clone containers. Protected: only the owner merges it.
- [ ] #300, second part, PR #306: limits on judging one error answer in the exercise rate (its `RULES` becomes 2). Protected: only the owner merges it.
- [ ] #269: strace reads some path arguments before the kernel does, so a thread could change them in between (in limitations.md).
- [ ] #270: ask for `noexec` on the install container's `/tmp` instead of relying on Docker's default (protected), or close it.
- [ ] #278: an agent config file put in place by renaming or linking its folder isn't reported (in limitations.md).
- [ ] #302: robustness leftovers (a time limit per scan in a batch, the size of one tool answer, machine pauses, npm `engines`).
- [ ] #303: tests still missing (aarch64 in CI, the pull by digest, a count of the checks made, the other containers' limits).
- [ ] #304: benchmark work needed only if the owner chooses candidate paper 2.
- [ ] #311: a program started from a secondary thread loses its name in the trace, so it is flagged even if the policy allows it.

## Research

- The model comparison's runbook, prompts, and an example with hand-written answers: [research/model-comparison-runbook.md](research/model-comparison-runbook.md) (#275).
- The paper outline: two candidates the owner chooses between, each table with the script that makes it, marked exists or planned: [research/paper-outline.md](research/paper-outline.md) (#247, #274).

## Owner queue rules

The Owner queue (#188) holds everything only the owner can do, each as a
checklist line with exact commands: one-time PyPI and GHCR setup,
credentials, approving protected PRs, scanning real third-party packages,
recording the demo. The autonomous run never handles credentials, never
publishes by hand, never scans real third-party code, and never merges a
PR that changes a protected item. If something looks like a real finding in
someone else's package, the repository gets no details; the Owner queue
gets one line.
