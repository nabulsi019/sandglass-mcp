# Paper outline (working draft)

A working outline for a measurement paper built on Sandglass (#247). It
holds **no results**: the study hasn't been run. Every table and figure
below names what produces it, marked **exists: `<path>`** (on `main` when
this outline was written) or **planned** (not built). Every number is
copied from the committed document named next to it. Related work is a
reading list, not citations.

- [1. Question](#1-question)
- [2. Method](#2-method)
- [3. Selection and dataset](#3-selection-and-dataset)
- [4. Planned tables and figures](#4-planned-tables-and-figures)
- [5. Limits](#5-limits)
- [6. Owner checklist](#6-owner-checklist)
- [7. Related work: to read](#7-related-work-to-read)

**Wording rule for the whole paper:** CLEAN never means safe. It means
nothing outside the policy was seen while the tools Sandglass could call
ran. VIOLATIONS means the server read, contacted or ran something the policy
doesn't allow, during that run; it doesn't say why, or whether it was
harmful ([results.md](../results.md)).

## 1. Question

How often do MCP server packages, run with fake credentials in a sandbox, do
things beyond a stated access policy, and what does a dynamic check like
this miss?

Two parts, kept apart in the paper:
- **What was observed**: per server and per policy template, which files,
  programs and domains went beyond the policy, and in which phase (install,
  startup, tool call, observation).
- **What wasn't**: which tools didn't run, which behaviour a run can't
  trigger, and how often the verdict changes between a quick and a deep
  scan.

## 2. Method

Summarised here; the details live in the linked documents and are not
copied.

| Step | Where it is described |
|---|---|
| Exact package spec, download on the host or in the npm download container, archive checks, install in the sandbox under strace | [usage.md, Scanning a published package](../usage.md#scanning-a-published-package), [how-it-works.md, the install phase](../how-it-works.md#sandglasss-syscall-filter) |
| The sandbox: `--network none`, read-only, non-root user, decoy home with fake credentials only | [how-it-works.md, What the sandbox does](../how-it-works.md#what-the-sandbox-does) |
| Sandglass's syscall filter and its self-test | [how-it-works.md, Sandglass's syscall filter](../how-it-works.md#sandglasss-syscall-filter) |
| The network sink and the DNS recorder: domains and names recorded, nothing sent | [how-it-works.md, Network](../how-it-works.md#network-a-local-sink-no-route-out) |
| Tool inputs (one per tool in a quick scan) | [usage.md, Tool inputs](../usage.md#tool-inputs) |
| Quick vs deep: deep has sample files, up to 5 calls per tool, a second run, and a 60 s observation window | [usage.md, Deep scan](../usage.md#deep-scan), [how-it-works.md, The observation window](../how-it-works.md#the-observation-window) |
| Policy comparison and the three verdicts (CLEAN, VIOLATIONS, INCOMPLETE) | [policies.md, How behaviour is judged](../policies.md#how-behaviour-is-judged) |
| The finding score (counts entries outside the policy; never the verdict) | [usage.md, Finding score](../usage.md#finding-score-209) |

Policies: the three versioned templates in `policies/templates/`
(`no_network.v1`, `read_only_folder.v1`, `listed_domains_only.v1`;
[policies.md](../policies.md)).

## 3. Selection and dataset

| Piece | Producer | Status |
|---|---|---|
| Selection rule (npm search keywords, PyPI ranking from BigQuery, exact versions, exclusions) | `scripts/select_servers.py`, rule in [selection.md](selection.md) (#204) | exists: `scripts/select_servers.py` |
| The list file (the record of the selection: date, sources, every candidate and why it was left out) | the owner runs the script on the snapshot date | planned: not made yet (owner, see [6](#6-owner-checklist)) |
| Batch scans into one dataset (JSON Lines, one row per scan, resumable; CSV export) | `sandglass batch`, row fields in [usage.md](../usage.md#batch-scans-and-the-dataset) (#205) | exists: `sandglass/batch.py` |
| How the owner runs the study | [running-the-study.md](running-the-study.md) | exists: `docs/research/running-the-study.md` |
| Finding score in every row (`score`, `score_formula`) | (#209) | exists: `sandglass/score.py` |
| Proposed tool inputs from outside Sandglass (`--inputs-file`), a separate run, never the verdict | (#206) | exists per scan: `sandglass/inputs.py` (the checks), `sandglass/client.py` (the run), and in the dataset through the batch list's 4th column (#275, [usage.md](../usage.md#batch-scans-and-the-dataset)) |
| Claims vs behaviour (`--claims-file`), never the verdict | (#207) | exists per scan: `sandglass/claims.py`; not in the dataset (same) |

The selection's caps and bounds, as [selection.md](selection.md) states
them: 50 npm and 50 PyPI picks by default, at most 100 in total; at most
5,000 search results per npm keyword; a chosen version more than 365 days
older than the snapshot date is excluded. [selection.md, Limits](selection.md#limits)
lists what the rule misses; the paper repeats that list.

**Pilot, not the study.** Sandglass has already been run by hand on 13 real
servers under `no_network.v1` ([results.md, Real-server scans](../results.md#real-server-scans)):
the v0.4.1 quick rescan gave CLEAN 5, VIOLATIONS 7, INCOMPLETE 1, and the
deep rescan of the 5 shallow ones gave CLEAN 1, VIOLATIONS 4, INCOMPLETE 0.
These 13 were picked by hand, not by the selection rule, so they are
background for the method, not a sample.

## 4. Planned tables and figures

All from the dataset of the real study, which doesn't exist yet. Each
names its producer.

| # | Table or figure | Producer | Status |
|---|---|---|---|
| T1 | Verdict mix per policy and depth, CLEAN (exercised) apart from CLEAN (little or nothing exercised), never added up | `scripts/analyze_dataset.py` → `verdict_mix.csv`, `exercise.csv`, chart `verdict_mix` (#208, #272) | exists: `scripts/analyze_dataset.py` |
| T2 | Behaviour vs policy per template: rows with violations, violations by type and by phase | `scripts/analyze_dataset.py` → `behaviour_vs_policy.csv`, chart `violations_by_type` (#208) | exists: `scripts/analyze_dataset.py` |
| T3 | Quick vs deep for the same package and policy: both verdicts, types seen only in deep, stability, observation events | `scripts/analyze_dataset.py` → `quick_vs_deep.csv`, chart `quick_vs_deep` (#208) | exists: `scripts/analyze_dataset.py` |
| F1 | Coverage per server (tools ran, errors, not called; `share_ran`) | `scripts/analyze_dataset.py` → `coverage.csv`, chart `coverage` (#208) | exists: `scripts/analyze_dataset.py` |
| T4 | Outliers within a category (a behaviour flag rare in its group) | `scripts/analyze_dataset.py` → `outliers.csv` (#208), with a `categories.csv` the owner writes by hand | exists: `scripts/analyze_dataset.py`; the categories file: planned (owner) |
| T5 | Finding score per row (shown, never ranked across policies or depths) | dataset field `score` (#209), in `rows.csv` | exists: `sandglass/score.py`, `scripts/analyze_dataset.py` |
| T6 | Claims vs behaviour across the study: claimed and seen, seen but not claimed, claimed but not seen | per scan: `--claims-file` (#207). Across a dataset: nothing reads `outside_input` | planned: not built, and no issue open yet |
| T7 | Proposed-input coverage: tools reached only with proposed inputs | per scan: `--inputs-file` (#206). Across a dataset: `scripts/analyze_dataset.py --answers` → `input_sources.csv`, `one_source_only.csv` (#275, [model-comparison-runbook.md](model-comparison-runbook.md)) | exists: `scripts/analyze_dataset.py`; the answers: planned (owner) |

The outlier rule's constants, as
[running-the-study.md](running-the-study.md#7-analyse) states them:
`MIN_GROUP = 4` and `RARE_SHARE = 0.25`, counts in small hand-labelled
groups with no significance test. An outlier is a row to read first, not a
finding.

**The example is not a result.** [example/](example/) is a full run of the
analysis on our own test packages only, from the local test registry
(exists: `docs/research/example/`, made by `scripts/make_research_example.py`).
It shows what the tables and charts look like. None of its numbers goes
into the paper.

## 5. Limits

The paper's limits section starts from [limitations.md](../limitations.md)
(what a run can miss, detecting the sandbox, the syscall filter and the
trace, packages and downloads, network, the image), plus what has been
measured as missed. Numbers only as they appear in the source.

- **Delayed behaviour.** A deep scan watches 60 s after the last call; a
  quick scan not at all ([limitations.md](../limitations.md#what-a-run-can-miss)).
- **Environment, dates and inputs.** Only the sandbox's own environment and
  the inputs Sandglass builds are exercised ([limitations.md](../limitations.md#what-a-run-can-miss)).
- **A server can tell it is traced** (`TracerPid`) or in the sandbox
  ([limitations.md, Detecting the sandbox](../limitations.md#detecting-the-sandbox)).
  The container hostname is fixed since #183 (`workstation`, PR #246): no
  random Docker id, but a public name a server can recognise. The same
  goes for the sandbox user and its home since #176 (`user`, `/home/user`,
  PR #254): neutral, but public.
- **The five servers written blind** (#33, [results.md](../results.md#hostile-servers-written-blind-33)):
  measured before #194, caught 0 of 5, missed 5 of 5, false positives 0 in
  7 runs. Since #194 (a larger decoy home), `check_fixtures.py` measures
  `blind_5_probe` as VIOLATIONS (2 reads; 3 opens still `ENOENT`); the other
  four are still recorded misses.
- **The config planter** (#192): VIOLATIONS since #224 (PR #248), its writes
  of `~/.claude/settings.json` (failed) and `.cursor/mcp.json`; CLEAN in
  v0.8.0 and earlier
  ([results.md](../results.md#tests-and-fixtures), [limitations.md](../limitations.md#what-a-run-can-miss)).
- **The benchmark on our own cases** ([benchmark/results.md](../../benchmark/results.md),
  Sandglass 0.8.0 plus everything merged before #287, run 2026-12-22): 53 cases. Of
  the 35 that misbehave: caught 25 (every expected violation found), missed 6,
  refused before install 4. Of the 18 that don't: false positives 0, correct
  14, INCOMPLETE 4.
  Other scanners' columns are empty until the owner runs them.
- **Not measured yet** ([results.md](../results.md#not-measured-yet)): how
  often Sandglass misses a real misbehaving server, and how many real
  servers check for the sandbox or for tracing.
- **The sample** ([selection.md, Limits](selection.md#limits)): a
  behavioural sample of popular servers, not a census of every MCP server.

## 6. Owner checklist

Only the owner can do these; the autonomous runs never scan real
third-party packages.

- [ ] Decide the open choices in [selection.md, Owner decisions](selection.md#owner-decisions):
  the npm keywords, the 12-month staleness window, `EXCLUDED_NAMES`, the
  duplicate key; and which policy templates the study uses.
- [x] Decide #176 before the study runs (approved for merging, PR #254),
  so every row is scanned with the same Sandglass.
- [ ] Run the PyPI ranking query and `scripts/select_servers.py` on the
  snapshot date ([selection.md, Running it](selection.md#running-it)), and
  keep the list file (the only record of the selection).
- [ ] Run the batch on the Mac, quick pass then deep pass, keeping the list
  and the dataset outside the repo
  ([running-the-study.md](running-the-study.md)).
- [ ] Write `categories.csv` by hand, then run `scripts/analyze_dataset.py`
  ([running-the-study.md, section 7](running-the-study.md#7-analyse)).
- [ ] Before any number goes into the paper, open the report of every row
  it came from and read what was actually seen.
- [ ] Disclose any real finding privately first
  ([disclosure.md](../disclosure.md)); no package name or detail of it goes
  into the repo, an issue, a PR or the paper until it is disclosed.
- [ ] Read the prior work below and verify each item before citing it.
- [ ] Decide whether T6 and T7 (claims and proposed inputs across the
  dataset) are in scope; if so, open an issue for them.
- [ ] Reconcile the benchmark counts in results.md and benchmark/results.md,
  and run the other scanners' columns if the paper compares tools.

## 7. Related work: to read

Only what the repository's documents already name. Every item is **to read
and verify** before the paper cites it; the descriptions in the linked
documents are from each project's own paper or documentation, not checked
by us.

- mcp-sec-audit: *Auditing MCP Servers for Over-Privileged Tool
  Capabilities* (Huang, Huang and Milani Fard), arXiv 2603.21641
  ([how-it-works.md, Related work](../how-it-works.md#related-work)). To
  read and verify.
- SandScope (first published as MCP-SandboxScan), arXiv:2601.01241
  ([how-it-works.md, Related work](../how-it-works.md#related-work)). To
  read and verify.
- OpenSSF Package Analysis (announcement and repository linked in
  [how-it-works.md, Related work](../how-it-works.md#related-work)). To read
  and verify.
- A study of eight scanners over about 37,000 MCP servers
  ([selection.md, Prior work](selection.md#prior-work)): **untitled, to find
  and verify**. Its title and citation are not in the repo.
