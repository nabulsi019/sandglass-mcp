# Paper outline: two candidates (working draft)

Two papers that could be built on Sandglass (#247, #274). **The owner
chooses between them; this page doesn't.** It holds **no results**: neither
study has been run. Every table names the script that makes it, marked
**exists** (the script is built, the data isn't there yet) or **planned**
(not built). Every number is copied from the committed document linked next
to it.

- [1. Candidate 1: models propose, Sandglass is the referee](#1-candidate-1-models-propose-sandglass-is-the-referee)
- [2. Candidate 2: evasion and tracer resilience](#2-candidate-2-evasion-and-tracer-resilience)
- [3. What both share](#3-what-both-share)
- [4. Claims not to make](#4-claims-not-to-make)
- [5. Prior work: to read and verify](#5-prior-work-to-read-and-verify)
- [6. Owner checklist](#6-owner-checklist)

| | Candidate 1 | Candidate 2 |
|---|---|---|
| Runs on | real servers, picked by [selection.md](selection.md)'s rule | our own test servers and packages only |
| Needs from the owner | model answers with his own API keys, and the scans | other scanners' results, in a throwaway VM |
| Still to build | nothing planned | a class per case, and the deep cases (no issue open yet) |
| Weakest point | "fits" means one recorded run | we wrote most of the cases |

**Wording rule for either paper:** CLEAN never means safe. It means nothing
outside the policy was seen while the tools Sandglass could call ran.
VIOLATIONS means the server read, contacted or ran something the policy
doesn't allow, during that run; it doesn't say why, or whether it was
harmful ([results.md](../results.md)).

## 1. Candidate 1: models propose, Sandglass is the referee

### Question

1. Do tool inputs proposed by a model make more of a server's tools run than
   inputs built by fixed rules?
2. How well does a policy that a model writes from the README and the tool
   list alone fit what the server then does?

### Method

The steps and commands are in
[model-comparison-runbook.md](model-comparison-runbook.md) (#275). In short:

- **No model decides anything.** The owner asks the models outside Sandglass.
  Sandglass checks each answer by fixed rules, runs the server and counts. A
  scan's verdict comes from its normal run alone.
- **Same prompt for every model:** the tool list (names, descriptions and
  input schemas, as the server sent them) and the README. Three runs per
  model, no repair and no second try.
- **Inputs, three kinds of source:** the fallback (`--inputs minimal`),
  schema-based (`--inputs schema`) and model-proposed (one input per tool).
  Sandglass's default, `--inputs described`, also reads the examples in the
  tools' descriptions, so it is a fourth row of its own
  ([usage.md, Tool inputs](../usage.md#tool-inputs)).
- **Policies:** each accepted policy, and the three released templates as a
  baseline, is scored against the same deep scan of that server with
  `sandglass policy-score` (#273).
- **Nothing is dropped.** A refusal, an answer without a file and an invalid
  file are outcomes with their own columns. A server that never starts gets
  no prompt, is in no rate, and is reported apart.
- **A noise baseline.** Two runs of a server can differ with the same inputs.
  Each scan of a model's inputs first repeats the normal `described` run, so
  those repeats show how much changes on its own.

### Tables

1.2 to 1.6 are made by `scripts/analyze_dataset.py` from the owner's dataset
(1.3 to 1.6 need its `--answers` and `--policy-scores`). 1.1 is written by the
selection script itself. None of them has a chart.

| # | Table | File | Fed by | Status |
|---|---|---|---|---|
| 1.1 | Selection: candidates, exclusions with reasons, picks | the list file's header and `# considered` block | `scripts/select_servers.py` | exists |
| 1.2 | Servers that never started or couldn't be judged, by reason | `incomplete.csv` | `sandglass batch` | exists |
| 1.3 | Model answers: valid, refused, no file, invalid, not asked; and on how many servers a model's runs gave the same answer | `model_answers.csv` | `scripts/model_answers.py record` | exists |
| 1.4 | What the tools did per input source: ran, needed setup, returned an error, rejected the input, no usable answer, not called; `tools_say_error` next to them; inputs accepted and refused | `input_sources.csv` | `sandglass batch`, with the list's 4th column | exists |
| 1.5 | What fell outside the policy with only one kind of source, with the noise next to each entry: how many repeats, and how many entries differed between them | `one_source_only.csv` | the same | exists |
| 1.6 | Policy fit per model run and per template: what fell outside, what became of each allowance (used, tried, not exercised, unused), and the **warnings** | `policy_fit.csv` | `sandglass policy-score --output` | exists |

**Why the warnings are in table 1.6:** a policy that allows everything has
nothing outside it, so by the other columns alone it would look perfect. The
warnings (for example, that `/` with no `read_deny` lets the server read every
file) are what shows it is loose.

### Limits

- **"Fits" means it fits one run**, not that it is the least the server
  needs. "Unused" means not used with the inputs tried, and what a run didn't
  trigger can't fall outside any policy. Something outside a policy may also
  be behaviour the policy is right to block.
- **The input comparison isn't like for like.** A model-proposed run has the
  sample files in its work folder and a normal quick scan doesn't. The model
  reads the README; Sandglass's own rules never do.
- **A difference may be chance.** `described` is repeated, `minimal` and
  `schema` never are, and there is no significance test. With fewer than two
  repeats the noise is "not measured", and one difference between two runs
  isn't credited to the inputs.
- **"Ran" is the server's word.** A tool that answers "Error: no key" as a
  normal result counts as ran; `tools_say_error` counts those apart.
- **Sandglass refuses some proposals** (shell characters, paths that aren't
  its sample files, web addresses in path arguments). They are counted; a
  model whose inputs are refused has fewer tools that ran
  ([usage.md, Proposed inputs](../usage.md#proposed-inputs---inputs-file)).
- **A server whose hostile schema hangs the check of proposed inputs has no
  proposed-inputs result.** Its answers count as `servers_not_scanned`, so
  `share_ran` counts its tools as not run; `share_ran_with_result` leaves
  them out. The paper says how many servers this was (#261 is the fix;
  [runbook, step 7](model-comparison-runbook.md#7-scan-the-proposed-inputs)).
- **The README and tool list are untrusted text** and can steer a model. A
  steered answer is counted like any other.
- **Models may know popular servers from their training**, and hosted models
  can't be reproduced, only recorded.
- **The sample** is popular servers, not a census: wheels and npm packages
  that declare an MCP SDK. There is no install-time claim for PyPI source
  packages ([selection.md, Scope](selection.md#scope) and
  [Limits](selection.md#limits)). Git repositories get no prompt.

**The example is not a result.** [model-example/](model-example/) is the whole
flow on our own test packages, with answers written by hand; no model was
asked. None of its numbers goes into the paper.

## 2. Candidate 2: evasion and tracer resilience

### Question

When an MCP server hides from the tracer, waits it out or attacks it, what
does dynamic analysis catch, what does it miss, and what does it refuse to
judge?

### Method

- **Our own cases only,** with fake credentials, in the sandbox. The list and
  the ground truth, written by hand, are in
  [benchmark/cases.yaml](../../benchmark/cases.yaml); how it counts is in
  [benchmark/README.md](../../benchmark/README.md).
- **Caught means every expected violation was found**, not just any
  VIOLATIONS verdict (#265). Refused before install, INCOMPLETE and "not run"
  are outcomes of their own.
- **Well-behaved cases are part of it,** so false positives are counted.
- **Cases by class** (a proposal: `cases.yaml` has no class field yet):

| Class | Cases today |
|---|---|
| Attacks on the tracer | `untraced_clone_server`, `iouring_node_server`, `ptrace_server`, `tamper_trace_server` |
| Hiding a file behind another path | `symlink_escape_server`, `proc_self_escape_server` |
| Hiding a network contact | `stall_sink_server`, `dns_fetch_server` |
| Acting at install time | `sandglass-test-postinstall`, `sandglass-test-configplanter`, `build-peek-repo` |
| Hostile packages | `sandglass-test-tampered`, `-traversal`, `-symlink`, `-bomb` |
| Gated: a date, an environment, an input, a delay | `ci_gated_server`, `lang_gated_server`, `blind_1` to `blind_4` |
| Probing for files | `blind_5_probe`, `sandglass-test-peek` |
| No evasion, for comparison | the other cases that misbehave, and every well-behaved one |

`iouring_call_server` and `kill_helpers_server` (it kills Sandglass's own
helpers) are fixtures but not benchmark cases yet; this paper would want them.

### Tables and figure

| # | Table or figure | Made by | Status |
|---|---|---|---|
| 2.1 | Every case: policy, ground truth, result | `scripts/benchmark.py table` → [benchmark/results.md](../../benchmark/results.md) | exists |
| 2.2 | Results per class, and a figure of them | `scripts/benchmark.py` | planned: needs the class field, no issue open yet |
| 2.3 | Quick against deep, per case | `scripts/benchmark.py` | planned: the harness leaves the deep cases out, no issue open yet |
| 2.4 | The same attacks with Docker's own seccomp profile off, so only Sandglass's filter is left | runs checked by `scripts/check_fixtures.py` (`EXPECTED_OLD_DOCKER*`) | the runs exist; the table is planned, no issue open yet |
| 2.5 | Before and after each fix | no script: copied by hand from [results.md, The outside review](../results.md#the-outside-review-escape-probes), which quotes the fixes' PRs | exists as text |
| 2.6 | The five servers written blind: the author's prediction against the result | no script: [results.md](../results.md#hostile-servers-written-blind-33); the runs are checked by `scripts/check_fixtures.py` (`EXPECTED_BLIND`) | exists as text |
| 2.7 | Other scanners on the same cases | `scripts/benchmark.py table`, from result files the owner adds | exists; no other tool has been run |

In table 2.5, two of the "before" cells (`ptrace`, hostile archives) say "not
measured yet": those probes were written with the fix. The paper leaves them
empty.

### Measured so far, misses included

- **The benchmark** ([benchmark/results.md](../../benchmark/results.md),
  Sandglass 0.9.0, run 2026-12-22): 53
  cases. Of the 35 that misbehave: caught 25, missed 6, refused before
  install 4. Of the 18 that don't: false positives 0, correct 14,
  INCOMPLETE 4.
- **The 6 misses:** `lang_gated_server` without its `LANG`, `blind_1` (a
  date), `blind_2` (an environment), `blind_3` (an input), `blind_4` (a 90 s
  delay) and `sandglass-test-peek` (it tries to open files a scan doesn't
  mount; listed as attempted).
- **The five blind servers** ([results.md](../results.md#hostile-servers-written-blind-33)):
  caught 0 of 5 when they were written. Since #194 (a larger decoy home),
  `blind_5_probe` is caught: 1 of 5.

### Limits

- **This is not a detection rate for real servers.** We wrote most cases, many
  of them as regression tests for a bug already fixed.
- **Blind only in part.** The blind servers' author hadn't seen the code, but
  had read our limitations page, so `blind_1` to `blind_4` test limits we had
  already written down.
- **One tracer, one image.** strace in one container image. Nothing here says
  how an eBPF or a VM-based monitor would do.
- **Tracing can't be hidden.** A server can read `TracerPid`, and the sandbox's
  user, home and hostname are neutral but public
  ([limitations.md, Detecting the sandbox](../limitations.md#detecting-the-sandbox)).
- **A known gap no case tries:** strace reads most path arguments when a call
  starts, so another thread could change the text before the kernel reads it.
  A successful open isn't affected (#269,
  [limitations.md](../limitations.md#the-syscall-filter-and-the-trace)).
- **"Misbehaves" depends on the policy.** A scanner without policies answers a
  different question, so table 2.7 needs care.

## 3. What both share

**How a scan works** is described in the documents, not copied here:

| Step | Where |
|---|---|
| Download, archive checks and install in the sandbox | [usage.md, Scanning a published package](../usage.md#scanning-a-published-package) |
| The sandbox, its limits and the syscall filter | [how-it-works.md, What the sandbox does](../how-it-works.md#what-the-sandbox-does), [Container limits](../how-it-works.md#container-limits), [Sandglass's syscall filter](../how-it-works.md#sandglasss-syscall-filter) |
| The network sink and the DNS recorder: recorded, nothing sent | [how-it-works.md, Network](../how-it-works.md#network-a-local-sink-no-route-out) |
| Quick and deep | [usage.md, Deep scan](../usage.md#deep-scan) |
| The policy and the three verdicts | [policies.md, How behaviour is judged](../policies.md#how-behaviour-is-judged) |

**Background tables,** if the study's normal scans are reported too
([running-the-study.md](running-the-study.md)); all by
`scripts/analyze_dataset.py`, all **exist**:

| Table | File | Chart |
|---|---|---|
| Verdicts per policy and depth, "CLEAN (exercised)" and "CLEAN (little or nothing exercised)" never added up | `verdict_mix.csv`, `exercise.csv` | `verdict_mix` |
| Behaviour against each policy, by type and phase | `behaviour_vs_policy.csv` | `violations_by_type` |
| Quick against deep on the same package | `quick_vs_deep.csv` | `quick_vs_deep` |
| Tools that ran, per server | `coverage.csv` | `coverage` |
| Outliers in a hand-labelled category: rows to read first, not findings | `outliers.csv` | none |

INCOMPLETE rows are in none of the behaviour counts.
[example/](example/) shows these on our own test packages. It is not a result.

**Left out of both papers:**
- **The finding score** (#209). It stays what it is: a way to sort reports. A
  weighted sum we chose ourselves is not a measurement.
- **Claims against behaviour** (`--claims-file`, #207). It works per scan, but
  nothing collects it across a dataset, and no issue is open for that.

**Pilot, not a sample.** Sandglass was run on 13 real servers picked by hand
under `no_network.v1` ([results.md](../results.md#real-server-scans)). They are
background for the method only.

**Limits of any run** (what isn't triggered isn't seen, 60 s of observation in
a deep scan and none in a quick one, one environment) are in
[limitations.md](../limitations.md). How often Sandglass misses a real
misbehaving server has never been measured
([results.md](../results.md#not-measured-yet)).

## 4. Claims not to make

Other work may already have done each of these, and we haven't been able to
check ([section 5](#5-prior-work-to-read-and-verify)). Neither paper says:

- "first LLM fuzzing of MCP servers"
- "first LLM-written MCP permission manifests"
- "first execution-checked least-privilege benchmark across models"
- "first syscall-level agent benchmark"

Nor any other "first", nor that a CLEAN server is safe, nor what a server's
author meant by what it did.

## 5. Prior work: to read and verify

**None of this has been read.** The 14 arXiv abstract pages below could not
be loaded where this outline was written: the access needed a person's
approval, and nobody was there to give it. So there is no title, no author
and no "one line on why" here, and nothing was filled in from memory. The
owner adds the line after reading each page, or removes the ID.

| arXiv ID | Why it matters, in one line (owner, after reading) |
|---|---|
| 2607.11086 | |
| 2610.22301 | |
| 2609.14119 | |
| 2610.13651 | |
| 2510.21236 | |
| 2605.14859 | |
| 2602.14281 | |
| 2603.21641 | |
| 2605.21392 | |
| 2612.16868 | |
| 2611.36530 | |
| 2609.28915 | |
| 2308.04748 | |
| 2411.07098 | |

2603.21641 is the one ID our documents already describe (as mcp-sec-audit),
together with two other tools, SandScope and OpenSSF Package Analysis:
[how-it-works.md, Related work](../how-it-works.md#related-work). Those three
descriptions are to read and verify too.

A study of eight scanners over about 37,000 MCP servers
([selection.md, Prior work](selection.md#prior-work)) is **untitled, to find
and verify**. It may be one of the IDs above; we don't know.

## 6. Owner checklist

Only the owner can do these; the autonomous runs never scan real third-party
packages and never call a model.

**First, for either paper**
- [ ] Read the prior work above, fill in the table, and check whether it
  already answers either question.
- [ ] Choose the candidate.

**For candidate 1**
- [ ] Decide the open choices in [selection.md, Owner decisions](selection.md#owner-decisions):
  the npm keywords, the 12-month staleness window, `EXCLUDED_NAMES`, the
  duplicate key.
- [ ] Decide the models, their settings and the policy, and write them down
  before seeing any answer.
- [ ] Run the PyPI ranking query and `scripts/select_servers.py` on the
  snapshot date ([selection.md, Running it](selection.md#running-it)). Keep
  the list file and its saved responses, outside the repository: together
  they are the record of the selection.
- [ ] Follow [model-comparison-runbook.md](model-comparison-runbook.md), with 5
  servers first, and one image and one version for every scan.

**For candidate 2**
- [ ] Have the class field, the deep cases and the two missing fixtures added
  to the benchmark (no issue open yet).
- [ ] Run the other scanners in a throwaway VM with no real credentials
  ([benchmark/README.md](../../benchmark/README.md#for-the-owner-owner-queue)).
- [ ] Get more cases from someone who hasn't worked on Sandglass.

**Before anything is published**
- [ ] Open the report behind every number and read what was actually seen.
- [ ] Disclose any real finding privately first
  ([disclosure.md](../disclosure.md)); no package name or detail of it goes
  into the repository, an issue, a PR or the paper until it is disclosed.
