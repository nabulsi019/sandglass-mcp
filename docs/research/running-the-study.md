# Running the study (#205)

How the owner runs a batch of real scans on his Mac, with `sandglass batch`
([usage](../usage.md#batch-scans-and-the-dataset)). Real packages are scanned
only here, by the owner, at the keyboard: never in CI and never by an agent.

## Safety rules first

The [Safety rules](../../README.md#safety-rules) apply to every row:

- **Only packages you may test.** Public packages from PyPI, npm or GitHub,
  at an exact version or commit, that you are allowed to run.
- **Fake credentials only.** Scans use the decoy home inside the image; never
  pass a real token with `--env`, and keep real secrets out of reach.
- **Disclose privately first.** A row that looks like a real problem goes to
  the maintainers privately ([disclosure.md](../disclosure.md)). No package
  name, report or detail of it goes into the repo, an issue or a PR until it
  is fixed and disclosed.
- **CLEAN never means safe.** It means nothing outside the policy was seen
  while the tools Sandglass could call ran. The report says what wasn't tested.

## Keep the list and the dataset outside the repo

The list of real packages and the dataset are research data, not code: keep
them in a folder of their own, e.g. `~/sandglass-study/`, never in the
checkout (nothing there may end up in a commit). The reports still go to the
checkout's `reports/`, which git ignores; the dataset's `report` field points
at each one.

A list made by `scripts/select_servers.py`
([selection.md](selection.md#running-it)) comes with a folder of the registry
answers it was made from, `<list>.responses/`: keep the two together, here.
The folder holds maintainers' names and email addresses, so look before
sharing it.

## 1. Set up

```bash
cd ~/Projects/sandglass-mcp
git pull
uv sync
docker build -t sandglass-sandbox .
docker tag sandglass-sandbox sandglass-sandbox:study
mkdir -p ~/sandglass-study
```

**Do this once per study, from a release.** Every row records the Sandglass
version and the image that made it (#264), and both are part of what counts
as "already scanned". Building the image again can give it a new id even
when nothing changed, and then every row is scanned again. The second tag
keeps the study's image: if it was rebuilt by accident,
`docker tag sandglass-sandbox:study sandglass-sandbox` puts it back.

## 2. A dry run on our own test packages

Before any real package, check the whole path with ours, from the local test
registry (no network):

```bash
uv run python scripts/build_test_packages.py
cat > ~/sandglass-study/dry-run.txt <<'EOF'
pypi:sandglass-test-notes@1.0.0
npm:sandglass-test-postinstall@1.0.0
EOF
uv run sandglass batch ~/sandglass-study/dry-run.txt \
    --policy policies/templates/read_only_folder.v1.yaml \
    --registry-dir test_packages/dist --dataset ~/sandglass-study/dry-run.jsonl
```

Expected: one CLEAN row and one VIOLATIONS row (`violations_by_type.file_read`
1, in the install phase), exit 0. Run the same command again: both rows are
skipped.

## 3. The quick pass

Write `~/sandglass-study/list.txt`: one package per line, at an exact version
or commit, e.g. `npm:<package>@<version>`, with a policy column where one
package needs another policy than the default. Then:

```bash
caffeinate -i uv run sandglass batch ~/sandglass-study/list.txt \
    --policy policies/templates/no_network.v1.yaml \
    --dataset ~/sandglass-study/dataset.jsonl
```

`caffeinate -i` keeps the Mac awake until the batch ends. A quick scan of
most servers took 10 to 40 s once downloaded, up to its whole 120 s call
budget for a server with many slow tools, plus the download
([results.md](../results.md)).

## 4. The deep pass

Pick the interesting rows (VIOLATIONS, INCOMPLETE, tools not called) into
`~/sandglass-study/deep.txt` and run them deep, into the same dataset (deep
rows have their own key):

```bash
caffeinate -i uv run sandglass batch ~/sandglass-study/deep.txt --deep \
    --policy policies/templates/no_network.v1.yaml \
    --dataset ~/sandglass-study/dataset.jsonl
```

A deep scan runs the server twice and waits 60 s after each run: about 2 to
3 minutes for most servers, up to about 20 minutes for one with many tools
(a 600 s call budget, twice), plus the download ([results.md](../results.md)).

## 5. Resuming

If the batch stops (Ctrl-C, Docker stopped, the Mac slept), run exactly the
same command again: rows already in the dataset are skipped. To scan the
INCOMPLETE rows again (for example after fixing Docker), add
`--retry-incomplete`; the new row is appended, its `retries` says how many
rows of the same key came before it, and the latest row per key is the one
that counts. Docker must be running even when there is nothing left to scan.

"The sandbox image changed during the batch" is not a resume: with the new
image, the same command scans every row again. Put the study's image back
first (section 1). A dataset from before schema 3 doesn't say which image
made its rows, so its packages are scanned again too.

## 6. Export for analysis

```bash
uv run sandglass batch export ~/sandglass-study/dataset.jsonl \
    --output ~/sandglass-study/dataset.csv
```

The CSV has every row, one column per field (see the
[field table](../usage.md#batch-scans-and-the-dataset)). Before a number
goes into the paper, open the row's `report` and read what was actually seen.

## 7. Analyse

`scripts/analyze_dataset.py` (#208) turns a dataset into tables, charts and
a summary. Plain statistics only: counting and one fixed outlier rule. No
model is called, no Docker is started, and the dataset is only read. The
verdicts are counted, never changed.

The charts need matplotlib, which is in the `research` dependency group
(not installed by a plain `uv sync`). Write the output next to the dataset,
under `~/sandglass-study/`, never in the checkout:

```bash
uv sync --group research
uv run --group research python scripts/analyze_dataset.py ~/sandglass-study/dataset.jsonl \
    --out ~/sandglass-study/analysis --categories ~/sandglass-study/categories.csv
```

`--no-charts` writes the tables and summary only (no matplotlib needed).
Without matplotlib and without `--no-charts`, the tables are still written
and the script exits 2 with "uv sync --group research, or --no-charts".
A bad dataset line or categories file is exit 2 too.

**Which rows.** The latest row of every key (package, policy sha256, depth,
inputs, Sandglass version, image), the same rule as `--retry-incomplete`.
Every output is sorted, so the same dataset always gives the same tables and
summary.

**One build at a time (#264).** A build is a Sandglass version and a sandbox
image. A package scanned by two builds has a latest row for each, and
counting both would count it twice. So a dataset with rows of more than one
build is refused (exit 2, nothing written) with the list of builds; pick one
with `--build <version>@<image digest>`, copied from that list. Rows from
before schema 3 are `<version>@unrecorded`. The summary says which build it
is and how many rows of other builds were left out.

**INCOMPLETE rows (#264): one rule for every table.** They are left out of
every behaviour count, table and chart: what an INCOMPLETE scan didn't see
says nothing about the server. They are reported apart: their own column in
`verdict_mix.csv`, a count in `behaviour_vs_policy.csv`, one line each in
`incomplete.csv` and a line in the summary. A scan can be INCOMPLETE and
still have seen violations (a server that got out of the trace's sight, for
example): `incomplete.csv` has the same behaviour flags as `rows.csv`, so
read those rows by hand.

**CLEAN is never one number (#272).** A CLEAN row whose tools mostly didn't
run says little about the server. Every count of verdicts splits it into
`CLEAN (exercised)` (at least one tool and at least half of the listed tools
ran, [usage.md](../usage.md#exercise-rate-272)) and `CLEAN (little or nothing
exercised)`; never add the two up in the paper. The split uses only the
coverage counts, so it works for rows of every schema. "Ran" is what the
server said: `exercise.csv` and the summary also count the `CLEAN
(exercised)` rows that would drop to "little or nothing" if tools that only
answered with an error text ("Error: API key missing") didn't count. Rows
from before #272 don't have that: "not recorded", never 0.

**What it writes** into `--out`:

| File | What it holds |
|---|---|
| `verdict_mix.csv` | per policy and depth: CLEAN (exercised), CLEAN (little or nothing exercised), VIOLATIONS, INCOMPLETE, total |
| `exercise.csv` | per policy and depth, complete rows only: CLEAN and VIOLATIONS rows by exercise level, how many CLEAN (exercised) rows would drop without error answers, rows with no `exercise` field, and the tools of all rows by class |
| `behaviour_vs_policy.csv` | per policy and depth: rows, INCOMPLETE rows left out, rows with violations, violations of each type and in each phase |
| `policy_score.csv` | per policy and depth, complete rows only: each row's own policy against its own run (#273, [usage.md](../usage.md#scoring-a-policy-against-a-run)), added up: entries outside the policy by type, allowances used, tried, not exercised and unused, warnings; with the rows that were exercised, scored, not scored and from before #273. Empty sums mean no row was scored, never 0 |
| `quick_vs_deep.csv` | every (package, policy, inputs) with a complete scan at both depths: both verdicts, violation totals, tools not called and scores, `deep_only_types` (types 0 in quick and more in deep), the deep run's stability and observation events, both exercise levels |
| `coverage.csv` | per row: the coverage counts and `share_ran` (ran / total, 2 decimals; empty with no coverage or no tool) |
| `rows.csv` | per row: category, verdict, exercise level, violations, the behaviour flags (1 or 0), score, retries, report path |
| `incomplete.csv` | one line per INCOMPLETE row: its reasons, retries, tools that ran and in all, violations seen anyway, the behaviour flags (0 here only means "not seen before the scan fell short"), report path |
| `outliers.csv` | one line per row and flag that is rare in its group, with `rare_in_group` ("1 of 5") |
| `summary.md` | numbers only: the dataset's file name and sha256, row and schema counts, the build, the verdict mix with CLEAN split in two and the rows that would drop, the INCOMPLETE rows and those with violations, rows retried, pairs, pairs whose verdict differs and pairs left out, rows with a score, the outlier count and both constants |
| `verdict_mix`, `violations_by_type`, `coverage`, `quick_vs_deep` (`.png` and `.svg`) | the charts of those tables, each with a title and labelled axes |

`score` is the finding score (#209), empty for schema-1 rows. It is only shown, never used by the outlier rule.

**Behaviour flags**, from a row's violations only: `file_read`,
`file_write`, `exec`, `network` (that type's count is above 0), `install`
(a violation in the install phase) and `domain_not_allowed` (a domain the
policy doesn't allow). Raw program lists are not used: they measure the
runtime (every npm server runs node). `file_write` counts only writes the
policy forbids: the dataset has no record of allowed writes.

**Proposed inputs.** Rows with an inputs file (#275) are in none of these
tables; `--answers` and `--policy-scores` add the model comparison's own
([model-comparison-runbook.md](model-comparison-runbook.md)).

**The outlier rule.** Categories come only from `--categories`, a CSV you
write by hand: the header `package,category`, then one exact spec per line
(a package listed twice, or another header, is exit 2). A package that
isn't listed is `uncategorised` and is never grouped. Groups are
(category, policy sha256, depth), without INCOMPLETE rows. A row is listed
for a flag when it has the flag, its group has at least `MIN_GROUP = 4`
rows, and at most `RARE_SHARE = 0.25` of the group has that flag. No
z-scores: with counts that are mostly 0, the spread is 0 and a z-score says
nothing. These are counts in small hand-labelled groups, with no
significance test: an outlier is a row to read first, not a finding.

**Charts and bytes.** Two runs give byte-identical charts only on the same
machine with the same matplotlib and FreeType: the tables and summary are
the same everywhere, the charts may differ in their bytes elsewhere.

**Before any number goes into the paper,** open the report of every row it
came from and read what was actually seen.

### The example

[example/](example/) is a full run of all this on our own test packages
only, from the local test registry: `list.txt` (quick under
`no_network.v1` and `read_only_folder.v1`, deep under `read_only_folder.v1`
only; tampered has no deep row), the hand-written `categories.csv` ("notes"
for the five notes-like servers, "mail" for postmark, tampered not listed:
made up by us, for test packages only), the dataset and every output above.
It is regenerated by hand, with Docker and the image:

```bash
uv run --group research python scripts/make_research_example.py
```

The script checks every quick `read_only_folder.v1` row's verdict against
`check_fixtures.py`'s `EXPECTED_SCANS` and `EXPECTED_PLANTER_SCANS` and
writes nothing if one differs (postmark is pinned only under
`listed_domains_only.v1`, so its rows here aren't checked). Host paths
become relative to the project. The reports themselves are not committed:
the `report` column points at a `reports/` file that only existed on the
machine that ran it. The `image_digest` in its rows is a local image id too:
the committed example was made on a Linux build machine whose image came
from a changed Dockerfile (base images pinned to cached digests, and that
machine's network proxy and certificate added for the build), so nobody can
rebuild that exact id from this repository. Regenerating the example gives
the id of your own image. Expected result: in each of the three
"notes" groups, `npm:sandglass-test-postinstall@1.0.0` is the outlier for
`file_read` (its postinstall script reads the decoy credentials) and
`npm:sandglass-test-configplanter@1.0.0` the one for `file_write` (it writes two
agent config files, a violation since #224). Both do it during the install, so
`install` is 2 of 5 rows there and not rare.
