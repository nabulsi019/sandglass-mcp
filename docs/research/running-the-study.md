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

## 1. Set up

```bash
cd ~/Projects/sandglass-mcp
git pull
uv sync
docker build -t sandglass-sandbox .
mkdir -p ~/sandglass-study
```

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
`--retry-incomplete`; the new row is appended and the latest row per key is
the one that counts.

## 6. Export for analysis

```bash
uv run sandglass batch export ~/sandglass-study/dataset.jsonl \
    --output ~/sandglass-study/dataset.csv
```

The CSV has every row, one column per field (see the
[field table](../usage.md#batch-scans-and-the-dataset)). Before a number
goes into the paper, open the row's `report` and read what was actually seen.
