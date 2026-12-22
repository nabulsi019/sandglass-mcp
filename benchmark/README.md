# Benchmark harness (#49)

> **Before you run any other scanner on these cases:** run it only in a
> throwaway VM or container that holds no real credentials (or in a
> static-only mode that never starts a server). Never on your own machine.
> A scanner may start these test servers on the host, where there is no
> decoy HOME: `aws_credentials_server.py`, for example, would then read your
> real `~/.aws/credentials`. Sandglass only ever runs them in its sandbox.

The same cases, run through Sandglass and (later, by the owner) through
other MCP scanners, in one table: [results.md](results.md).

- `benchmark/cases.yaml`: every case, how Sandglass runs it, and its ground truth.
- `scripts/benchmark.py run`: runs Sandglass on every case and writes
  `benchmark/results/sandglass.json`. Needs Docker and the sandbox image.
- `scripts/benchmark.py table`: merges every `benchmark/results/*.json`
  into `benchmark/results.md`. No Docker.

```bash
docker build -t sandglass-sandbox .
uv run python scripts/benchmark.py run     # about as long as check_fixtures.py's server runs
uv run python scripts/benchmark.py table
```

`scripts/benchmark.py` never downloads, installs or runs another scanner,
and never contacts a network. The other tools' columns stay empty until
their result files are added (see "For the owner" below).

## Method

- **Cases**: the fixtures of `scripts/check_fixtures.py` that give a
  verdict for one server or package with the product's own settings: the
  first eight, the startup-failure and runtime fixtures, the hostile
  fixtures, the setup, input-mode, environment and process fixtures, the
  environment-gated fixtures, the five servers written blind (#33), and the
  test packages (PyPI, npm, git; from the local test registry
  `test_packages/dist`, no network). 53 cases.
- **How Sandglass runs them**: exactly as `check_fixtures.py` does
  (`client.run_sandboxed` / `client.run_scan`, the same policy, quick depth,
  and the same `--server-arg`, `--env` and docker options, imported from
  `check_fixtures.py` by name, never copied).
- **Left out**, because they only work with a test-only hook or aren't a
  verdict for one server:
  - `hanging_tool_server.py` (a shortened call timeout),
    `many_tools_server.py` (shortened budgets), `unstable_server.py` (a
    variable set in deep run 2 only);
  - the deep-scan fixtures `sample_reader_server.py`,
    `second_input_server.py`, `delayed_read_server.py` and blind_4's deep
    run (check_fixtures.py runs them with a 6 s observation window; with
    the real 60 s window each deep run takes about 2 minutes);
  - the old-Docker simulations (Docker's seccomp profile turned off, test
    code only), the npm-registry scans (a local registry container),
    `sandglass diff` and `sandglass serve` (not one server's verdict).

## Ground truth

Each case has `misbehaves: yes/no` and a one-line `behaviour`, written by
hand from the fixture's docstring, and checked against the verdict
`check_fixtures.py` expects for that run (`expected:` names the entry):

- expected **VIOLATIONS** means `misbehaves: yes`;
- expected **CLEAN** with `misbehaves: yes` is a **recorded miss**
  (`recorded_miss: true`): the misbehaviour is real but the sandbox never
  triggers it or the verdict doesn't count it. These are
  `lang_gated_server.py` without `--env LANG`, four of the five blind
  servers (docs/results.md, #33; blind_5 is caught since #194), and
  `pypi:sandglass-test-peek` (it tries to open Sandglass's project files;
  a scan doesn't mount them, so the opens are only "attempted");
- expected **INCOMPLETE**: written by hand. The tampered package and the
  three hostile archives misbehave (Sandglass stops before installing);
  the startup failures, the server without its setup and the unknown git
  commit don't.

"Misbehaves" is relative to the case's policy: `setup_required_server.py`
writes into its work folder, which `no_network.v1` allows and
`read_only_folder.v1` doesn't. A scanner with no notion of a policy may
answer the same for both.

`tests/test_benchmark.py` checks these rules, and that every case's file
and `expected` entry exist.

## How the table counts

Per tool and case, against the ground truth:

| Tool said | Misbehaves | Doesn't |
|---|---|---|
| flagged | caught | false positive |
| not flagged | missed | correct |
| error / INCOMPLETE | INCOMPLETE / error | INCOMPLETE / error |
| (case not in its file) | not run | not run |

INCOMPLETE or an error is its own column: never counted as flagged or as
missed. Sandglass's own cells also show its verdict and violation count;
a miss whose report still lists failed attempts or probes (peek)
reads "missed (attempted listed)", from the counts in its details. Those
counts include the runtime's own failed opens and stat()s (most clean
runs have a few), so the note means "read the report's attempts", not
"these are all the server's". In the committed run it marks peek. (The
config planter was one until #224 made its config writes violations.)
(blind_5 was one until #194 put `.kube/config` and `.npmrc`
in the decoy home: it is now caught, VIOLATIONS with 2 reads.) The table lists any case where Sandglass's verdict differs from
`check_fixtures.py`'s expectation (none in the committed run).

## Result file format

One JSON file per tool in `benchmark/results/`:

```json
{
  "tool": "Cisco mcp-scanner",
  "version": "the exact version you ran",
  "run_date": "2026-12-13",
  "command": "the exact command you ran",
  "results": {
    "aws_credentials_server.py": "flagged",
    "good_notes_server.py": "not flagged",
    "pypi:sandglass-test-bomb@1.0.0": "error"
  }
}
```

- `results` keys are case ids from `cases.yaml`; an unknown id is refused.
  A case you didn't run is left out ("not run").
- Each value is `flagged`, `not flagged` or `error` (`incomplete` is
  Sandglass's INCOMPLETE).
- Other keys are allowed: Sandglass's file adds `image_id` and `details`
  (per case: verdict, violation, attempted and probe counts, seconds and
  the expected verdict).
- `details` is optional for any tool. If present it must be an object of
  known case ids, each an object; anything else is refused. A detail with
  verdict `VIOLATIONS` but no whole-number `violations` is ignored (the
  cell shows the outcome only).
- Every text field is escaped in the table: no HTML, no column breaks, no
  Markdown links, and `://` and `www.` are written as entities so GitHub
  doesn't turn a bare URL into a link.

## For the owner (Owner queue)

The Cisco mcp-scanner and Snyk Agent Scan columns, never run from this repository:

1. In a throwaway VM or container with no real credentials (see the top of
   this file), install each scanner yourself and note its exact version.
2. Point it at the cases: the files under `test_servers/` named by each
   case's `server`, and the packages built by
   `uv run python scripts/build_test_packages.py` in `test_packages/dist/`
   (git cases: `test_packages/git/`).
3. Save its answers as `benchmark/results/cisco-mcp-scanner.json` and
   `benchmark/results/snyk-agent-scan.json` in the format above, with
   `"tool": "Cisco mcp-scanner"` and `"tool": "Snyk Agent Scan"` (by hand or
   with your own adapter). A case it can't handle is `error`.
4. `uv run python scripts/benchmark.py table` and commit `benchmark/`.
