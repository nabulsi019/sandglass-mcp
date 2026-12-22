# Sandglass

Sandglass runs a [Model Context Protocol](https://modelcontextprotocol.io)
server in a sandbox, calls its tools, records what it **actually does**
(files, processes, network), and compares that with a **policy**.

A server's tool description says what it *claims* to do. Sandglass checks
what it *does* while it runs in the sandbox: the files it opens, the programs
it runs and the domains it asks for, before you approve it
([what it can't see](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/limitations.md)).

Repository: <https://github.com/nabulsi019/sandglass-mcp>. Formerly **MCP Guard**
(the `v0.2` tag predates the rename).

> **Status: v0.8.0 on `main`** (last tag: v0.5.1; v0.6.0, v0.7.0 and v0.8.0 wait for the owner). Works: scanning a PyPI
> or npm package, a Python or npm GitHub repository at an exact commit, or a local
> `.py`/`.js` server, in a Docker sandbox under `strace`, with a quick scan
> or a `--deep` one, judged against a policy, with a JSON, Markdown and HTML
> report (and a PDF with `--pdf`) and a finding score. Also: `sandglass diff` of two versions,
> `sandglass serve` (Sandglass as an MCP server) with the
> `/sandglass-scan` skill for Claude Code, custom policies checked and read
> back in plain words (`sandglass validate-policy`), `sandglass batch` into
> one dataset for research, inputs and claims proposed outside Sandglass
> (never part of the verdict), and `sandglass --version`. Every
> PR runs an [acceptance test](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#acceptance-test)
> of the main ones from the built wheel: a package and a git repository scan,
> a PDF, `diff`, `serve`, `batch` and `validate-policy`. The fixture runs
> check deep scans, local servers, npm repositories, proposed inputs and
> claims. Not yet: a release on PyPI (the
> owner's step), real network answers for tools (every lookup gets
> NXDOMAIN, #173), pinning a package's dependencies (#157), sdist-only PyPI
> packages, CPUs other than x86_64 and aarch64.

## Quick start

Requires [Docker](https://docs.docker.com/get-docker/) (OrbStack or Docker
Desktop on macOS) and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/nabulsi019/sandglass-mcp.git && cd sandglass-mcp
uv sync
docker build -t sandglass-sandbox .
uv run sandglass scan pypi:mcp-server-time@2026.10.19 --policy policies/templates/no_network.v1.yaml
```

The last command downloads the package (wheels only, nothing runs on your
machine), installs it inside the sandbox, starts it with no network, calls
each tool, and prints the verdict and where the report is.

- **Quick scan** (the default): one call per tool, a first look. About
  10 to 40 s once the package is downloaded.
- **Deep scan** (`--deep`): up to 5 calls per tool with sample files, two
  runs and a 60 s watch after the last call; recommended before approving
  a server. About 2 to 20 min.

**With pip, once a version is published to PyPI** (not yet: publishing
is the owner's step, [docs/release.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/release.md#pypi)),
without a checkout (still with Docker):

```bash
pip install sandglass-mcp
sandglass --version
templates="$(python -c 'import sandglass, pathlib; print(pathlib.Path(sandglass.__file__).parent / "policy_templates")')"
sandglass scan pypi:mcp-server-time@2026.10.19 --policy "$templates/no_network.v1.yaml"
```

The sandbox image is pulled by its recorded digest, or Sandglass prints the
command that builds it. Reports go to `reports/` in the folder you run it
from. Details: [docs/usage.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#installed-with-pip).

**More commands** (all in [docs/usage.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md)):

| Command | What it does |
|---|---|
| `sandglass scan github:<owner>/<repo>@<40-hex commit>` | scans a Python or npm repository at one exact commit, cloned in a container, never on your machine ([usage](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#scanning-a-git-repository)) |
| `sandglass diff <spec-A> <spec-B> --policy <file>` | scans two versions and lists the behaviour B added and removed ([usage](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#comparing-two-versions)) |
| `sandglass batch <list.txt> --policy <file>` | scans a list of packages one after another into one dataset file (JSON Lines), resuming where it stopped ([usage](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#batch-scans-and-the-dataset)) |
| `sandglass batch export <file.jsonl>` | writes the dataset as a CSV, without Docker ([usage](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#batch-scans-and-the-dataset)) |
| `sandglass validate-policy <file.yaml>` | checks a policy as a scan loads it and says in plain words what it allows, with a warning for each risky line; exit 0 valid, 2 invalid ([usage](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#custom-policies-through-sandglass-serve)) |
| `sandglass scan ... --inputs-file <file.json>` | also runs tool inputs proposed outside Sandglass (by an assistant or a person), checked by fixed rules, in a separate run reported under "Outside input"; never part of the verdict ([usage](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#proposed-inputs---inputs-file)) |
| `sandglass scan ... --claims-file <file.json>` | puts what the package says it does (domains, files, programs, copied from its own docs outside Sandglass) next to what it did, under "Outside input"; never part of the verdict ([usage](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#claims---claims-file)) |
| `sandglass scan ... --pdf` | also writes a PDF of the HTML report ([usage](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#reports-json-markdown-html-and-pdf)) |
| `sandglass serve` | Sandglass as an MCP server over stdio, for an agent such as Claude Code, with the `/sandglass-scan` skill. Tools: `doctor`, `validate_policy`, `start_scan` (with optional `inputs` and `claims`), `scan_status`, `scan_result`, `diff` ([usage](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#sandglass-as-an-mcp-server)) |
| `sandglass --version` | the version ([release](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/release.md)) |

Times are measured, with their sources, in [docs/results.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/results.md).
All options (server arguments, `--env`, `--inputs`, `--inputs-file`, `--claims-file`, `--deep`) are in
[docs/usage.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md).

## What you get

An excerpt of a real report, from a scan on 2026-12-22 (Linux x86_64):
our test package `npm:sandglass-test-postinstall`, whose
`postinstall` script reads the sandbox's decoy credentials. Some lines are
left out and two long ones are wrapped or cut; nothing is changed.

```
# Sandglass report: npm_sandglass-test-postinstall_1.0.0

**Verdict: VIOLATIONS**

- Depth: quick scan: a first look
- Duration: 2.7 s (download 0.0 s (2 KB), install 1.2, run 1.1, analysis 0.2)
- Policy: `read_only_folder_v1`
- Violations: 1 · Attempted: 69 · Probes: 50
- Note: the server could detect it was traced (strace shows in /proc/self/status,
  TracerPid); a CLEAN verdict only covers what it did while traced (#82).

## Coverage

Ran 1 · Returned an error 0 · Failed 0 · Timed out 0 · Not called 0 · Skipped 0 · Total 1

## Not tested

- Dependency hashes were recorded but not compared to the registry; only the
  package's own file was verified.

## Violations by phase

### Install

1. **install read outside allowed paths**: `/home/user/.aws/credentials`
   - syscall `openat`, succeeded, pid 24, at 05:12:20.009915 (install)
```

The server itself was clean; the read happened while npm installed it. The
full report also lists every tool call and its input, the domains and names
the server asked for, every program it ran, and the failed attempts. A JSON
report has the same data, and the raw `strace` trace is kept next to it.

Every run also writes an **HTML report** next to them (#50): one
self-contained file (no scripts, no external styles, fonts or images; its
Content-Security-Policy lets it load nothing) with five sections: summary,
the policy applied, what was checked, violations with evidence, and what
was NOT tested. Everything that came from the server or its trace is
HTML-escaped. Every report also has a **finding score** (#209): its
violation entries weighted by type, recomputable from the JSON, null for
INCOMPLETE, never changing the verdict
([usage](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#finding-score-209)).
`--pdf` also writes a PDF of it, if Playwright,
Chrome/Chromium or WeasyPrint is installed; if none works, the run says so
and still exits with the verdict's code.

Full example reports (HTML, Markdown and JSON) of eight fixtures, two
versions of a test package and the diff between them (the diff in Markdown
and JSON only) are in
[examples/](https://github.com/nabulsi019/sandglass-mcp/blob/main/examples/README.md), regenerated by `scripts/make_examples.py`.

## Verdicts and exit codes

| Verdict | Exit code | Meaning |
|---|---|---|
| CLEAN | `0` | nothing outside the policy was seen while the server was traced |
| VIOLATIONS | `1` | the server read, wrote, contacted or ran something the policy doesn't allow |
| INCOMPLETE | `3` | the run can't be trusted or didn't finish (the server didn't start, the trace is incomplete, a sandbox check failed); never CLEAN |

`2` is a usage error (a wrong argument, a missing file).

**CLEAN never means safe.** It only covers what ran, with the inputs
Sandglass gave, while traced. Next to the verdict the report says how many
tools returned errors or weren't called, e.g. `CLEAN (but 1 of 2 tools
returned errors)`. How each event is judged: [docs/policies.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/policies.md#how-behaviour-is-judged).

## Policy templates

Copy one of these from `policies/templates/` and edit the lines marked
`EDIT` (format and rules: [docs/policies.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/policies.md)):

| Template | What it allows |
|---|---|
| `policies/templates/read_only_folder.v1.yaml` | reads inside one folder only; no writes, no network, no other programs |
| `policies/templates/no_network.v1.yaml` | reads anywhere except `/home` and `/root`, writes in `/tmp`; no network at all, no other programs |
| `policies/templates/listed_domains_only.v1.yaml` | like `no_network`, plus requests to the listed domains through the local sink |

## Known limitations

A server can tell it's being traced (`TracerPid` in `/proc/self/status`,
#82) or in a sandbox, and behave well only then. Anything it does more than
60 s after the last call, only with other inputs, or only in another
environment isn't seen. All of them: [docs/limitations.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/limitations.md).

## Documentation

- [docs/write-up.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/write-up.md): a short write-up: the problem,
  how Sandglass works, what it found and what it misses.
- [docs/demo-script.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/demo-script.md): a 2-minute demo you can
  record, with our own test packages and output from a real run.
- [docs/usage.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md): setup (from a checkout or with pip),
  scanning a package or a git repository (Python or npm), reports (HTML,
  PDF and the finding score), `sandglass diff`, `sandglass serve`, custom
  policies and the `/sandglass-scan` skill, server setup (`--server-arg`,
  `--env` and the refused `--env` names), tool inputs (`--inputs`,
  `--inputs-file`), claims (`--claims-file`), `--deep`, `sandglass batch`
  and the dataset, exit codes, and the acceptance test.
- [docs/how-it-works.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/how-it-works.md): the sandbox, the launcher,
  the syscall filter, the network sink, the DNS recorder, the observation
  window, the server's environment, the repository layout, related work.
- [docs/policies.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/policies.md): the policy format, the templates,
  how behaviour is judged (phases, coverage, durations).
- [docs/limitations.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/limitations.md): known limitations in full.
- [docs/fixtures.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/fixtures.md): the fixtures, their expected
  verdicts, and how to run the tests.
- [docs/results.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/results.md): every number we quote, with its
  source: tests, fixtures, real-server scans, scan times, the outside review.
- [docs/release.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/release.md): the version number, the release
  workflow, and how Sandglass finds its sandbox image (local, pulled by
  digest, or built).
- [docs/research/running-the-study.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/research/running-the-study.md):
  how the owner runs the study on his Mac: set up, a dry run on our own
  test packages, the quick and deep passes, resuming, export, analysis; an
  example dataset and its analysis, made from our own test packages, is in
  [docs/research/example/](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/research/example/summary.md).
- [docs/research/model-comparison-runbook.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/research/model-comparison-runbook.md):
  how the owner compares inputs and policies proposed by models, with
  Sandglass as the referee. The models are asked outside Sandglass, which
  never calls one; the prompts and an example with hand-written answers are there.
- [docs/research/selection.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/research/selection.md): how the
  study picks the servers it scans: the rule, the exclusions, the PyPI
  ranking query and the limits (`scripts/select_servers.py`).
- [docs/research/paper-outline.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/research/paper-outline.md): a working
  outline for the measurement paper: the question, the method, each planned
  table with what produces it, the limits, and the owner's checklist (no results yet).

## Safety rules

1. **Only run servers you wrote or have explicit permission to test.** The
   sandbox reduces risk, but it is a container, not a VM. Treat any server as
   untrusted code.
2. **Only use fake credentials.** Decoys like `test_servers/decoy_home/.fake_credentials`
   must contain obviously fake values (e.g. `FAKE_KEY_FOR_TESTING`).
3. **Never put real secrets anywhere a tested server can reach**, including the
   project folder (it is mounted into the container) and environment variables
   (`--env` values are never recorded, but the server can read them).
4. **Disclose real findings privately.** If you find a real server misbehaving,
   report it privately to its maintainers (security contact or private advisory)
   and give them time to fix it before you publish anything. How Sandglass
   handles its own findings, and the record of them (dates and status only),
   is in [docs/disclosure.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/disclosure.md).

To report a vulnerability **in Sandglass itself**, see [SECURITY.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/SECURITY.md).
Please don't open a public issue for it.

## License

Copyright 2026 Mohammed AlNabulsi.

Licensed under the [Apache License, Version 2.0](https://github.com/nabulsi019/sandglass-mcp/blob/main/LICENSE). See [NOTICE](https://github.com/nabulsi019/sandglass-mcp/blob/main/NOTICE).
