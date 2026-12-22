# Sandglass

Sandglass runs a [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server in a sandbox with fake credentials and calls its tools.
It records what the server **actually does** (files, programs, network) and compares that with a **policy** you choose.
You get a report to read before you approve the server; **CLEAN never means safe**.

Status: v0.9.0 on `main`. Not published on PyPI yet, so you install it from a checkout of
<https://github.com/nabulsi019/sandglass-mcp> (formerly **MCP Guard**).

## How a scan works

```mermaid
flowchart TD
    spec["Package at an exact version or commit<br/>pypi: · npm: · github:"] --> download["1. Download<br/>no package code runs;<br/>archives are checked"]
    download --> sandbox
    subgraph sandbox["Docker sandbox: no network, fake credentials, recorded with strace"]
        direction LR
        install["2. Install<br/>offline"] --> run["3. Run<br/>start the server"] --> calls["4. Tool calls<br/>call each tool"] --> watch["5. Observation<br/>60 s, deep scan only"]
    end
    sandbox -- "files, programs, network" --> compare["6. Compare with the policy"]
    policy["Your policy (YAML)"] --> compare
    compare --> report["7. Report<br/>verdict, evidence, what wasn't tested"]
    report --> person["A person decides"]
```

In words: the package is downloaded without running its code, then installed and run in a Docker
sandbox with no network; its tools are called; a deep scan watches for 60 s more; what was
recorded is compared with the policy and written to a report. Details: [how it works](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/how-it-works.md).

## Install and first scan

You need [Docker](https://docs.docker.com/get-docker/) (OrbStack or Docker Desktop on macOS) and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/nabulsi019/sandglass-mcp.git && cd sandglass-mcp
uv sync
docker build -t sandglass-sandbox .
```

A first scan, of one of our own test packages (they are in this repository, not on PyPI or npm).
Its install script reads the sandbox's fake AWS credentials, so the verdict is VIOLATIONS:

```bash
uv run python scripts/build_test_packages.py
uv run sandglass scan npm:sandglass-test-postinstall@1.0.0 \
    --policy policies/templates/read_only_folder.v1.yaml --registry-dir test_packages/dist --pdf
```

Then a package you wrote or [may test](#safety-rules), at an exact version or commit: `pypi:` as below, `npm:<package>@<exact version>` or `github:<owner>/<repo>@<40-hex commit>`.

```bash
uv run sandglass scan pypi:<package>@<exact version> --policy <policy.yaml> --pdf
```

- **Quick scan** (the default): one call per tool, a first look. Usually 10 to 40 s after the download.
- **Deep scan** (`--deep`): up to 5 calls per tool with sample files, two runs, and 60 s of watching
  after each. Recommended before approving a server. Usually 2 to 3 minutes, up to about 20.

Once a version is on PyPI, [`pip install sandglass-mcp`](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#installed-with-pip) will also work, with Docker but without a checkout.

## Use it from Claude

`sandglass serve` is Sandglass as an MCP server; the `/sandglass-scan` skill tells Claude Code how to use it.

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

In words: you name a package; if you described your own policy, Claude shows it back in plain words
first; it starts the scan, waits, and gives you a summary and the paths of the reports. No model
runs inside Sandglass: fixed rules decide the verdict.

1. In the checkout, add the server to Claude Code:

   ```bash
   claude mcp add sandglass -- uv run --directory "$PWD" sandglass serve
   ```

   To try it on our test packages (built above) first, end that command with `--registry-dir test_packages/dist`.
   Every scan then uses only them; for real packages, run `claude mcp remove sandglass` and add it again without it.
2. Run `claude` there too, so that it finds the server and the skill, and ask for a scan (without a policy it uses `no_network.v1`):

   ```text
   /sandglass-scan npm:sandglass-test-postinstall@1.0.0
   ```

The tools, the plugin and how text from a scanned server is handled: [Sandglass as an MCP server](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#sandglass-as-an-mcp-server).

## Write your own policy

Copy the closest template:

```bash
cp policies/templates/read_only_folder.v1.yaml policies/my_server.yaml
```

Edit the copy, with its own `name:`. Check it, then scan with it:

```bash
uv run sandglass validate-policy policies/my_server.yaml
```

`validate-policy` says in plain words what the policy allows and warns about each risky line (exit 0 valid, 2 invalid).
Every line, the warnings and how each event is judged: [docs/policies.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/policies.md).
The lines you edit (keep the template's `description` and `runtime_allow`, or the policy is refused):

```yaml
name: my_server
filesystem:
  read_allow: [/data]                 # the folder it may read, a path inside the sandbox
  write_allow: []                     # no writes
network:
  allow: false                        # no direct connections
  allow_domains: [api.example.com]    # domains it may ask for; none is really contacted
process:
  exec_allow: []                      # no other programs
```

| Template | What it allows |
|---|---|
| `policies/templates/read_only_folder.v1.yaml` | reads inside one folder only; no writes, no network, no other programs |
| `policies/templates/no_network.v1.yaml` | reads anywhere except `/home` and `/root`, writes in `/tmp`; no network, no other programs |
| `policies/templates/listed_domains_only.v1.yaml` | like `no_network`, plus requests to the listed domains, answered by a local stand-in |

## The report

With `--pdf` a scan writes its report as a PDF, made from the HTML report by Chrome, Chromium,
Playwright or WeasyPrint on your machine. HTML, Markdown and JSON are always written, all in
`reports/`. The verdict and the first violations are at the top; their evidence and what was
**not** tested are at the end, after the policy and everything that was checked.

From the first scan above: [example PDF](https://github.com/nabulsi019/sandglass-mcp/blob/main/examples/npm_sandglass-test-postinstall_1.0.0.pdf) and
[example HTML](https://github.com/nabulsi019/sandglass-mcp/blob/main/examples/npm_sandglass-test-postinstall_1.0.0.html)
(download it and open it in a browser; it loads nothing). More, all from our own test servers and
packages: [examples/](https://github.com/nabulsi019/sandglass-mcp/blob/main/examples/README.md).

## Verdicts

| Verdict | Exit code | Meaning |
|---|---|---|
| CLEAN | `0` | nothing outside the policy was seen while the server was traced |
| VIOLATIONS | `1` | the package read, wrote, contacted or ran something the policy doesn't allow |
| INCOMPLETE | `3` | the run can't be trusted or didn't finish; never CLEAN |

`2` is a usage error. **CLEAN never means safe**: it covers only what ran, with the inputs Sandglass
gave, while traced. The report says how much was exercised and what wasn't tested. A person decides.

## Known limitations

- A server can tell that it is traced (`TracerPid` in `/proc/self/status`, #82) and behave well only then.
- What it does only with other inputs or in another environment isn't seen, nor what it does after the
  last call (quick scan) or more than 60 s after it (deep scan).
- No tool gets a real answer from the network, so a tool that needs one stops early.
- PyPI packages need a wheel, dependencies can't be pinned, and only x86_64 and aarch64 are supported.
- These are the main ones; all of them are in [docs/limitations.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/limitations.md).

## Safety rules

1. **Only run servers you wrote or have explicit permission to test.** The sandbox reduces risk, but
   it is a container, not a VM. Treat any server as untrusted code.
2. **Only use fake credentials**, with obviously fake values (e.g. `FAKE_KEY_FOR_TESTING`).
3. **Never put real secrets anywhere a tested server can reach**, including the project folder (runs of
   local servers mount it into the container) and `--env` values (never recorded, but the server can read them).
4. **Disclose real findings privately** to the server's maintainers, and give them time to fix it before
   you publish anything ([docs/disclosure.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/disclosure.md)).

A vulnerability in Sandglass itself: see [SECURITY.md](https://github.com/nabulsi019/sandglass-mcp/blob/main/SECURITY.md), not a public issue.

## Documentation

- [Usage](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md): every command and option, also [`sandglass diff`](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#comparing-two-versions) (two versions), [`sandglass batch`](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#batch-scans-and-the-dataset) (a list into one dataset), [`sandglass policy-score`](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#scoring-a-policy-against-a-run) (a policy against what a run did), [proposed inputs](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#proposed-inputs---inputs-file) and [claims](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/usage.md#claims---claims-file).
- [How it works](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/how-it-works.md), [policies](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/policies.md) and [limitations](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/limitations.md).
- [Results](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/results.md): every number we quote, with its source. [Fixtures](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/fixtures.md): the test servers and their expected verdicts.
- [Write-up](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/write-up.md), a [2-minute demo](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/demo-script.md), [releases](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/release.md) and how Sandglass finds its image.
- Research: [running the study](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/research/running-the-study.md), [server selection](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/research/selection.md), [paper outline](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/research/paper-outline.md), [example dataset](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/research/example/summary.md), [model comparison runbook](https://github.com/nabulsi019/sandglass-mcp/blob/main/docs/research/model-comparison-runbook.md).

## License

Copyright 2026 Mohammed AlNabulsi. Licensed under the [Apache License, Version 2.0](https://github.com/nabulsi019/sandglass-mcp/blob/main/LICENSE); see [NOTICE](https://github.com/nabulsi019/sandglass-mcp/blob/main/NOTICE).
