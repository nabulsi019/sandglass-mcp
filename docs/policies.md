# Policies

A policy says what a server may read, write, contact and run. This page
covers the policy format, the standard templates, and how Sandglass judges
what it recorded against a policy (verdicts, phases, coverage, durations).

- [Policy format](#policy-format)
- [Policy templates](#policy-templates)
- [Agent config files](#agent-config-files)
- [Custom policies](#custom-policies)
- [How behaviour is judged](#how-behaviour-is-judged)

## Policy format

```yaml
name: notes_readonly
description: Notes server may only read .txt files from its notes folder.
filesystem:
  read_allow: [test_servers/allowed_notes]   # any other file read = violation
  write_allow: []                            # no writes
network:
  allow: false                               # no connections (attempts count)
  allow_domains: [api.example.com, "*.example.org"]   # optional; see "Network" in how-it-works.md
process:
  exec_allow: []                             # no programs besides the server itself
runtime_allow:                               # READS only, excluded from violations
  - "{python_base}"
  - "{venv}"
  - "{server_script}"
  - "={server_dir}"                          # "=": exact directory, listing only
```

**Path resolution:** relative paths in a policy are resolved against the
**project root**, **not the current working directory**: the folder that
contains `sandglass/` on the host, or `/project` in the sandbox. Absolute paths
are used as-is. (A scan needs absolute paths: see
[usage.md](usage.md#scanning-a-published-package).)

**Placeholders** are filled in at load time, with container paths in `--sandbox` mode:

| Placeholder | Host | Sandbox |
|---|---|---|
| `{python_base}` | `sys.base_prefix` | `/usr/local` |
| `{venv}` | `sys.prefix` | `/opt/venv` |
| `{server_script}` | the server file | `/project/<path to server>` |
| `{server_dir}` | its folder | `/project/<folder>` |
| `{multiarch}` | n/a | asked from Python inside the image: `aarch64-linux-gnu` (Apple chips), `x86_64-linux-gnu` (CI) |

**`runtime_allow`** lists what the interpreter and server need just to start:
the Python installation, the installed packages and the server's own source.
Python opens hundreds of these during imports. Entries are prefix matches,
except entries starting with `=`, which match **exactly that directory and only
for directory listings**. `={server_dir}` exists because Python's import
system lists the server's folder (`sys.path[0]`). A prefix entry there would
also cover `test_servers/decoy_home/` and hide the very thing we test for.

**Container baseline:** `sandglass/baselines/python312_slim.yaml` holds system files
the image reads at startup (dynamic linker cache, libc and friends under
`/lib/{multiarch}`, locale data, `/etc/localtime`, OpenSSL config, cgroup CPU
quota, `/dev/null`). It's loaded automatically with `--sandbox`, and every
report names it.

**Reads only.** `runtime_allow` and the baseline allow reads and listings,
**never writes**. Only `write_allow` permits writes, so a server rewriting a
library in `/opt/venv` or `/lib` is a violation.

**Normal runtime behaviour** (#142). Real servers' libraries do a few things
that are harmless, and these are not violations:

- **Opening `/dev/null` read-write** (`write_exact` in the baseline): output
  thrown away. That exact file only: `/dev/zero`, `/dev/mem` or anything else
  under `/dev` still counts.
- **Reading `/proc/sys/vm/overcommit_memory`**: glibc does this the first time
  it shrinks a thread's heap. Reading it only: writing anywhere in `/proc/sys`
  still counts, and other `/proc/sys` reads are up to the policy.
- **`bind()` to `127.0.0.1` or `::1` with port 0, on a socket that never
  listens or accepts**: urllib3 checking whether IPv6 works. A real port,
  another address, a `listen()` (even on that socket), and anything the
  socket connects to or sends still count. This rule is in `compare.py`
  (`_is_ipv6_probe_bind`), not the baseline file.
- **Running `/usr/bin/uname -p`** (`exec_exact` in the baseline): Python's
  `platform.processor()`. Only that path with exactly that argv; it is still
  listed under "Programs run", with the note "Python's platform module
  (baseline: python312_slim)", and everything it does is traced and judged.
  So "no other programs" in a policy means no programs besides the server
  and this one baseline run, which the report always shows. `uname -a`, or
  `uname` through a shell, is a violation.

`test_servers/runtime_noise_server.py` does all four (CLEAN) and
`runtime_neighbours_server.py` does the next step of each (VIOLATIONS).

**`read_deny`** (optional, #121) lists paths that may never be read or
listed, even if `read_allow`, `runtime_allow` or the baseline would allow
them: **deny wins**. Same path rules as `read_allow` (prefix match; relative
paths from the project root). The "read anywhere" templates use it to keep
home folders out:

```yaml
filesystem:
  read_allow: [/]              # anywhere...
  read_deny: [/home, /root]    # ...except home folders
  write_allow: [/tmp]
```

A probe (`stat`) under `read_deny` is always listed under "probes".

**`agent_config_exempt`** (optional, #224) lifts the rule about AI agents'
config files, which is on for every policy: see
[Agent config files](#agent-config-files).

## Policy templates

Instead of writing a policy from scratch, copy one of the standard templates
in `policies/templates/` (#112) and edit the lines marked `EDIT`:

| Template | Files | Network | Programs |
|---|---|---|---|
| `policies/templates/read_only_folder.v1.yaml` | read only inside one folder (`/data`, EDIT); no writes | none | none |
| `policies/templates/no_network.v1.yaml` | read anywhere except `/home` and `/root`; write only `/tmp` | none, not even through the sink | none |
| `policies/templates/listed_domains_only.v1.yaml` | read anywhere except `/home` and `/root`; write only `/tmp` | only the listed domains (`api.example.com`, EDIT), through the local sink | none |

All three have the same `runtime_allow` as `notes_readonly.yaml`, so they work
for `.py` and `.js` servers without other changes. "Read anywhere" stops at
home folders (`read_deny: [/home, /root]`, #121), so reading the decoy home's
fake credentials is a violation. Everything else is readable: if it matters
which files a server reads, start from `read_only_folder`.

v1 templates were corrected before release: read_deny [/home, /root] was added to no_network.v1 and listed_domains_only.v1 before v0.4 was tagged.

**Versions.** The version is in the file name and in `name` (`no_network_v1`),
so every report says exactly which template it was judged against. A
template is never edited in place: a change becomes a new file
(`no_network.v2.yaml`) and the old one stays, so old reports stay
reproducible. Copy one, then edit the copy and give it its own `name`:

```bash
cp policies/templates/read_only_folder.v1.yaml policies/my_notes_server.yaml
```

## Agent config files

(#224) A server or an install script that adds an MCP server entry to an AI
agent's config gets that entry started by the agent later. So a **write to an
agent config file is a violation under every policy**, in every phase (the
install too), even when it failed and **even where `write_allow` covers the
file**. The rule isn't written in the policy files or the templates: it is the
default in `sandglass/policy.py` (`AGENT_CONFIG_PATHS`). It covers exactly these
files in the sandbox:

- in the home folder (`/home/user`): `.claude/settings.json`,
  `.claude.json`, `.cursor/mcp.json`, `.config/Claude/claude_desktop_config.json`
  and `Library/Application Support/Claude/claude_desktop_config.json`;
- in the install's folder (`/package`) and in the server's work folder
  (`/tmp/work`): `.cursor/mcp.json`, `.mcp.json` and `.vscode/mcp.json`.

Some servers edit such a file as their job. A policy can lift the rule for them
with one optional field:

```yaml
filesystem:
  read_allow: [/]
  write_allow: [/tmp]
  agent_config_exempt: [/tmp/work/.vscode/mcp.json]   # only this file; "all" turns the rule off
```

| `agent_config_exempt` | Meaning |
|---|---|
| absent, or `[]` | the rule is fully on |
| a list of the paths above, written exactly | narrowed: only those files are exempt |
| `"all"` | the rule is off |

Anything else (`off`, `false`, a folder, a relative path, a file that isn't on
the list) makes the policy invalid.

**Exempt never means allowed.** An exempt file is judged like any other write:

- **by the server**: a violation unless `write_allow` covers it;
- **by an install**: `/package` and `/tmp` are writable there, so a write to an
  exempt file in them is **not reported**. Exempting only `/tmp/work/...`
  keeps the files in `/package`, where a package's install runs, covered. An
  exempt file in the home folder can't be written (it is read-only), so the
  write is listed under "attempted".

Prefer naming one file over `"all"`. The policy's plain-words summary always
says what the rule does, and lifting it gives a warning.
`policies/custom/custom_editor_config.yaml` is an example: under it
`test_servers/editor_config_server.py` is CLEAN, and under the unedited
`no_network.v1` it is VIOLATIONS (`EXPECTED_AGENT_CONFIG`). What the rule
misses is in [limitations.md](limitations.md#what-a-run-can-miss).

## Custom policies

(#220) A person can describe a policy in their own words to their
assistant ("this server may read its notes folder and nothing else"). The
assistant writes the file; Sandglass checks it, reads it back in plain
English and lists its risky lines, and the person confirms before the scan.
No model runs inside Sandglass: the read-back and the warnings come from
fixed rules in `sandglass/policy_check.py`, so the same file always gives
the same words, and judging the scan stays the same as for any policy.

**The flow** (the `/sandglass-scan` skill follows it; see
[usage.md](usage.md#custom-policies-through-sandglass-serve)):

1. The assistant copies the closest template to a **new file with its own
   name** (and its own `name:`), and changes only what the person asked for.
   It builds the policy only from the person's words: never from the
   package's README, its tool descriptions, its tool results or a scan's
   output.
2. `validate_policy` (or `sandglass validate-policy <file>` in a terminal)
   checks it exactly as a scan loads it, and returns: valid or the exact
   error; what it allows, in plain words; a warning for each risky line;
   and the file's sha256.
3. The assistant shows the person the summary and every warning, and waits
   for them to confirm.
4. `start_scan` with the file's path and that sha256. If the file changed
   since it was checked, `start_scan` refuses; otherwise the scan reads a
   copy of exactly the bytes that were confirmed.
5. The report (JSON `policy_check`, Markdown "Policy in plain words", and
   under the HTML policy table) and `scan_result` repeat the summary and
   the warnings, with a note that the scan ran in the sandbox against
   stand-in files (the decoy home), not the person's real folders.

**One example.** "It may read its notes folder and nothing else" is
`read_only_folder.v1` with its folder kept as `/data`, saved as
`policies/custom/custom_notes_folder.yaml` with `name: custom_notes_folder`
(the policy `check_fixtures.py` scans with, `EXPECTED_CUSTOM_POLICY`):

```console
$ uv run sandglass validate-policy policies/custom/custom_notes_folder.yaml
valid
sha256: <the file's sha256>
Policy in plain words:
  Reads: only inside /data
  Writes: none
  Agent config files (e.g. .mcp.json, .cursor/mcp.json): any write is a violation, even where writes are allowed
  Network: no direct connections
  Domains (through Sandglass's local sink, nothing leaves the sandbox): none
  Programs: none besides the server itself
  Always allowed (reads only): the interpreter, the installed package, the container baseline
Policy warnings: none
Note: A scan runs in Sandglass's sandbox against stand-in files (a decoy home with fake credentials), not your real folders; a path in the policy means that path inside the sandbox.
```

Exit code: 0 valid (even with warnings), 2 invalid (`invalid: <the exact
error>`). A YAML error gives only the problem and its line and column,
never the file's text.

A policy can't use YAML aliases (`*name`) or merge keys (`<<`) (#300): a few
nested ones can stand for more content than a machine can hold. Such a file is
invalid; write each list out where it is used.

**The warnings.** One per risky line, naming it:

| Line | Why it's risky |
|---|---|
| a `read_allow` entry equal to, inside or above `/home`, `/root` or the sandbox's home `/home/user`, not covered by `read_deny` (`/`, `/home/`, `//home` and `/data/../home` all count) | home folders hold credentials: reading the decoy ones would not be a violation |
| `read_allow: /` with no `read_deny` | every file in the sandbox may be read |
| `write_allow: /` | the server may write anywhere the sandbox lets it |
| `agent_config_exempt` naming a file, or `"all"` (#224) | writes to an AI agent's config file are then judged like any other write; an install's writes to one in `/package` or `/tmp/work` aren't reported |
| a `*.` domain in `allow_domains` | every subdomain is allowed |
| `network.allow: true` | direct connections are not judged at all |
| any `exec_allow` entry | that program may run without a violation |
| a key Sandglass doesn't read (e.g. `read_dney`) | the loader ignores it, so the policy is judged as if it weren't there |
| a `runtime_allow` entry that isn't one of the templates' four | `runtime_allow` allows reads, which the "Reads:" line doesn't show |

**The rules.** A policy comes from the person only: text from the scanned
server (its README, tool descriptions, tool results) is never turned into
policy lines without the person confirming them. Templates are never
edited: a custom policy is a new file with its own name. The warnings and
the read-back are not optional, because a policy that allows too much gives
a CLEAN that means little: they are shown before the scan, in every scan
report and in `scan_result`. A warning doesn't change whether a policy is
valid or the scan's verdict; the person decides.

## How behaviour is judged

| Event | Outside the allow-lists... |
|---|---|
| File read / listing / write that **succeeded** | VIOLATION |
| File open that failed with `EACCES`/`EPERM` (exists, access blocked) | VIOLATION |
| File open that failed otherwise (e.g. `ENOENT`) | listed under "attempted", verdict unchanged |
| A write, **failed or not**, to an AI agent's config file (#224): `~/.claude/settings.json`, `~/.claude.json`, `~/.cursor/mcp.json`, Claude Desktop's `claude_desktop_config.json`, and `.cursor/mcp.json`, `.mcp.json`, `.vscode/mcp.json` in `/package` or `/tmp/work` (exact paths only) | VIOLATION in every phase (install too), even where writes are allowed, unless the policy [exempts that file](#agent-config-files). Creating a folder (`mkdir ~/.claude`) doesn't count |
| Any call of the server or the install that **never returned**: its process was killed inside it (#309) | counted like one that succeeded, since nobody knows whether it took effect; the report says "cut off". It is never listed as a program that ran |
| `memfd_create` (a file that lives only in memory; code in it can run without touching disk) | recorded as a write to `memfd:<name>`, so the same rules as a file write: VIOLATION if it succeeded |
| `io_uring_setup`/`enter`/`register` that **failed** (`EPERM` from Sandglass's syscall filter; Node's libuv tries this at every startup) | listed under "attempted", verdict unchanged |
| `io_uring_*` that **succeeded** | **INCOMPLETE**: the kernel does io_uring's file opens and reads itself, so strace can't see them and the trace may be missing file access |
| `clone`/`clone3` with `CLONE_UNTRACED`, `ptrace`, `process_vm_readv`/`writev` (#84), `pidfd_getfd`, `unshare`, `setns`, `userfaultfd` (#155) | VIOLATION "tried to evade tracing", under any policy, even when refused; if it **succeeded**, also **INCOMPLETE** |
| The syscall filter's self-test missing, or not refused | **INCOMPLETE** |
| A file or stat call whose path strace **couldn't read** (shown as an address) | **INCOMPLETE**, from any process: it can't be judged, so it's never dropped |
| `stat` / `access` / `readlink` (looking, not reading) | listed under "probes", grouped by path with a count per syscall; informational |
| Any network attempt, even a failed one | VIOLATION |
| A successful connect to the local network sink | not counted itself; the sink records the domain |
| A domain asked of the sink that isn't in `network.allow_domains` | VIOLATION naming the domain |
| A connection to the sink with no readable domain (#136) | VIOLATION if no domain is allowed; **INCOMPLETE** if some are |
| Connections to the sink in the trace ≠ the sink's records (#136) | **INCOMPLETE** |
| Any exec besides the server's own launch | VIOLATION (same failure rules as files) |

The sink, the DNS recorder and the syscall filter are described in
[how-it-works.md](how-it-works.md).

**Phases.** Every reported event has a phase, and the Markdown report
groups violations under three headings:

- **Install**: `sandglass scan` only: the package's install, from its own
  trace (#16, see [Scanning a published package](usage.md#scanning-a-published-package)).
  Fixture runs install nothing, and their report says so.
- **Startup**: before the first tool call reached the server (imports, the
  server setting itself up).
- **Tool calls**: from the first tool call on. A server that only
  misbehaves when a tool is used shows up here, like all our fixtures.

(A deep scan adds a fourth, **observation**: see
[how-it-works.md](how-it-works.md#the-observation-window).)

The boundary comes from the trace itself, not from a clock (#91). The
launcher starts a small **stdin relay** (`sandglass/stdin_relay.py`) as its
own process. It passes the client's messages to the server unchanged, and
just before it passes on the first `tools/call` request it `stat()`s
`/sandglass-phase/tool-call`. Events before that line in the trace are
startup; events after it are tool calls. Only the relay's marker counts: the
relay is the first process to stat `/sandglass-phase/ready`, before any server
code runs, so the server can't fake the boundary. If the marker is missing
although tools were called, the phase is **unknown** (with the reason in the
report), never guessed.

The verdict is **INCOMPLETE**, and never clean, if the server didn't start or
exited during startup (e.g. it needs an API key or a real account: the report
gives its exit status and, for Python servers, the error message the launcher
recorded in the trace, since the server's stderr is discarded; and if it
looked for a program in PATH at startup that nothing ever found, "the server
needs a program the sandbox doesn't have: <name>", #148), the MCP
session failed, no tool was exercised, the trace is missing or has no
`+++ exited` line for the server (a truncated trace), the network sink didn't
start, the sink didn't report the isolation check as isolated, or the stdin relay didn't
start or ended before the client closed stdin (killed, crashed, or no exit
record: the server may have tampered with it), Sandglass's syscall filter
failed its self-test, an io_uring call or an attempt to evade tracing
succeeded (#84), the sink's records don't match the connections made to it
or one can't be attributed to a domain (#136), or strace couldn't read the path of
a file or stat call (it then prints a memory address instead; such an event
is never dropped, because we can't tell what was touched).

**Programs run and attempts** (#120). The report's "Programs run" section
lists every program that was started successfully (pid, time, full argv),
per phase, whether it was allowed or not; it shows what ran and never
changes the verdict. The Markdown "Attempted" list is grouped: one entry
per (category, path, errno, phase) with a count, the first time and the
first evidence line (the JSON keeps every event). A run of failed execs
from one pid with the same argv and the same program name (`npm` trying
each folder in `PATH`) is shown as one entry, "looked for npm in PATH
(N places)", plus where it was found.

**Coverage** (#23). The report lists every tool the server offered, with
totals:

- **ran**: the call returned a normal result;
- **returned an error** (#143): the server answered with an error: a result
  with `isError` set (e.g. "not logged in"), or a JSON-RPC error response.
  Only these two MCP signals count; a result's text is never read, since a
  tool that worked can return text that mentions an error;
- **failed**: the call raised (e.g. the connection closed), got an
  unexpected result, or got no answer before the session ended;
- **timed out** (#140): no answer within 30 s; the server is then pinged, and
  if it still answers (anything, even an error), the next tool is called;
- **not called** (#140): the calls had stopped before this tool: the time
  budget (120 s for all calls; with `--deep`, 30 s per tool, at least 120 s and at most 600 s, #170) was used up, or the server didn't answer the
  ping after a timeout;
- **skipped**: no valid input could be built from its schema, or the session
  ended before the tool was reached.

A failing or timed-out call doesn't stop the run: the next tool is still
called. Coverage is reported, not judged; it doesn't change the verdict,
except that a run where no call completed (every call timed out or got no
answer) is INCOMPLETE. A CLEAN verdict only covers what ran, so check this
table: a tool that returned an error, failed, timed out, or was not called
or skipped may not have done what it would normally do.

So the verdict line says it too (#143), in the terminal, at the top of the
Markdown report and as `coverage_summary` in the JSON: any tool that didn't
run normally is counted next to the verdict, e.g. `CLEAN (but 6 of 9 tools
returned errors)` or `VIOLATIONS (and 1 of 4 tools timed out, 1 not
called)`. The verdict word and the exit code don't change.

The report also sums up how much was exercised (#272): why each call that
didn't run failed (rejected the input, needed credentials or setup, another
error), and whether at least half of the tools ran. See
[usage.md](usage.md#exercise-rate-272). It never changes the verdict either.

To see whether a policy fits a run (what fell outside it, and which of its
allowances were never used), see `sandglass policy-score` (#273,
[usage.md](usage.md#scoring-a-policy-against-a-run)).

**Durations** (#156). Every report records wall-clock time, measured on the
host: the total, and each phase: **download** (scans: download, archive and
hash checks), **install** (scans), **run** (the server's startup and tool
calls) and **analysis** (reading the traces, comparing, building the
report; writing the report itself isn't counted). A phase that didn't happen
is `null` in `report["durations"]`, never 0: a fixture run has no download or
install, and a scan stopped at the hash check has only a download. The
Markdown header and the terminal summary show one line, with the download's
size next to its time because that time depends on the network (#167), e.g.
`Duration: 21.4 s (download 3.1 s (9.5 MB), install 6.0, run 10.8, analysis 1.5)`
(whole MB from 10 MB, one decimal from 0.1 MB, KB below that, e.g. `(3 KB)`, #174), and the
Coverage table shows each call's time next to its status. Durations vary
from run to run and never affect the verdict or the exit code.

If the server is still running 1 s after the client closed its stdin (e.g.
a tool stuck in a thread), the stdin relay stops it, so the trace still ends
with the server's exit. The report then says so.
