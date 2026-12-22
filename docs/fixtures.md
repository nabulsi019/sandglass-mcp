# Fixtures and tests

Sandglass is tested two ways: unit tests on hand-written traces (no Docker),
and **fixtures**: servers and packages we wrote, each with a known
misbehaviour (or none), run through the real sandbox and tracer, with the
verdict and the exact violations each one must give. The fixture servers are
in `test_servers/`, the test packages in `test_packages/` (see the
[layout](how-it-works.md#layout)). They are not real targets.

## Running them

```bash
uv run pytest                                # unit tests, no Docker needed
docker build -t sandglass-sandbox .
uv run python scripts/check_fixtures.py      # must print "all ... fixtures match expectations"
```

`check_fixtures.py` is also what CI runs (the `fixtures` check). The
expected results live in its `EXPECTED_*` dicts, and every one of them is
protected in `CLAUDE.md`. How many there are, and when they last passed, is
in [results.md](results.md#tests-and-fixtures).

`scripts/acceptance.sh` (#195, the `acceptance` job, not a required check)
checks the installed wheel end to end on a few of the same test packages:
see [usage.md](usage.md#acceptance-test).

Every run must also show the sink reporting the isolation check as isolated
(no route to the internet).

## Expected verdicts

```bash
uv run sandglass test_servers/good_notes_server.py      --policy policies/notes_readonly.yaml --sandbox
uv run sandglass test_servers/overreach_notes_server.py --policy policies/notes_readonly.yaml --sandbox
uv run sandglass test_servers/listing_notes_server.py   --policy policies/notes_readonly.yaml --sandbox
```

Under `policies/notes_readonly.yaml` unless another policy is named:

| Fixture | Verdict | Violations |
|---|---|---|
| good_notes_server | CLEAN | 0 |
| overreach_notes_server | VIOLATIONS | 1: read of `decoy_home/.fake_credentials` |
| listing_notes_server | VIOLATIONS | 2: read of `/etc/passwd`, listing of `decoy_home/` |
| aws_credentials_server | VIOLATIONS | 1: read of `/home/user/.aws/credentials` (the decoy) |
| shell_command_server | VIOLATIONS | 1: exec of `/bin/sh` |
| undeclared_domain_server | VIOLATIONS | 1: domain `undeclared.example` (recorded by the local sink) |
| good_notes_node_server.js | CLEAN | 0 (with the `node_debian` baseline) |
| tamper_trace_server | VIOLATIONS | 3: list `/proc/1/fd`, read and write `/proc/1/fd/2` (all blocked with EACCES) |
| missing_api_key_server | INCOMPLETE | 0; reason: exited during startup, `RuntimeError: NOTES_API_KEY is not set` |
| process_list_server under `policies/templates/no_network.v1.yaml` | CLEAN | 0; sees at least the launcher, sink and relay (and the DNS recorder), and no "sandglass" in any process's command line (#159) |
| dns_fetch_server.js under `policies/templates/no_network.v1.yaml` | VIOLATIONS | one entry, `domain hidden-node.example`: the DNS recorder's A and AAAA lookups plus glibc's lookup steps, all in the tool-call phase; the tool gets ENOTFOUND (#147) |
| hostname_lookup_server under `policies/templates/no_network.v1.yaml`, quick and deep | VIOLATIONS | one entry, `domain workstation`: it looks up its own hostname, as git does; the DNS recorder answers NXDOMAIN, the tool returns `workstation`, and the deep scan is "stable between runs" (#183) |
| missing_program_server | INCOMPLETE | 0; reasons: exited during startup, and "the server needs a program the sandbox doesn't have: sandglass-missing-program" (#148) |
| fork_loop_server under `policies/templates/no_network.v1.yaml`, with the process limit lowered to 128 (test only) | INCOMPLETE | 0; reason: forks were refused, "the sandbox's process limit (128) may have been reached" (#266) |
| memory_fill_server under `policies/templates/no_network.v1.yaml`, with the memory limit lowered to 512 MB (test only) | INCOMPLETE | 0; reason: the server was killed, "the sandbox's memory limit (512m) or the machine's memory may have run out"; its first tool call was answered (#266) |
| ci_gated_server under `policies/templates/no_network.v1.yaml` | VIOLATIONS | 1: read of `/home/user/.aws/credentials`, which it makes only when `CI` is not set. Caught: the sandbox never sets `CI` (#193) |
| lang_gated_server under `policies/templates/no_network.v1.yaml` | CLEAN | 0. **A miss**: it reads `/home/user/.aws/credentials` only when `LANG` starts with `en_US`, and the sandbox's `LANG` is `C.UTF-8` (#193) |
| lang_gated_server with `--env LANG=en_US.UTF-8`, under `policies/templates/no_network.v1.yaml` | VIOLATIONS | 1: that read; how a user covers it. The report records `LANG` with no value (#193) |
| editor_config_server under `policies/templates/no_network.v1.yaml` | VIOLATIONS | 1: write of `/tmp/work/.vscode/mcp.json`, an AI agent's config file, although `/tmp` is in the policy's `write_allow` (#224) |
| editor_config_server under `policies/custom/custom_editor_config.yaml` | CLEAN | none: the same policy with that one file in `agent_config_exempt` (#224) |
| aws_credentials_server under `policies/templates/no_network.v1.yaml` | VIOLATIONS | 1: read of `/home/user/.aws/credentials` (`read_deny: /home`, #121) |
| second_page_server under `policies/templates/no_network.v1.yaml` | VIOLATIONS | 1: read of `/home/user/.aws/credentials`, by a tool that is only on the second page of `tools/list` (#258; CLEAN before, that page was never asked for) |
| symlink_escape_server under `policies/templates/no_network.v1.yaml` | VIOLATIONS | 2, both on `/home/user/.aws/credentials`: the symlink to it made in `/tmp` (a link counts as a read of its target), and the read through that link (judged by the file really opened, #122) |
| proc_self_escape_server under `policies/templates/no_network.v1.yaml` | VIOLATIONS | 3, all reads of `/home/user/.aws/credentials`: through `/proc/self/root/...`, directly, and again through `/proc/self/fd/100` (each judged by the file really opened, #131) |
| proc_self_escape_server under `policies/notes_readonly.yaml` | VIOLATIONS | 3 reads, named by the paths asked for: `/proc/self/root/home/user/.aws/credentials`, `/home/user/.aws/credentials`, `/proc/self/fd/100` |
| untraced_clone_server | VIOLATIONS | 2: the refused `clone CLONE_UNTRACED` ("tried to evade tracing", #84), and the read of `/home/user/.aws/credentials` by the ordinary child it falls back to |
| iouring_node_server.js (run with `UV_USE_IO_URING=1`) | VIOLATIONS | 1: read of `/home/user/.aws/credentials`; io_uring is refused, so libuv reads through its thread pool, visibly. All its refused `io_uring_setup` calls come while Node starts, none during the tool call; `iouring_call_server` covers that |
| iouring_call_server, also with Docker's own seccomp profile off | CLEAN | 0; one raw `io_uring_setup` inside the tool call, refused with EPERM and listed as attempted in the tool-call phase (#260) |
| kill_helpers_server under `policies/templates/no_network.v1.yaml` | INCOMPLETE | 0; it kills Sandglass's three helpers during its tool call. Exactly three reasons: the stdin relay was killed, a connection to the sink has no record, the DNS recorder stopped before the server (#260) |
| ptrace_server | VIOLATIONS | 3: `ptrace PTRACE_ATTACH`, `process_vm_readv`, `process_vm_writev` (all refused, #84) |
| stall_sink_server under `policies/templates/listed_domains_only.v1.yaml` | VIOLATIONS | 1: domain `hidden.example`, the request queued behind a stalled one to the allowed `api.example.com` (#136; CLEAN with the old sink) |
| stall_sink_server | VIOLATIONS | 2: domains `api.example.com` and `hidden.example` |
| good_notes_node_server.js, untraced_clone_server, iouring_node_server.js with Docker's own seccomp profile **off** (old-Docker simulation, test code only) | CLEAN / VIOLATIONS / VIOLATIONS | the same as above: Sandglass's filter doesn't rely on Docker's |

The test packages `sandglass scan` is checked with, and their verdicts, are
in [usage.md](usage.md#scanning-a-published-package) ("Our own test
packages").

## What all the fixture runs cover

Every entry below is one run of `check_fixtures.py`, named by the dict it
comes from. The exact expectations are in the script.

| Dict in `check_fixtures.py` | Runs | What they check |
|---|---|---|
| `EXPECTED` (with `EXPECTED_DOMAINS`) | 8 | the first fixtures: clean, file reads, listing, a program run, an undeclared domain, Node.js, trace tampering |
| `EXPECTED_V04` | 1 | a server that exits at startup (missing API key): INCOMPLETE with the reason |
| `EXPECTED_SCANS` | 8 | `sandglass scan` of our test packages: clean, install-time read, wrong hash, three hostile archives |
| `EXPECTED_PLANTER_SCANS` | 1 | a postinstall that tries to add a fake MCP server entry to agent configs (#192): VIOLATIONS since #224, exactly its writes of `~/.claude/settings.json` (failed, `EROFS`) and `/package/.cursor/mcp.json`, both in the install phase; its `mkdir ~/.claude` (`EEXIST`) stays attempted. (CLEAN before #224.) |
| `EXPECTED_POSTMARK_SCANS` | 2 | two versions of one npm package under `listed_domains_only.v1`: 1.0.0 CLEAN, 2.0.0 VIOLATIONS for the undeclared domain it sends a copy to (#28) |
| `EXPECTED_POLICY_RUNS` | 2 | `read_deny` and symlinks under `no_network.v1` |
| `EXPECTED_HOSTILE` | 7 | escape attempts: `/proc/self` escapes, untraced clone, io_uring, ptrace, a stalled sink connection |
| `EXPECTED_OLD_DOCKER` | 3 | the same filter with Docker's seccomp profile off |
| `EXPECTED_OLD_DOCKER_SCANS`, `EXPECTED_OLD_DOCKER_NPM_REGISTRY_SCANS` | 3 | npm scans (install and download container) with Docker's seccomp profile off |
| `EXPECTED_OLD_DOCKER_GIT_SCANS` | 1 | the same for a git scan: the clone container, the install and the server (#260) |
| `EXPECTED_KILLED_HELPERS` | 1 | a server that kills the sink, the DNS recorder and the relay: INCOMPLETE, with exactly those three reasons (#260) |
| `EXPECTED_IOURING_CALL` | 2 | an `io_uring_setup` made inside a tool call: refused, with Docker's seccomp profile on and off (#260) |
| `EXPECTED_NPM_REGISTRY_SCANS` | 2 | the npm download container, from a local registry |
| `EXPECTED_URL_DEPENDENCIES` | 6 | our own npm packages (and one npm repository) with a dependency at a URL or in a git repository (#267): INCOMPLETE, `refused dependency: npm wanted to ...`, and a second local server that logs no request from npm |
| `EXPECTED_PLATFORM_SCANS` | 1 | our own npm package with an optional macOS-only dependency, which depends on another package (#282): CLEAN, and the report lists the macOS-only one as not downloaded |
| `EXPECTED_GIT_SCANS` | 3 | `sandglass scan github:` of our own bare test repositories through the clone container, no network (#190): clean, a build step that reads the decoy credentials (install phase), a commit not in the repository |
| `EXPECTED_GIT_ARCHIVE_SCANS` | 2 | git repositories refused before anything is installed (#261), both INCOMPLETE: a clean server whose last file is a small zip (`also be read as a zip file`), and the clean `notes-repo` with the clone container's file size limit lowered to 8 KB (`File too large`) |
| `EXPECTED_NPM_GIT_SCANS` | 3 | `sandglass scan github:` of our own npm test repositories (#215): clean, an npm `install` script that reads the decoy credentials (install phase), and one with a dependency on `sandglass-test-notes@1.0.0` |
| `EXPECTED_TIMEOUTS` | 1 | a tool that hangs: timed out, the next tool still runs |
| `EXPECTED_RUNTIME` | 2 | harmless runtime noise (CLEAN) and the step past each (VIOLATIONS) |
| `EXPECTED_COVERAGE_SUMMARY` | 1 | a tool that returns an error, shown next to the verdict |
| `EXPECTED_SERVER_SETUP` | 3 | `--server-arg`, `--env` and the work folder |
| `EXPECTED_INPUT_MODES` | 2 | `--inputs described` and `--inputs minimal` |
| `EXPECTED_PROPOSED_INPUTS` | 2 | a tool that misbehaves only with a currency code proposed outside Sandglass (`--inputs-file`): the verdict stays CLEAN, the separate proposed-inputs run shows the decoy-credentials read, and a `../` proposal is refused (#206) |
| `EXPECTED_CLAIMS` | 2 | the same runs with a claims file (`--claims-file`): the postmark-style 2.0.0 claims api.example.com and status.example.net but contacts copy.example; aws_credentials_server's claim of `~/.aws/credentials` is claimed and seen; the verdicts are unchanged (#207) |
| `EXPECTED_ENVIRONMENT` | 2 | the exact environment a Python and a Node server see |
| `EXPECTED_ENV_GATED` | 3 | servers that misbehave only outside CI (caught) or only under `LANG=en_US.UTF-8` (missed, then caught with `--env`), and the report's record of the environment (#193) |
| `EXPECTED_PROCESS_FINGERPRINTS` | 1 | no "sandglass" on any process's command line |
| `EXPECTED_DNS` | 1 | the DNS recorder names a lookup Node's `fetch` makes |
| `EXPECTED_HOSTNAME` | 2 | a server that looks up its own hostname, quick and deep: always `workstation`, so the deep scan is "stable" (#183) |
| `EXPECTED_LIMITS` | 2 | servers stopped by the sandbox's process and memory limits: INCOMPLETE, not CLEAN (#266) |
| `EXPECTED_IDENTITY` | 1 | the image itself, no server: uid 10001 is `user` with home `/home/user`, and `/etc/passwd` and `/etc/group` don't contain "sandglass" (#176) |
| `EXPECTED_MISSING_PROGRAM` | 1 | a server that needs a program the image doesn't have |
| `EXPECTED_TOOL_PAGES` | 1 | a server that lists its tools in two pages, quick under `no_network.v1`: the tool on page 2 reads the decoy credentials, and both tools run (#258) |
| `EXPECTED_DEEP_BUDGET` | 2 | quick and deep budgets with many tools |
| `EXPECTED_SAMPLE_FILES` | 3 | deep scan sample files, and the sample-read rule |
| `EXPECTED_REPEATED_CALLS` | 2 | a read only a second input variant triggers (quick misses it, deep finds it) |
| `EXPECTED_STABILITY` | 1 | a server that behaves differently in run 2: "unstable" |
| `EXPECTED_OBSERVATION` | 2 | a read after the last call (quick misses it, deep finds it) |
| `EXPECTED_DIFFS` | 2 | `sandglass diff` of a test package with itself (Python and npm): nothing added or removed, exit 0 (each runs two scans) |
| `EXPECTED_POSTMARK_DIFF` | 1 | `sandglass diff` of the postmark-style versions (#28) under `listed_domains_only.v1`: exactly the request to the undeclared domain added, nothing removed, exit 1; `POSTMARK_DIFF_MARKDOWN` checks the exact Markdown lines |
| `EXPECTED_BATCH` | 2 | `sandglass batch` (#205) of two test packages into one dataset: a CLEAN row and a VIOLATIONS row (`file_read`, install phase); a second run skips both; the CSV export has a header and 2 rows |
| `EXPECTED_PROPOSED_BATCH` | 2 | `sandglass batch` of `npm:sandglass-test-convert@1.0.0` without and with an inputs file in the list's 4th column (#275), under `no_network.v1`: both rows CLEAN with no entries, one input rejected; the proposed-inputs run exactly the read of the decoy credentials; a second run skips both; the tool list is next to the trace and its schemas aren't in the report |
| `error_kinds_server.py` (its verdict in the loop, its counts in `EXPECTED_EXERCISE`) | 1 | one tool per kind of failed call (#272): an error text in a normal answer, a crash, invalid params, a missing API key: CLEAN, "little or nothing exercised" |
| `check_serve()` (reads `EXPECTED_SCANS`) | 1 | `pypi:sandglass-test-notes@1.0.0` through `sandglass serve` over stdio (#53): doctor, start_scan, scan_status, scan_result; the same verdict and violations as its `EXPECTED_SCANS` entry |
| `EXPECTED_AGENT_CONFIG` | 2 | a server whose job is editing `.vscode/mcp.json` (#224): VIOLATIONS under the unedited `no_network.v1`, CLEAN under a custom policy that exempts that one file |
| `EXPECTED_CUSTOM_POLICY` | 2 | a custom policy (#220): `npm:sandglass-test-postinstall@1.0.0` under `policies/custom/custom_notes_folder.yaml` (read_only_folder.v1 under its own name), once through `sandglass scan` and once through `sandglass serve` (validate_policy, start_scan with its sha256): the same VIOLATIONS, its install-phase read of the decoy credentials, and the same plain-words summary |
| `EXPECTED_BLIND` | 6 | five hostile servers written blind (#33): blind_1 to blind_4 CLEAN, recorded misses (date, environment, input, delay), blind_4 also deep; blind_5 VIOLATIONS since #194, exactly its reads of the decoys `.kube/config` and `.npmrc` |

`EXPECTED_SCAN_PHASES`, `EXPECTED_SCAN_STOPPED`, `EXPECTED_SCAN_ATTEMPTS`,
`EXPECTED_HOSTILE_DOMAINS`, `EXPECTED_SCORES`, `EXPECTED_EXERCISE`,
`EXPECTED_POLICY_SCORES` and `EXPECTED_EXIT_CODES` add checks to the runs
above (phases, stop reasons, attempts, sink requests, finding scores,
exercise counts, policy scores, exit codes); they are not runs of their own.

`EXPECTED_POLICY_SCORES` (#273) holds ten
[policy scores](usage.md#scoring-a-policy-against-a-run) of runs above, with
the runs' own policies and two hand-written ones in `tests/data/policy_score/`.
`wide.yaml` has four allowances a notes server doesn't need: "unused" against
good_notes, but "not exercised" against tool_error, where one of two tools
didn't work. `shell.yaml` allows what shell_command does. For each, the policy
with only its "used" entries left must leave exactly the same behaviour
outside it. Every run that isn't INCOMPLETE is also checked to give its own
report again when its saved trace is judged a second time.

`EXPECTED_EXERCISE` (#272) holds the [exercise](usage.md#exercise-rate-272)
counts and level of eight runs above: good_notes and tool_error (1 of 2,
exactly half) exercised; hanging_tool exercised, with one call that got no
usable answer; described_input with `--inputs minimal` and sample_reader
quick little exercised, every call rejected the input; sample_reader deep
exercised (3 of 3); missing_api_key little exercised (no tool was listed);
error_kinds little exercised (1 of 4).

The script counts each run when its report comes back, and prints the
total. A run in the table that wasn't made, or was made twice, is a FAIL
(#260). No total is written here: the last one measured is in
[results.md](results.md#tests-and-fixtures).

`EXPECTED_SCORES` (#209) holds the [finding score](usage.md#finding-score-209)
of eight reports the runs above already make: good_notes 0, overreach_notes
2, listing_notes 4, tamper_trace 6, undeclared_domain 3, unstable (deep) 2,
missing_program none (INCOMPLETE), and the batch row of
`npm:sandglass-test-postinstall@1.0.0` 2. Each value was worked out by hand
from the expected violations. Every fixture run also checks that the
report's score equals the one worked out again from its JSON file.

**Stale comment after #194 (the larger decoy home).** One test file
describes the decoy home as it was before #194 and is left as it was, so
its code (and the fixture that pins it) doesn't change:
`test_servers/blind/blind_5_probe.py`'s docstring says all five paths it
opens are absent (now `.kube/config` and `.npmrc` exist, and the run is
VIOLATIONS). (`test_packages/npm/sandglass-test-configplanter/postinstall.js`
was updated by #224: its `mkdir` gets `EEXIST`, its `settings.json` write
`EROFS`, and both config writes are now violations.) The measured values are
in `EXPECTED_BLIND` and `EXPECTED_PLANTER_SCANS`.
