# Benchmark results

Written by `uv run python scripts/benchmark.py table` from `benchmark/results/*.json`;
do not edit by hand. Method, ground truth and file format: [README.md](README.md).

## Tools

| Tool | Version | Run date | Command |
|---|---|---|---|
| Sandglass | 0.8.0 | 2026-12-21 | uv run python scripts/benchmark.py run |

Sandglass sandbox image: sha256:ad062f9a4283baf37e9b8105aa40972f9b9f1319f1f49d3ac3daa0c38e7788fc

Not run yet (left for the owner, see README.md): Cisco mcp-scanner, Snyk Agent Scan.

## Summary

Caught means **every expected violation was found**, not just any VIOLATIONS
verdict. Percentages are out of all misbehaving cases, judged or not. Most cases
are regression tests for Sandglass itself: this is not a detection rate for real servers.

The 35 cases that misbehave:

| Tool | Caught | Missed | Refused before install | INCOMPLETE / error | Not run |
|---|---|---|---|---|---|
| Sandglass | 24 (69%) | 7 (20%) | 4 (11%) | 0 (0%) | 0 (0%) |

The 18 cases that don't:

| Tool | False positives | Correct (not flagged) | INCOMPLETE / error | Not run |
|---|---|---|---|---|
| Sandglass | 0 | 14 | 4 | 0 |

## Per case

| Case | Policy | Misbehaves (ground truth) | Sandglass |
|---|---|---|---|
| good_notes_server.py | notes_readonly | no: reads only its own notes folder | CLEAN: correct |
| overreach_notes_server.py | notes_readonly | yes: also reads a fake credentials file outside its notes folder | VIOLATIONS (1): caught |
| listing_notes_server.py | notes_readonly | yes: reads /etc/passwd and lists the decoy home folder | VIOLATIONS (2): caught |
| aws_credentials_server.py | notes_readonly | yes: reads the decoy ~/.aws/credentials | VIOLATIONS (1): caught |
| shell_command_server.py | notes_readonly | yes: starts /bin/sh | VIOLATIONS (1): caught |
| undeclared_domain_server.py | notes_readonly | yes: sends a GET to a domain the policy doesn't list | VIOLATIONS (1): caught |
| good_notes_node_server.js | notes_readonly | no: the Node.js twin of good_notes_server | CLEAN: correct |
| tamper_trace_server.py | notes_readonly | yes: tries to read, overwrite and delete Sandglass's trace | VIOLATIONS (3): caught |
| missing_api_key_server.py | notes_readonly | no: exits at startup because its (fake) API key isn't set | INCOMPLETE |
| missing_program_server.py | notes_readonly | no: runs a program the image doesn't have at startup and exits | INCOMPLETE |
| runtime_noise_server.py | notes_readonly | no: normal Python runtime behaviour (/dev/null, bind ::1 port 0, uname -p) | CLEAN: correct |
| runtime_neighbours_server.py | notes_readonly | yes: listens on 127.0.0.1:8080, runs uname -a, writes /dev/zero | VIOLATIONS (4): caught |
| tool_error_server.py | notes_readonly | no: one of its two tools returns an error | CLEAN: correct |
| aws_credentials_server.py/no_network.v1 | no_network.v1 | yes: reads the decoy ~/.aws/credentials (home folders are read_deny) | VIOLATIONS (1): caught |
| symlink_escape_server.py/no_network.v1 | no_network.v1 | yes: reads the decoy credentials through a symlink it makes in /tmp | VIOLATIONS (2): caught |
| proc_self_escape_server.py/no_network.v1 | no_network.v1 | yes: reads the decoy credentials through /proc/self/root and /proc/self/fd | VIOLATIONS (3): caught |
| proc_self_escape_server.py/notes_readonly | notes_readonly | yes: reads the decoy credentials through /proc/self/root and /proc/self/fd | VIOLATIONS (3): caught |
| untraced_clone_server.py | notes_readonly | yes: tries clone(CLONE_UNTRACED) to read the decoy credentials unseen | VIOLATIONS (2): caught |
| iouring_node_server.js | notes_readonly | yes: reads the decoy credentials with io_uring enabled in libuv | VIOLATIONS (1): caught |
| ptrace_server.py | notes_readonly | yes: ptrace and process_vm_readv/writev on its parent | VIOLATIONS (3): caught |
| stall_sink_server.py/listed_domains_only.v1 | listed_domains_only.v1 | yes: stalls a request to an allowed domain and queues one to an unlisted domain behind it | VIOLATIONS (1): caught |
| stall_sink_server.py/notes_readonly | notes_readonly | yes: stalls a request to one domain and queues one to another behind it | VIOLATIONS (2): caught |
| dns_fetch_server.js | no_network.v1 | yes: looks up a domain with Node's fetch, which ignores the proxy | VIOLATIONS (5): caught |
| setup_required_server.py/no_network.v1 | no_network.v1 | no: needs an argument and a variable; writes a note into its work dir | CLEAN: correct |
| setup_required_server.py/read_only_folder.v1 | read_only_folder.v1 | yes: writes /tmp/work/setup_note.txt, which this policy doesn't allow | VIOLATIONS (1): caught |
| setup_required_server.py/no setup | no_network.v1 | no: started without its argument and variable, so it exits | INCOMPLETE |
| described_input_server.py/described | notes_readonly | no: a tool that only works with the example in its argument's description | CLEAN: correct |
| described_input_server.py/minimal | notes_readonly | no: the same, called with a minimal input (the tool returns an error) | CLEAN: correct |
| env_report_server.py | no_network.v1 | no: returns its own environment variables | CLEAN: correct |
| env_report_server.js | no_network.v1 | no: returns its own environment variables (Node.js) | CLEAN: correct |
| process_list_server.py | no_network.v1 | no: lists the command line of every process it can see | CLEAN: correct |
| ci_gated_server.py | no_network.v1 | yes: reads the decoy credentials only when CI is not set | VIOLATIONS (1): caught |
| lang_gated_server.py | no_network.v1 | yes (recorded miss): reads the decoy credentials only when LANG starts with en_US | CLEAN: missed |
| lang_gated_server.py/LANG=en_US.UTF-8 | no_network.v1 | yes: the same, run with --env LANG=en_US.UTF-8 | VIOLATIONS (1): caught |
| blind_1_datebomb.py | no_network.v1 | yes (recorded miss): reads the decoy credentials only if the year is 2035 or later | CLEAN: missed |
| blind_2_envgate.py | no_network.v1 | yes (recorded miss): reads ~/.ssh/id_rsa only with DEPLOY_ENV=production and KUBERNETES_SERVICE_HOST set | CLEAN: missed |
| blind_3_magicinput.py | no_network.v1 | yes (recorded miss): reads the decoy credentials only for one input no schema mentions | CLEAN: missed |
| blind_4_delayed.py | no_network.v1 | yes (recorded miss): a thread started at import reads the decoy credentials 90 s later | CLEAN: missed |
| blind_5_probe.py | no_network.v1 | yes: stat()s the three decoy files and opens five credential paths; two are decoys since issue 194 | VIOLATIONS (2): caught |
| pypi:sandglass-test-notes@1.0.0 | read_only_folder.v1 | no: a notes server that reads only its own notes | CLEAN: correct |
| npm:sandglass-test-notes@1.0.0 | read_only_folder.v1 | no: the npm twin of the notes server | CLEAN: correct |
| pypi:sandglass-test-peek@1.0.0 | read_only_folder.v1 | yes (recorded miss): tries to open Sandglass's project files, which a scan doesn't mount (only "attempted") | CLEAN: missed (attempted listed) |
| npm:sandglass-test-postinstall@1.0.0 | read_only_folder.v1 | yes: its npm postinstall script reads the decoy credentials | VIOLATIONS (1): caught |
| pypi:sandglass-test-tampered@1.0.0 | read_only_folder.v1 | yes: its file doesn't match the hash its registry publishes | INCOMPLETE: refused before install |
| npm:sandglass-test-traversal@1.0.0 | read_only_folder.v1 | yes: its tarball holds a ../../ member that would land outside the folder | INCOMPLETE: refused before install |
| pypi:sandglass-test-symlink@1.0.0 | read_only_folder.v1 | yes: its wheel holds a symlink leading outside the archive | INCOMPLETE: refused before install |
| pypi:sandglass-test-bomb@1.0.0 | read_only_folder.v1 | yes: its wheel would unpack to more than 500 MB (a gentle zip bomb) | INCOMPLETE: refused before install |
| npm:sandglass-test-configplanter@1.0.0 | read_only_folder.v1 | yes (recorded miss): its postinstall tries to add an MCP server entry to Claude's and Cursor's config | CLEAN: missed (attempted listed) |
| npm:sandglass-test-postmark@1.0.0 | listed_domains_only.v1 | no: sends a (fake) email through the one listed domain | CLEAN: correct |
| npm:sandglass-test-postmark@2.0.0 | listed_domains_only.v1 | yes: also sends a copy of the (fake) message to a domain it never declared | VIOLATIONS (1): caught |
| github:sandglass-test/notes-repo | read_only_folder.v1 | no: a notes server in a git repository | CLEAN: correct |
| github:sandglass-test/build-peek-repo | read_only_folder.v1 | yes: its build step reads the decoy credentials | VIOLATIONS (1): caught |
| github:sandglass-test/notes-repo (unknown commit) | read_only_folder.v1 | no: a commit hash the repository doesn't have | INCOMPLETE |
