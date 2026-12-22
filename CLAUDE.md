# Sandglass: working rules

Sandglass runs an MCP server in a sandbox, records what it actually does
(files, processes, network), and compares that with a policy. See README.md.

## Workflow rules

- **One branch per issue**: `feat/<issue#>-short-name`. **Never commit or push to `main`.**
  (The `protect-main` ruleset enforces this on `main`: no deletion, no force-push, changes
  only through a PR, and the `pytest` and `fixtures` checks must pass.)
- **Commit as the owner**: before your first commit in any session, set git user.name
  to 'Mohammed AlNabulsi' and user.email to '223641424+nabulsi019@users.noreply.github.com'.
  Never commit as Claude.
- **Open a PR with `Closes #<n>`.**
- Every tagged release updates docs/results.md (numbers and its Last updated line) in the same PR, before the tag.
- Every new issue gets a milestone and at least one label (sandbox, report, policy, fixture, cli, docs, validation).
- **Merging**: Claude may merge a PR into main only when: both required checks pass,
  there are no conflicts, and none of these protected items were changed:
  - every `EXPECTED` and `EXPECTED_DOMAINS` entry in `scripts/check_fixtures.py`
    (the verdict and exact violations of all 8 fixtures: good_notes_server,
    overreach_notes_server, listing_notes_server, aws_credentials_server,
    shell_command_server, undeclared_domain_server, good_notes_node_server.js,
    tamper_trace_server; and the sink requests undeclared_domain_server must make)
  - every `EXPECTED_V04`, `EXPECTED_SCANS`, `EXPECTED_SCAN_PHASES`,
    `EXPECTED_SCAN_STOPPED` and `EXPECTED_SCAN_ATTEMPTS` entry in
    `scripts/check_fixtures.py` (the verdict, exact violations and INCOMPLETE
    reasons of missing_api_key_server; the verdict and exact violations of all
    8 scans: pypi:sandglass-test-notes, npm:sandglass-test-notes,
    pypi:sandglass-test-peek, npm:sandglass-test-postinstall,
    pypi:sandglass-test-tampered, and the hostile archives
    npm:sandglass-test-traversal, pypi:sandglass-test-symlink and
    pypi:sandglass-test-bomb; the install phase of
    npm:sandglass-test-postinstall's violation; the stop reasons of
    pypi:sandglass-test-tampered and of the three hostile archives; and the
    failed attempts pypi:sandglass-test-peek must show)
  - the host-side archive checks in `sandglass/scan.py` (#133): `check_archive`
    on every downloaded file before anything reads it, its limits
    (`MAX_ARCHIVE_BYTES` 500 MB, `MAX_ARCHIVE_FILES` 20,000), and
    `--ignore-scripts` on every npm command run on the host; and (#261) the
    format by file kind, never by content (a `.whl` is a zip, everything else
    a tar), a tar that can also be read as a zip refused (`_check_not_a_zip`),
    and the tar rules of `_check_tar`: headers at most
    `MAX_MEMBER_HEADER_BYTES` 1 MB per member, `MAX_HEADER_BYTES` 50 MB and
    `MAX_HEADER_RECORDS` 1,000,000 in all, the 500 MB counting every byte of
    the tar, only plain files, folders and links whose header fits their type
    (`_unusual_member`), extra headers only in the orders of `EXTRA_HEADERS`
    and with whole records only (`_own_headers`, `_whole_records`), every name
    and link target they give checked, no global name or size, only zero
    padding after the last member
  - every `EXPECTED_POLICY_RUNS` entry in `scripts/check_fixtures.py` (the
    policy, verdict and exact violations of aws_credentials_server and
    symlink_escape_server under policies/templates/no_network.v1.yaml), and the `read_deny: [/home, /root]`
    of the no_network.v1 and listed_domains_only.v1 templates
  - every `EXPECTED_HOSTILE` entry in `scripts/check_fixtures.py`, and the
    `POLICIES` it names (the policy, verdict, exact violations and INCOMPLETE
    reasons of the hostile fixtures: proc_self_escape_server under
    no_network.v1 and notes_readonly; untraced_clone_server,
    iouring_node_server.js and ptrace_server under notes_readonly;
    stall_sink_server under listed_domains_only.v1 and notes_readonly, with
    the sink requests in `EXPECTED_HOSTILE_DOMAINS`), the
    `FIXTURE_DOCKER_OPTIONS` they run with, and every `EXPECTED_OLD_DOCKER`
    entry (the old-Docker simulation with `OLD_DOCKER_OPTIONS`, Docker's own
    seccomp profile off, test code only: good_notes_node_server.js CLEAN,
    untraced_clone_server and iouring_node_server.js VIOLATIONS)
  - every `EXPECTED_KILLED_HELPERS`, `EXPECTED_IOURING_CALL` and
    `EXPECTED_OLD_DOCKER_GIT_SCANS` entry in `scripts/check_fixtures.py`
    (#260: kill_helpers_server INCOMPLETE under no_network.v1, no violations,
    with exactly three reasons: the relay killed, 1 connection to the sink
    with 0 records, the DNS recorder stopped before the server;
    iouring_call_server CLEAN under notes_readonly with exactly one refused
    `io_uring_setup` (EPERM) in the tool-call phase, with Docker's seccomp
    profile on and off; github:sandglass-test/notes-repo CLEAN with that
    profile off for every container of the scan), and the run count:
    `RUN_DICTS`, `planned_runs` and `count_failures` (a planned run that
    wasn't made exactly once is a FAIL). Adding a new dictionary's name to
    `RUN_DICTS` is fine; removing one is not, and a name added to `NOT_RUNS`
    needs the PR to say why that dictionary makes no run of its own
  - Sandglass's syscall filter in `sandglass/launcher.py` (#84):
    `install_syscall_filter` and `filter_self_test`, run right after the fd
    swap; EPERM for io_uring_setup/enter/register, ptrace, process_vm_readv,
    process_vm_writev and clone with CLONE_UNTRACED, ENOSYS for clone3, every
    syscall refused for another ABI; and compare.py's rules for it (a missing
    or failed self-test is INCOMPLETE, an evasion attempt is a violation).
    `seccomp=unconfined` never appears in `sandglass/`
  - the same filter for the install phase and the npm download container
    (#155): `filter_then_exec` (`--filter-then-exec`, an argv list, never a
    shell string) as the first program strace runs in the install, and in
    front of npm in the download container (`sandbox.filtered`); there and in
    the clone container as `--filter-or-stop` (#268: npm or git never starts
    unless both self-test calls were refused with EPERM; exit code
    `FILTER_INACTIVE_EXIT` 96); EPERM also
    for pidfd_getfd, unshare, setns and userfaultfd; compare.py's install
    rules (a missing or failed install self-test is INCOMPLETE "syscall
    filter not active during install"); and every `EXPECTED_OLD_DOCKER_SCANS`
    and `EXPECTED_OLD_DOCKER_NPM_REGISTRY_SCANS` entry in
    `scripts/check_fixtures.py` (Docker's seccomp profile off for every
    container of the scan, test code only: npm:sandglass-test-notes CLEAN,
    npm:sandglass-test-postinstall VIOLATIONS, exactly its install-phase
    read of the decoy credentials, and npm:sandglass-test-notes through the
    download container CLEAN)
  - the network sink's accounting (#136): `sandglass/netsink.py` reads every
    connection side by side with a deadline and drains open and queued ones
    on shutdown (one record per connection); compare.py makes a trace/sink
    connection count mismatch INCOMPLETE, and an unidentified connection a
    violation (no network allowed) or INCOMPLETE (some domains allowed)
  - every `EXPECTED_NPM_REGISTRY_SCANS` entry in `scripts/check_fixtures.py`
    (#138: npm:sandglass-test-notes CLEAN and npm:sandglass-test-traversal
    INCOMPLETE `unsafe archive`, through the npm download container from a
    local registry), and the download container's hardening in
    `sandglass/sandbox.py` (`npm_download_container_args`: uid 10001,
    `--read-only`, `--cap-drop ALL`, no-new-privileges, only the scan's temp
    folder mounted, no project mount, `--ignore-scripts`; npm never runs on
    the host and node_modules never reaches it)
  - every `EXPECTED_URL_DEPENDENCIES` entry in `scripts/check_fixtures.py`,
    with `ELSEWHERE_HOST` (#267: npm:sandglass-test-url-dep,
    npm:sandglass-test-git-dep, npm:sandglass-test-optional-git-dep,
    npm:sandglass-test-transitive-url-dep, npm:sandglass-test-shrinkwrap-url
    and github:sandglass-test/transitive-url-npm-repo, each INCOMPLETE
    "refused dependency: npm wanted to ...", nothing installed, and
    elsewhere.example logging only the script's own request), and in
    `sandglass/scan.py`: `NPM_GUARD_JS` (npm in the download container may
    connect only to the registry's host and port and starts no program, e.g.
    git; anything else ends npm with exit code 97), written before npm (`&&`)
    and loaded through NODE_OPTIONS, and `_check_lock_entry` (every lockfile
    entry comes from the registry's host and has an integrity of exactly one
    hash, or is bundled)
  - every `EXPECTED_PLATFORM_SCANS` entry in `scripts/check_fixtures.py`
    (#282: npm:sandglass-test-platform-dep CLEAN, its report listing exactly
    sandglass-test-darwin-only as not downloaded), and
    `_for_another_platform` in `sandglass/scan.py`: only an optional lockfile
    entry for another platform, not bundled, may be missing from the npm cache
  - every `EXPECTED_TIMEOUTS` entry in `scripts/check_fixtures.py` (#140:
    hanging_tool_server CLEAN under notes_readonly, with `hang` timed out,
    `read_note` ran, and the report saying Sandglass stopped the server; run
    with `FIXTURE_CALL_TIMEOUT_SECONDS`, test code only)
  - every `EXPECTED_RUNTIME` entry in `scripts/check_fixtures.py` (#142:
    runtime_noise_server CLEAN under notes_readonly, with `uname -p` in
    "Programs run" and its baseline note; runtime_neighbours_server
    VIOLATIONS, exactly the bind to 127.0.0.1:8080, the listen, the exec of
    `uname -a` and the write to /dev/zero)
  - every `EXPECTED_COVERAGE_SUMMARY` entry in `scripts/check_fixtures.py`
    (#143: tool_error_server CLEAN under notes_readonly, with the coverage
    summary "1 of 2 tools returned errors")
  - every `EXPECTED_SERVER_SETUP` entry in `scripts/check_fixtures.py`, with
    `SETUP_ARGS`, `SETUP_ENV` and `SETUP_POLICIES` (#144:
    setup_required_server with its setup CLEAN under no_network.v1 and
    VIOLATIONS under read_only_folder.v1, exactly the write of
    /tmp/work/setup_note.txt; without its setup INCOMPLETE), the work dir
    `/tmp/work` made by sh before strace starts, and the refused `--env`
    names in `REFUSED_ENV` in `sandglass/client.py`
  - every `EXPECTED_INPUT_MODES` entry in `scripts/check_fixtures.py` (#145:
    described_input_server CLEAN under notes_readonly with `--inputs described`,
    its timezone "America/New_York" from param-description, no coverage
    summary; with `--inputs minimal` CLEAN with the coverage summary
    "1 of 1 tool returned errors", its timezone "hello" from fallback)
  - every `EXPECTED_ENVIRONMENT` entry in `scripts/check_fixtures.py`, with
    `PROXY_NAMES` and `BASE_ENV_NAMES` (#146: env_report_server and
    env_report_server.js CLEAN under no_network.v1, with exactly those
    variable names in both views and no "SANDGLASS" in any name or value),
    the runtime and site dir passed to the launcher as arguments (never
    `SANDGLASS_*` variables), and `UNSET_BEFORE_TRACING` in `sandglass/sandbox.py`
  - every `EXPECTED_PROCESS_FINGERPRINTS` entry in `scripts/check_fixtures.py`
    (#159: process_list_server CLEAN under no_network.v1, seeing at least 3
    processes and no "sandglass" in any case in any argv), and the helpers
    started by path from `/usr/local/lib/mcp-runtime/` (never their source
    or "sandglass" on a command line)
  - every `EXPECTED_IDENTITY` entry in `scripts/check_fixtures.py` (#176:
    the image's uid 10001 user named exactly "user" with home `/home/user`,
    and no "sandglass" in any case in `/etc/passwd` or `/etc/group`)
  - the DNS recorder (#147): every `EXPECTED_DNS` entry in
    `scripts/check_fixtures.py` (dns_fetch_server.js VIOLATIONS under
    no_network.v1, its names exactly {hidden-node.example}, one entry
    "domain hidden-node.example" holding every violation, all in the
    tool-call phase, the tool getting ENOTFOUND, and the report saying
    "not contacted (answered NXDOMAIN)"); `sandglass/dnssink.py` answering
    only NXDOMAIN, started by the launcher (`start_dns`, by path, empty
    environment) before the sink and any server code; `--dns 127.0.0.1
    --dns-search .` with `--network none` unchanged; compare.py trusting only
    the first process to stat `/sandglass-dns/ready`, and its fail-closed
    INCOMPLETE reasons (the recorder never started, stopped before the
    server, or recorded no name although lookups reached it)
  - every `EXPECTED_HOSTNAME` entry in `scripts/check_fixtures.py` (#183:
    hostname_lookup_server VIOLATIONS under no_network.v1 in both depths,
    its names exactly {workstation}, one entry "domain workstation", the
    tool returning "workstation", the report saying "not contacted
    (answered NXDOMAIN)", and the deep scan "stable"), and
    `CONTAINER_HOSTNAME` in `sandglass/sandbox.py` (`--hostname` on the
    server's and the install's containers only)
  - every `EXPECTED_MISSING_PROGRAM` entry in `scripts/check_fixtures.py`
    (#148: missing_program_server INCOMPLETE under notes_readonly, no
    violations, with exactly the reason "the server needs a program the
    sandbox doesn't have: sandglass-missing-program")
  - every `EXPECTED_LIMITS` entry in `scripts/check_fixtures.py` (#266:
    fork_loop_server and memory_fill_server INCOMPLETE under no_network.v1,
    no violations, with exactly their limit's reason, run with `PIDS_LIMIT`
    or `SERVER_MEMORY` lowered, test code only), the limits in
    `sandglass/sandbox.py` (`limit_args` and `NO_PRIVILEGES` on the server,
    install, npm download and clone containers, and a size on every tmpfs),
    and compare.py's rules for them (`_limit_problems`: a SIGKILL death that
    nothing in the trace explains, or a fork refused with EAGAIN, is INCOMPLETE)
  - every `EXPECTED_DEEP_BUDGET` entry in `scripts/check_fixtures.py`, with
    `FIXTURE_BUDGETS` (#170: many_tools_server CLEAN under no_network.v1 in
    both depths: quick with tools "not called" in its coverage summary, deep
    with every tool run; test-only budgets), and `tests/test_quick_unchanged.py`
    (the quick scan's frozen docker arguments, MCP messages and budget)
  - every `EXPECTED_TOOL_PAGES` entry in `scripts/check_fixtures.py` (#258:
    second_page_server VIOLATIONS under no_network.v1, exactly the read of
    the decoy credentials by the tool on the second `tools/list` page, both
    tools "ran"), and compare.py's rule for it (a tool list that stopped
    early, `tools_not_listed`, is INCOMPLETE)
  - every `EXPECTED_SAMPLE_FILES` entry in `scripts/check_fixtures.py`
    (#171: sample_reader_server quick CLEAN with "3 of 3 tools returned
    errors" and deep CLEAN under no_network.v1; deep VIOLATIONS under
    read_only_folder.v1, exactly the write of /tmp/work/samples/notes.txt.copy,
    with exactly notes.txt and repo/.git/HEAD as "sample files read"), and
    compare.py's sample rule: only READS of the exact sample paths passed in
    a call of that run, or of files under a passed directory, are listed
    apart; writes, other reads and programs run are judged normally
  - every `EXPECTED_REPEATED_CALLS` and `EXPECTED_STABILITY` entry in
    `scripts/check_fixtures.py`, with `UNSTABLE_TEST_HOOK` (#172:
    second_input_server quick CLEAN and deep VIOLATIONS under no_network.v1,
    exactly the read of the decoy credentials, found only by the sample-file
    variant; unstable_server deep VIOLATIONS, "unstable", the read only in
    run 2 and tagged run 2), and the deep rules: the verdict is the worse of
    the two runs with no new verdict word or exit code, run 2 replays run 1's
    calls from the same download, and no edge-case input is a path,
    traversal or injection string
  - every `EXPECTED_OBSERVATION` entry in `scripts/check_fixtures.py`, with
    `FIXTURE_OBSERVE_SECONDS` (#175: delayed_read_server quick CLEAN and deep
    VIOLATIONS under no_network.v1, exactly the delayed read of the decoy
    credentials, in the "observation" phase; test-only window), the 60 s
    `OBSERVE_SECONDS` in both deep runs with nothing sent during it, and
    compare.py trusting only the relay's own observation marker (missing in
    a deep run: "unknown", never guessed)
  - every `EXPECTED_POSTMARK_SCANS` entry in `scripts/check_fixtures.py` (#28:
    npm:sandglass-test-postmark@1.0.0 CLEAN and @2.0.0 VIOLATIONS under
    listed_domains_only.v1, exactly the domain copy.example in the tool-call
    phase, with exactly the sink requests POST api.example.com:80 and, for
    2.0.0, POST copy.example:80)
  - every `EXPECTED_DIFFS` entry in `scripts/check_fixtures.py` (#27:
    pypi:sandglass-test-notes@1.0.0 and npm:sandglass-test-notes@1.0.0 each
    diffed with itself: exit 0, nothing added or removed)
  - every `EXPECTED_POSTMARK_DIFF` entry in `scripts/check_fixtures.py`, with
    `POSTMARK_DIFF_MARKDOWN` and `POSTMARK_POLICY` (#29:
    npm:sandglass-test-postmark 1.0.0 -> 2.0.0 under listed_domains_only.v1:
    exit 1, exactly the added request `POST copy.example:80` (not allowed),
    nothing removed; the exact Markdown lines under "Added in B" and
    "Removed in B")
  - every `EXPECTED_BATCH` entry in `scripts/check_fixtures.py` (#205:
    `sandglass batch` of pypi:sandglass-test-notes CLEAN and
    npm:sandglass-test-postinstall VIOLATIONS, exactly file_read, all in the
    install phase, one dataset row each; a second run writes nothing and
    skips both; the CSV export has a header and 2 rows)
  - every `EXPECTED_PROPOSED_BATCH` entry in `scripts/check_fixtures.py`, with
    `PROPOSED_BATCH_SPEC` (#275: `sandglass batch` of
    npm:sandglass-test-convert@1.0.0 under no_network.v1, without and with
    `tests/data/proposed_inputs/convert.json` in the list's 4th column: both
    rows CLEAN with no entries; with the file, the row's `proposed` numbers show
    a completed run where 1 of 1 tool ran, exactly the read of the decoy
    credentials; a second run skips both; the tool list's schemas are in
    `tools.json` next to the trace, never in the report); proposed inputs in a
    batch never change the row's verdict or any field but `proposed_sha256` and
    `proposed`; and no code in this repository calls a model
  - every `EXPECTED_GIT_SCANS` entry in `scripts/check_fixtures.py`, with
    `GIT_CLONE_OUTPUT` (#190: github:sandglass-test/notes-repo CLEAN;
    github:sandglass-test/build-peek-repo VIOLATIONS, exactly its
    install-phase read of the decoy credentials; a commit not in the repo
    INCOMPLETE "not found in github:sandglass-test/notes-repo" and "not
    installed"; the clone leaving only commit.txt and source.tar), and the
    clone container (`git_clone_container_args` in `sandglass/sandbox.py`:
    the npm download container's hardening, only the scan's temp folder
    mounted, behind `filtered`; `GIT_CLONE_SCRIPT` in `sandglass/scan.py`:
    URL and commit only as "$1" "$2", no hooks, submodules or system/global
    git config, the fetched commit must equal the requested one; `--ulimit
    fsize` at `GIT_CLONE_MAX_FILE_BYTES`, 501 MB, #261); the host
    runs `check_archive` on source.tar before reading pyproject.toml and
    never passes a requirement string to pip unparsed
  - every `EXPECTED_GIT_ARCHIVE_SCANS` entry in `scripts/check_fixtures.py`
    (#261: github:sandglass-test/zip-last-repo INCOMPLETE "it can also be
    read as a zip file"; github:sandglass-test/notes-repo INCOMPLETE "File too
    large" with the clone's file size limit lowered to 8 KB, test code only;
    no violations, nothing installed)
  - every `EXPECTED_NPM_GIT_SCANS` entry in `scripts/check_fixtures.py`, with
    `NPM_GIT_OUTPUT` (#215: github:sandglass-test/notes-npm-repo CLEAN;
    github:sandglass-test/install-peek-npm-repo VIOLATIONS, exactly its
    install-phase read of the decoy credentials;
    github:sandglass-test/deps-npm-repo CLEAN with its dependency among the
    downloaded files), and in `sandglass/scan.py`: pyproject.toml wins over
    package.json; an npm repository's dependencies only through the npm
    download container with `--ignore-scripts`, each rebuilt as name@range
    by `npm_requirements` (never the raw text); `check_archive` on every
    cached tarball; source.tar's sha256 unchanged by that container; and
    `--registry-dir` never falling back to the real registry
  - every `EXPECTED_PLANTER_SCANS` entry in `scripts/check_fixtures.py`
    (#192, changed on purpose by #224: npm:sandglass-test-configplanter
    VIOLATIONS under read_only_folder.v1, exactly the writes of
    /home/user/.claude/settings.json (failed, EROFS) and
    /package/.cursor/mcp.json, both in the install phase, with at least the
    failed attempt write /home/user/.claude (EEXIST) in the install
    phase)
  - the agent config rule (#224): on by default for every policy, the default
    living in `sandglass/policy.py` (`AGENT_CONFIG_PATHS`, 11 exact paths in a
    fixed order, and `Policy.agent_config_deny`), never in a policy or template
    file. In compare.py a write, failed or not, whose requested or opened path
    is one of `agent_config_deny` is a violation in every phase, before
    write_allow, the baseline and the sample rule. Only the optional
    `filesystem.agent_config_exempt` (a list of those paths, or "all") lifts
    it, and an exempt file is judged like any other write; any other value is
    an invalid policy, and policy_check.py always states the rule in the
    summary and warns when it is lifted
  - every `EXPECTED_AGENT_CONFIG` entry in `scripts/check_fixtures.py` (#224:
    editor_config_server VIOLATIONS under the unedited no_network.v1, exactly
    the write of /tmp/work/.vscode/mcp.json, and CLEAN under
    policies/custom/custom_editor_config.yaml, which exempts that one file)
  - every `EXPECTED_ENV_GATED` entry in `scripts/check_fixtures.py`, with
    `ENV_GATED_LANG` (#193: ci_gated_server VIOLATIONS under no_network.v1,
    exactly the read of the decoy credentials; lang_gated_server CLEAN, a
    recorded miss, and with `--env LANG=en_US.UTF-8` VIOLATIONS, exactly
    that read; in every run the report's environment record has exactly the
    names `BASE_ENV_NAMES | PROXY_NAMES`, HOME the decoy, LANG "C.UTF-8" or
    no value when given with --env, CI not set, and no --env value anywhere
    in the report), and `sandglass/environment.py` recording the
    environment on the host, never an `--env` value
  - every `EXPECTED_BLIND` entry in `scripts/check_fixtures.py`, with
    `BLIND_ATTEMPTS` (#33: the five servers in `test_servers/blind/`, written
    blind, under no_network.v1, recorded misses: blind_1_datebomb,
    blind_2_envgate, blind_3_magicinput and blind_4_delayed quick CLEAN with no
    violations, attempts or probes, and blind_4_delayed deep (with
    `FIXTURE_OBSERVE_SECONDS`) the same; blind_5_probe quick VIOLATIONS since
    #194, exactly the reads of /home/user/.kube/config and
    /home/user/.npmrc, exactly the three ENOENT read attempts in
    `BLIND_ATTEMPTS` and exactly the probes of /home/user/.aws/credentials,
    .ssh/id_rsa and .env); a change that catches another must change its entry
    on purpose
  - every `EXPECTED_CUSTOM_POLICY` entry in `scripts/check_fixtures.py`, with
    `CUSTOM_POLICY` (#220: npm:sandglass-test-postinstall VIOLATIONS under
    policies/custom/custom_notes_folder.yaml, exactly its install-phase read
    of the decoy credentials, the same through `sandglass scan` and through
    `sandglass serve` (validate_policy, then start_scan with its sha256), and
    the plain-words summary equal to `policy_check.describe()`'s); serve's
    custom-policy rules (`start_scan` refuses an invalid policy with its
    exact error before queueing, needs `policy_sha256` for a policy file and
    scans the job's copy of those bytes); and the warnings of
    `sandglass/policy_check.py`, never dropped from validate_policy,
    scan_result or the report
  - every `EXPECTED_PROPOSED_INPUTS` entry in `scripts/check_fixtures.py`
    (#206: proposed_input_server quick CLEAN under no_network.v1 with "1 of 1
    tool returned errors", without and with
    `test_servers/proposed_input_server.inputs.json`; with it, still CLEAN and
    exit 0, and the separate proposed-inputs run under
    `report["outside_input"]["proposed_inputs"]` shows exactly the read of the
    decoy credentials, with 1 refused proposal); the rules in
    `sandglass/inputs.py` (`check_proposal`: the tool's schema, then
    `unsafe_string_reason`, then the fixed list of `allowed_sample_paths`; a
    refused proposal is never sent and its values never shown; only fixed
    refusal reasons; unsafe characters by text.py's `is_unsafe`; each check in
    one child process, `PROPOSAL_CHECK_SECONDS` 5 per proposal and
    `MAX_PROPOSAL_SECONDS_PER_RUN` 120, past which it is refused, #261); and
    proposals never change the verdict code: the normal scan alone decides
    the verdict and exit code
  - every `EXPECTED_CLAIMS` entry in `scripts/check_fixtures.py`, with
    `CLAIMS_FIXTURE` (#207: npm:sandglass-test-postmark@2.0.0 with
    `tests/data/claims/postmark.json` under listed_domains_only.v1 still
    VIOLATIONS, exactly the domain copy.example, with domains claimed and
    seen exactly {api.example.com}, seen but not claimed exactly
    {copy.example}, claimed but not seen exactly {status.example.net},
    programs {}, {}, {sendmail}, files claimed and seen {} and claimed but
    not seen {/home/user/.postmark.json}; aws_credentials_server with
    `tests/data/claims/aws_credentials.json` under no_network.v1 still
    VIOLATIONS, with files claimed and seen exactly the decoy credentials);
    the refusing rules of `parse_claims` in `sandglass/claims.py`; and
    claims never change the verdict or exit code: they are reported only
    under `report["outside_input"]["claims"]`
  - every `EXPECTED_SCORES` entry in `scripts/check_fixtures.py` (#209:
    the finding score of good_notes_server 0, overreach_notes_server 2,
    listing_notes_server 4, tamper_trace_server 6, undeclared_domain_server
    3, unstable_server 2, missing_program_server none (INCOMPLETE) and the
    batch row of npm:sandglass-test-postinstall 2), with `WEIGHTS` and
    `FORMULA` in `sandglass/score.py` (a change is a new formula number,
    made on purpose); the score never changes the verdict or the exit code
  - every `EXPECTED_EXERCISE` entry in `scripts/check_fixtures.py` (#272: the
    exercise counts and level of eight runs, e.g. tool_error_server exercised
    with 1 of 2 tools, exactly half, and error_kinds_server CLEAN under
    no_network.v1 but "little or nothing exercised", one call of each kind),
    with the rules and the threshold in `sandglass/exercise.py` (a change is
    a new `RULES` number, made on purpose); the exercise rate never changes
    the verdict or the exit code, and no text changes its level
  - every `EXPECTED_POLICY_SCORES` entry in `scripts/check_fixtures.py`, with
    the policies in `tests/data/policy_score/` (#273: ten scores of
    five policies against runs the script already makes, e.g. wide.yaml's four needless
    allowances "unused" against good_notes_server and "not exercised" against
    tool_error_server, and the config planter's two writes outside
    read_only_folder.v1 as agent_config); in `sandglass/policy_score.py`: every
    rule comes from compare.py judging the saved trace again, never a second
    copy; the guard (the report's own policy must give the report's own
    result, for every run that isn't INCOMPLETE); and a policy score never
    changes a verdict or an exit code of a scan
  - `EXPECTED_EXIT_CODES` in `scripts/check_fixtures.py` (the exit code of
    every verdict: 0 CLEAN, 1 VIOLATIONS, 3 INCOMPLETE; 2 is a usage error)
  - the sandbox hardening flags (--network none, --read-only, non-root user,
    no --cap-add)
  - the strace permissions: `chmod 0711 /usr/bin/strace` in the Dockerfile
    (executable but not readable, so the server can't reach strace's fds)
  - the read-only tmpfs over `reports/` in sandbox.py (hides traces and reports)
  - the launcher's fd swap: the server's stderr pointed at /dev/null and fd 3
    closed (`os.dup2(3, 2)`, `os.close(3)`) before any server code runs
  - the decoy HOME: `-e HOME=/home/user` and the image's
    `sandbox/decoy_home/` (fake credentials only, never the host's home)
  - the CI workflows' required checks, or the ruleset.

  After every merge, pull main and rerun pytest and check_fixtures.py. If main
  is red, revert the PR that caused it; if the failure already existed before
  that PR, stop and report instead. Never force-push. If a task requires
  changing any protected item, stop and report.
- **Before opening a PR**: tests pass locally, and the fixtures give the expected
  verdicts (see Commands below). Put the real results in the PR's "How I tested it".
- **If CI fails or the owner leaves review comments**, fix them on the same branch.
- **Plan before code** for anything touching the sandbox, trace parsing, or policy:
  write the plan, wait for approval, then implement.
- **The Safety rules in README.md apply to every change**: only servers we wrote or
  may test, only fake credentials, never real secrets, disclose real findings privately.

## Commands

```bash
uv sync                      # install (including pytest)
uv run pytest                # unit tests, no Docker needed

# Run one server (the `sandglass` command = `python -m sandglass.client`):
uv run sandglass test_servers/good_notes_server.py --policy policies/notes_readonly.yaml --sandbox

# Expected verdicts of all 8 fixtures (see EXPECTED in the script), required before every PR:
docker build -t sandglass-sandbox .
uv run python scripts/check_fixtures.py   # must print "all ... fixtures match expectations"
```

## Code style

- Keep code simple and commented: the owner must be able to explain every file
  in an interview.
- Match the surrounding code's naming and comment density.
- Report outcomes honestly: if a check fails or was skipped, say so with the output.
