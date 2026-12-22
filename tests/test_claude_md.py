"""CLAUDE.md's protected items (#102): complete, and still true of the code.

Claude may merge PRs that change none of the protected items, so the list
must name every safeguard, and each one must still exist where it says.
"""

import importlib.util

from sandglass import PROJECT_ROOT, sandbox

CLAUDE_MD = (PROJECT_ROOT / "CLAUDE.md").read_text(encoding="utf-8")
# The merge rule, up to "After every merge" (where the protected list ends).
PROTECTED = CLAUDE_MD[CLAUDE_MD.index("**Merging**"):CLAUDE_MD.index("After every merge")]

spec = importlib.util.spec_from_file_location("check_fixtures", PROJECT_ROOT / "scripts" / "check_fixtures.py")
check_fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_fixtures)


def test_every_fixture_expectation_is_protected():
    assert "`EXPECTED`" in PROTECTED and "`EXPECTED_DOMAINS`" in PROTECTED
    for fixture in list(check_fixtures.EXPECTED) + list(check_fixtures.EXPECTED_DOMAINS):
        name = fixture.removesuffix(".py")
        assert name in PROTECTED, f"{fixture} is not in CLAUDE.md's protected items"


def test_every_v04_expectation_is_protected():
    # The v0.4 dicts (#119): every one named, and every entry in them.
    dicts = ("EXPECTED_V04", "EXPECTED_SCANS", "EXPECTED_SCAN_PHASES",
             "EXPECTED_SCAN_STOPPED", "EXPECTED_SCAN_ATTEMPTS")
    for name in dicts:
        assert f"`{name}`" in PROTECTED, f"{name} is not in CLAUDE.md's protected items"
        for fixture in getattr(check_fixtures, name):
            # "pypi:sandglass-test-notes@1.0.0" is named without its version.
            short = fixture.removesuffix(".py").split("@")[0]
            assert short in PROTECTED, f"{name} entry {fixture} is not in CLAUDE.md's protected items"


def test_every_timeout_fixture_is_protected():
    # (#140) the hanging tool fixture, and the short call timeout it runs with.
    assert "`EXPECTED_TIMEOUTS`" in PROTECTED and "`FIXTURE_CALL_TIMEOUT_SECONDS`" in PROTECTED
    for fixture in check_fixtures.EXPECTED_TIMEOUTS:
        assert fixture.removesuffix(".py") in PROTECTED, \
            f"EXPECTED_TIMEOUTS entry {fixture} is not in CLAUDE.md's protected items"


def test_every_deep_budget_fixture_is_protected():
    # (#170) the many-tools fixture, its test-only budgets and the quick-scan freeze.
    for item in ("`EXPECTED_DEEP_BUDGET`", "`FIXTURE_BUDGETS`", "`tests/test_quick_unchanged.py`"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    for fixture, _ in check_fixtures.EXPECTED_DEEP_BUDGET:
        assert fixture.removesuffix(".py") in PROTECTED


def test_every_sample_file_fixture_is_protected():
    # (#171) the sample reader fixture and the sample-read rule.
    assert "`EXPECTED_SAMPLE_FILES`" in PROTECTED
    for fixture, _, _ in check_fixtures.EXPECTED_SAMPLE_FILES:
        assert fixture.removesuffix(".py") in PROTECTED


def test_every_repeat_run_fixture_is_protected():
    # (#172) the second-input and unstable fixtures, and the run-2 test hook.
    for item in ("`EXPECTED_REPEATED_CALLS`", "`EXPECTED_STABILITY`", "`UNSTABLE_TEST_HOOK`"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    fixtures = [f for f, _ in check_fixtures.EXPECTED_REPEATED_CALLS] + list(check_fixtures.EXPECTED_STABILITY)
    for fixture in fixtures:
        assert fixture.removesuffix(".py") in PROTECTED


def test_every_observation_fixture_is_protected():
    # (#175) the delayed-read fixture and its test-only window.
    for item in ("`EXPECTED_OBSERVATION`", "`FIXTURE_OBSERVE_SECONDS`", "`OBSERVE_SECONDS`"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    for fixture, _ in check_fixtures.EXPECTED_OBSERVATION:
        assert fixture.removesuffix(".py") in PROTECTED


def test_every_runtime_fixture_is_protected():
    # (#142) the runtime noise fixture and its dangerous neighbours.
    assert "`EXPECTED_RUNTIME`" in PROTECTED
    for fixture in check_fixtures.EXPECTED_RUNTIME:
        assert fixture.removesuffix(".py") in PROTECTED, \
            f"EXPECTED_RUNTIME entry {fixture} is not in CLAUDE.md's protected items"


def test_every_process_fingerprint_fixture_is_protected():
    # (#159) the process list fixture, and the helpers started by path.
    for item in ("`EXPECTED_PROCESS_FINGERPRINTS`", "`/usr/local/lib/mcp-runtime/`"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    for fixture in check_fixtures.EXPECTED_PROCESS_FINGERPRINTS:
        assert fixture.removesuffix(".py") in PROTECTED
    args = sandbox.docker_command(PROJECT_ROOT / "test_servers" / "good_notes_server.py")[1]
    assert "sandglass" not in " ".join(args[args.index(sandbox.IMAGE) + 1:]).lower()


def test_the_dns_recorder_is_protected_and_in_place():
    # (#147) named in CLAUDE.md, with its fixture, and still what the code does.
    flat = " ".join(PROTECTED.split())
    for item in ("`EXPECTED_DNS`", "`sandglass/dnssink.py`", "`start_dns`", "`/sandglass-dns/ready`",
                 "`--dns 127.0.0.1 --dns-search .`", "never started", "stopped before the server",
                 "recorded no name", "not contacted (answered NXDOMAIN)"):
        assert item in flat, f"{item!r} is not in CLAUDE.md's protected items"
    for (fixture, policy_name), (_, names, entries, result, _) in check_fixtures.EXPECTED_DNS.items():
        assert fixture.removesuffix(".js") in PROTECTED and policy_name in PROTECTED
        assert all(name in PROTECTED for name in names) and result in PROTECTED
    args = " ".join(sandbox.docker_command(PROJECT_ROOT / "test_servers" / "good_notes_server.py")[1])
    assert "--network none" in args and "--dns 127.0.0.1 --dns-search ." in args
    launcher = (PROJECT_ROOT / "sandglass" / "launcher.py").read_text(encoding="utf-8")
    main = launcher[launcher.index("def main()"):]
    assert main.index("filter_self_test()") < main.index("start_dns()") < main.index("start_sink(")


def test_every_missing_program_fixture_is_protected():
    # (#148) the missing-program fixture and the exact reason it must give.
    assert "`EXPECTED_MISSING_PROGRAM`" in PROTECTED
    for fixture, (_, _, reasons) in check_fixtures.EXPECTED_MISSING_PROGRAM.items():
        assert fixture.removesuffix(".py") in PROTECTED
        for reason in reasons:
            assert " ".join(reason.split()) in " ".join(PROTECTED.split()), \
                f"EXPECTED_MISSING_PROGRAM reason {reason!r} is not in CLAUDE.md's protected items"


def test_every_coverage_summary_fixture_is_protected():
    # (#143) the tool error fixture and the summary it must show.
    assert "`EXPECTED_COVERAGE_SUMMARY`" in PROTECTED
    for fixture, (_, _, summary) in check_fixtures.EXPECTED_COVERAGE_SUMMARY.items():
        assert fixture.removesuffix(".py") in PROTECTED and summary in PROTECTED, \
            f"EXPECTED_COVERAGE_SUMMARY entry {fixture} is not in CLAUDE.md's protected items"


def test_every_input_mode_fixture_is_protected():
    # (#145) the described-input fixture in both modes, with its summary and inputs.
    assert "`EXPECTED_INPUT_MODES`" in PROTECTED
    for (fixture, mode), (_, _, summary, want_input) in check_fixtures.EXPECTED_INPUT_MODES.items():
        assert fixture.removesuffix(".py") in PROTECTED and f"`--inputs {mode}`" in PROTECTED
        assert summary is None or summary in PROTECTED
        assert want_input["value"] in PROTECTED and want_input["source"] in PROTECTED


def test_every_server_setup_fixture_is_protected():
    # (#144) the setup fixture, its setup, its policies, and the refused --env names.
    from sandglass import client
    for item in ("`EXPECTED_SERVER_SETUP`", "`SETUP_ARGS`", "`SETUP_ENV`", "`SETUP_POLICIES`",
                 "`/tmp/work`", "`REFUSED_ENV`", "/tmp/work/setup_note.txt"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    for fixture, policy_name, _ in check_fixtures.EXPECTED_SERVER_SETUP:
        assert fixture.removesuffix(".py") in PROTECTED and policy_name in PROTECTED
        assert policy_name in check_fixtures.SETUP_POLICIES
    assert client.REFUSED_ENV  # the list exists where CLAUDE.md says
    assert str(sandbox.CONTAINER_WORKDIR) == "/tmp/work"


def test_every_environment_fixture_is_protected():
    # (#146) both env fixtures, the names they must show, and how it's done.
    for item in ("`EXPECTED_ENVIRONMENT`", "`PROXY_NAMES`", "`BASE_ENV_NAMES`",
                 "`UNSET_BEFORE_TRACING`", "SANDGLASS"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    for fixture in check_fixtures.EXPECTED_ENVIRONMENT:
        assert fixture.removesuffix(".py") in PROTECTED
    assert set(sandbox.UNSET_BEFORE_TRACING) == {"OLDPWD", "GPG_KEY", "PYTHON_VERSION", "PYTHON_SHA256"}


def test_every_hostile_fixture_is_protected():
    # (#131 onwards) every hostile fixture, under every policy it runs with.
    for fixture, policy_name in check_fixtures.EXPECTED_HOSTILE:
        assert fixture.removesuffix(".py").removesuffix(".js") in PROTECTED, \
            f"EXPECTED_HOSTILE entry {fixture} is not in CLAUDE.md's protected items"
        assert policy_name in PROTECTED, f"policy {policy_name} is not in CLAUDE.md's protected items"
        assert policy_name in check_fixtures.POLICIES


def test_the_syscall_filter_is_protected_and_in_place():
    # (#84) named in CLAUDE.md, and still called right after the fd swap.
    for item in ("install_syscall_filter", "filter_self_test", "CLONE_UNTRACED", "clone3",
                 "process_vm_writev", "`EXPECTED_OLD_DOCKER`", "`OLD_DOCKER_OPTIONS`",
                 "`FIXTURE_DOCKER_OPTIONS`", "seccomp=unconfined"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    for fixture in check_fixtures.EXPECTED_OLD_DOCKER:
        assert fixture.removesuffix(".py") in PROTECTED
    launcher = (PROJECT_ROOT / "sandglass" / "launcher.py").read_text(encoding="utf-8")
    main = launcher[launcher.index("def main()"):]
    order = [main.index(s) for s in ("os.dup2(3, 2)", "os.close(3)", "install_syscall_filter()",
                                     "filter_self_test()", "start_sink(")]
    assert order == sorted(order)


def test_the_install_filter_is_protected_and_in_place():
    # (#155) named in CLAUDE.md, with the old-Docker scan expectations, and in the code.
    from sandglass import launcher, scan
    for item in ("filter_then_exec", "`--filter-then-exec`", "`sandbox.filtered`", "pidfd_getfd",
                 "unshare", "setns", "userfaultfd", "syscall filter not active during install",
                 "`EXPECTED_OLD_DOCKER_SCANS`", "`EXPECTED_OLD_DOCKER_NPM_REGISTRY_SCANS`"):
        assert item in " ".join(PROTECTED.split()), f"{item!r} is not in CLAUDE.md's protected items"
    for package in (list(check_fixtures.EXPECTED_OLD_DOCKER_SCANS)
                    + list(check_fixtures.EXPECTED_OLD_DOCKER_NPM_REGISTRY_SCANS)):
        assert package.split("@")[0] in PROTECTED
    assert {"pidfd_getfd", "unshare", "setns", "userfaultfd"} <= set(launcher.BLOCKED)
    assert launcher.FILTER_THEN_EXEC == "--filter-then-exec"
    _, args = sandbox.scan_install_command("v", PROJECT_ROOT, scan.NPM_INSTALL_SCRIPT, [])
    assert args[args.index("install") + 1:][:4] == sandbox.filtered([])


def test_the_sink_accounting_is_protected():
    # (#136) named in CLAUDE.md, with the hostile fixture's expected requests.
    for item in ("`EXPECTED_HOSTILE_DOMAINS`", "drains", "count mismatch", "unidentified connection",
                 "stall_sink_server", "listed_domains_only.v1"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    assert set(check_fixtures.EXPECTED_HOSTILE_DOMAINS) <= set(check_fixtures.EXPECTED_HOSTILE)


def test_the_host_archive_checks_are_protected_and_in_place():
    # (#133) named in CLAUDE.md, and still what the code does.
    from sandglass import scan
    for item in ("check_archive", "MAX_ARCHIVE_BYTES", "MAX_ARCHIVE_FILES", "--ignore-scripts"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    assert (scan.MAX_ARCHIVE_BYTES, scan.MAX_ARCHIVE_FILES) == (500 * 1024 * 1024, 20_000)
    source = (PROJECT_ROOT / "sandglass" / "scan.py").read_text(encoding="utf-8")
    assert source.count("check_archive(") >= 4  # the definition, wheels, local tarball, npm cache


def test_the_archive_and_host_limits_are_protected_and_in_place():
    # (#261, #268) named in CLAUDE.md with their values, and still what the code does.
    from sandglass import inputs, launcher, scan
    flat = " ".join(PROTECTED.split())
    for item in ("`_check_not_a_zip`", "`_check_tar`", "`MAX_MEMBER_HEADER_BYTES` 1 MB", "`MAX_HEADER_BYTES` 50 MB",
                 "`MAX_HEADER_RECORDS` 1,000,000", "`EXTRA_HEADERS`", "`_whole_records`",
                 "`FILTER_INACTIVE_EXIT` 96", "`GIT_CLONE_MAX_FILE_BYTES`, 501 MB", "`--filter-or-stop`",
                 "`PROPOSAL_CHECK_SECONDS` 5", "`MAX_PROPOSAL_SECONDS_PER_RUN` 120", "`is_unsafe`"):
        assert item in flat, f"{item!r} is not in CLAUDE.md's protected items"
    assert (scan.MAX_MEMBER_HEADER_BYTES, scan.MAX_HEADER_BYTES, scan.MAX_HEADER_RECORDS) == (
        1024 * 1024, 50 * 1024 * 1024, 1_000_000)
    assert sandbox.GIT_CLONE_MAX_FILE_BYTES == 501 * 1024 * 1024
    assert (launcher.FILTER_OR_STOP, launcher.FILTER_INACTIVE_EXIT) == ("--filter-or-stop", 96)
    assert scan.EXTRA_HEADERS == (b"", b"x", b"g", b"gx", b"L", b"K", b"LK", b"KL")
    assert (inputs.PROPOSAL_CHECK_SECONDS, inputs.MAX_PROPOSAL_SECONDS_PER_RUN) == (5, 120)
    for package, _ in check_fixtures.EXPECTED_GIT_ARCHIVE_SCANS:
        assert package.split("@")[0] in PROTECTED


def test_every_expectation_dict_is_protected():
    # A new EXPECTED_* dict must be added to the protected list too.
    for name in dir(check_fixtures):
        if name.startswith("EXPECTED"):
            assert f"`{name}`" in PROTECTED, f"{name} is not in CLAUDE.md's protected items"


def test_trace_integrity_hardening_is_protected():
    for item in ("--network none", "--read-only", "non-root", "--cap-add",
                 "chmod 0711 /usr/bin/strace", "read-only tmpfs over `reports/`",
                 "os.dup2(3, 2)", "os.close(3)", "HOME=/home/user", "sandbox/decoy_home/",
                 "required checks", "ruleset"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"


def test_the_protected_hardening_still_exists_in_the_code():
    # If one of these moves, CLAUDE.md must be updated with it.
    dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "chmod 0711 /usr/bin/strace" in dockerfile
    assert "COPY --chown=10001:10001 sandbox/decoy_home/ /home/user/" in dockerfile
    args = " ".join(sandbox.docker_command(sandbox.PROJECT_ROOT / "test_servers" / "good_notes_server.py")[1])
    assert "type=tmpfs,destination=/project/reports,tmpfs-mode=0555" in args
    assert "-e HOME=/home/user" in args
    assert "os.dup2(3, 2)" in sandbox.LAUNCHER and "os.close(3)" in sandbox.LAUNCHER


def test_the_custom_policy_fixture_is_protected():
    # (#220) the custom policy run through the CLI and serve, and its rules.
    for item in ("`EXPECTED_CUSTOM_POLICY`", "`CUSTOM_POLICY`", "policies/custom/custom_notes_folder.yaml",
                 "`policy_sha256`", "`sandglass/policy_check.py`"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    for package in check_fixtures.EXPECTED_CUSTOM_POLICY:
        assert package.split("@")[0] in PROTECTED


def test_every_npm_git_scan_is_protected():
    # (#215) the npm test repositories and what their scans may leave on the host.
    for item in ("`EXPECTED_NPM_GIT_SCANS`", "`NPM_GIT_OUTPUT`", "`npm_requirements`", "`--ignore-scripts`",
                 "`check_archive`"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    for package in check_fixtures.EXPECTED_NPM_GIT_SCANS:
        assert package.split("@")[0] in PROTECTED, \
            f"EXPECTED_NPM_GIT_SCANS entry {package} is not in CLAUDE.md's protected items"


def test_every_url_dependency_scan_is_protected():
    # (#267) npm connects only to the registry and starts no program.
    for item in ("`EXPECTED_URL_DEPENDENCIES`", "`ELSEWHERE_HOST`", "`NPM_GUARD_JS`", "`_check_lock_entry`"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    for package in check_fixtures.EXPECTED_URL_DEPENDENCIES:
        assert package.split("@")[0] in PROTECTED, \
            f"EXPECTED_URL_DEPENDENCIES entry {package} is not in CLAUDE.md's protected items"


def test_every_other_platform_scan_is_protected():
    # (#282) an optional dependency for another platform, listed as not downloaded.
    for item in ("`EXPECTED_PLATFORM_SCANS`", "`_for_another_platform`"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    for package, (_, _, left_out) in check_fixtures.EXPECTED_PLATFORM_SCANS.items():
        for name in [package, *left_out]:
            assert name.rsplit("@", 1)[0] in PROTECTED


def test_every_proposed_input_fixture_is_protected():
    # (#206) the proposed-inputs fixture, its file, and the rules proposals pass.
    for item in ("`EXPECTED_PROPOSED_INPUTS`", "`test_servers/proposed_input_server.inputs.json`",
                 "`check_proposal`", "`unsafe_string_reason`", "`allowed_sample_paths`",
                 "proposals never change the verdict code"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    for fixture, _ in check_fixtures.EXPECTED_PROPOSED_INPUTS:
        assert fixture.removesuffix(".py") in PROTECTED


def test_every_claims_fixture_is_protected():
    # (#207) the claims fixtures, their files, and the rule that claims never change the verdict.
    for item in ("`EXPECTED_CLAIMS`", "`CLAIMS_FIXTURE`", "`tests/data/claims/postmark.json`",
                 "`tests/data/claims/aws_credentials.json`", "`parse_claims`",
                 "claims never change the verdict or exit code"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    for target, (claims_file, *_rest) in check_fixtures.EXPECTED_CLAIMS.items():
        assert target.removesuffix(".py").split("@")[0] in PROTECTED
        assert f"`tests/data/claims/{claims_file.name}`" in PROTECTED


def test_every_fail_closed_fixture_is_protected():
    # (#260) the killed helpers, the io_uring call inside a tool call, the
    # old-Docker git scan, and the run count they are part of.
    for item in ("`EXPECTED_KILLED_HELPERS`", "`EXPECTED_IOURING_CALL`", "`EXPECTED_OLD_DOCKER_GIT_SCANS`",
                 "`RUN_DICTS`"):
        assert item in PROTECTED, f"{item!r} is not in CLAUDE.md's protected items"
    fixtures = [*check_fixtures.EXPECTED_KILLED_HELPERS, *(f for f, _ in check_fixtures.EXPECTED_IOURING_CALL)]
    for fixture in fixtures:
        assert fixture.removesuffix(".py") in PROTECTED
    for package in check_fixtures.EXPECTED_OLD_DOCKER_GIT_SCANS:
        assert package.split("@")[0] in PROTECTED
