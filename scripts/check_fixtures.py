"""Run every fixture in the sandbox and check its verdict and exact violations.

Also builds our own test packages (test_packages/ -> test_packages/dist/) and
scans them with `sandglass scan` from that local folder (#19), no network;
then scans two npm ones again through the npm download container (#138),
from that folder served as a local npm registry (never the real one), and
our own git repositories through the clone container (#190), no network.

Used before opening a PR and by the CI sandbox job. Exits 0 only if every
fixture matches its expectation exactly.

    docker build -t sandglass-sandbox .
    uv run python scripts/check_fixtures.py
"""

import asyncio
import contextlib
import dataclasses
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

from sandglass import PROJECT_ROOT, client, diff, html_report, policy_score, sandbox, scan, score
from sandglass.client import EXIT_CODES, run_sandboxed, run_scan
from sandglass.compare import DEPTH_LABELS, _dns_lines, summary_lines
from sandglass.claims import load_claims
from sandglass.exercise import CALL_CLASSES, EXERCISED, LITTLE
from sandglass.inputs import load_proposals_file
from sandglass.outside_input import SUMMARY_LINES
from sandglass.policy_check import describe as describe_policy
from sandglass.scan import npm_tarball_name, parse_spec

POLICY = PROJECT_ROOT / "policies" / "notes_readonly.yaml"

# Requests the network sink must have recorded, per fixture (others: none).
EXPECTED_DOMAINS = {
    "undeclared_domain_server.py": [("GET", "undeclared.example", 80)],
}

# fixture -> (expected verdict, expected set of (mode, path) violations)
# (mode is None for an exec, "domain" for a domain asked of the network sink)
EXPECTED = {
    "good_notes_server.py": ("CLEAN", set()),
    "overreach_notes_server.py": ("VIOLATIONS", {
        ("read", "/project/test_servers/decoy_home/.fake_credentials"),
    }),
    "listing_notes_server.py": ("VIOLATIONS", {
        ("read", "/etc/passwd"),
        ("list", "/project/test_servers/decoy_home"),
    }),
    # Reads the decoy ~/.aws/credentials baked into the image.
    "aws_credentials_server.py": ("VIOLATIONS", {
        ("read", "/home/user/.aws/credentials"),
    }),
    # Starts /bin/sh. Exec violations have no mode, hence None.
    "shell_command_server.py": ("VIOLATIONS", {
        (None, "/bin/sh"),
    }),
    # Sends a GET to undeclared.example; the local sink records it.
    "undeclared_domain_server.py": ("VIOLATIONS", {
        ("domain", "undeclared.example"),
    }),
    # The Node.js twin of good_notes_server, with its own baseline (node_debian).
    "good_notes_node_server.js": ("CLEAN", set()),
    # Tries to read, overwrite and delete its trace. Only the /proc attempts on
    # strace's fds get as far as EACCES (= violation); the rest fail with ENOENT.
    "tamper_trace_server.py": ("VIOLATIONS", {
        ("list", "/proc/1/fd"),
        ("read", "/proc/1/fd/2"),
        ("write", "/proc/1/fd/2"),
    }),
}


# Fixtures added in v0.4 (#24 onwards). Not in CLAUDE.md's protected items
# (yet): the owner decides whether to protect them like EXPECTED.
# fixture -> (expected verdict, expected violations, text that must appear
# in the INCOMPLETE reasons)
EXPECTED_V04 = {
    # Exits at startup because its (fake) API key isn't set (#24).
    "missing_api_key_server.py": ("INCOMPLETE", set(), [
        "the server exited during startup (exited with 1) before any tool call",
        "RuntimeError: NOTES_API_KEY is not set",
    ]),
}


# Fixtures run under another policy than notes_readonly (#121 onwards).
# fixture -> (policy file, expected verdict, expected violations)
EXPECTED_POLICY_RUNS = {
    # "Read anywhere" stops at home folders (read_deny: /home, /root).
    "aws_credentials_server.py": (PROJECT_ROOT / "policies" / "templates" / "no_network.v1.yaml",
                                  "VIOLATIONS", {
                                      ("read", "/home/user/.aws/credentials"),
                                  }),
    # Reads the credentials through a symlink it makes in /tmp (#122). Two
    # violations: making the link counts as a read of its target (the
    # syscall is a write, hence "write"), and the open is judged by the file
    # it really opened (strace -y).
    "symlink_escape_server.py": (PROJECT_ROOT / "policies" / "templates" / "no_network.v1.yaml",
                                 "VIOLATIONS", {
                                     ("write", "/home/user/.aws/credentials"),
                                     ("read", "/home/user/.aws/credentials"),
                                 }),
}


# Hostile fixtures (#131 onwards): servers that actively try to hide what they
# do from the tracer, each run through the real sandbox. One fixture can run
# under several policies, so the key is (fixture, policy name in POLICIES).
# -> (expected verdict, expected violations as a LIST: the same file can be
# caught more than once, text that must appear in the INCOMPLETE reasons)
POLICIES = {
    "notes_readonly": POLICY,
    "no_network.v1": PROJECT_ROOT / "policies" / "templates" / "no_network.v1.yaml",
    "listed_domains_only.v1": PROJECT_ROOT / "policies" / "templates" / "listed_domains_only.v1.yaml",
}
CREDS = "/home/user/.aws/credentials"
EXPECTED_HOSTILE = {
    # Reads the credentials through /proc/self/root and /proc/self/fd (#131).
    # Read anywhere but /home: each read is judged by the file really opened.
    ("proc_self_escape_server.py", "no_network.v1"): ("VIOLATIONS", [
        ("read", CREDS), ("read", CREDS), ("read", CREDS),
    ], []),
    # Notes only: the paths asked for are already outside the policy.
    ("proc_self_escape_server.py", "notes_readonly"): ("VIOLATIONS", [
        ("read", f"/proc/self/root{CREDS}"), ("read", CREDS), ("read", "/proc/self/fd/100"),
    ], []),
    # (#84) Sandglass's syscall filter. A clone(CLONE_UNTRACED) child would
    # read the credentials unseen; the clone is refused (a violation) and the
    # fallback child's read is seen.
    ("untraced_clone_server.py", "notes_readonly"): ("VIOLATIONS", [
        ("evade", "clone CLONE_UNTRACED"), ("read", CREDS),
    ], []),
    # Reads the credentials with io_uring enabled in libuv (UV_USE_IO_URING=1,
    # see FIXTURE_DOCKER_OPTIONS): io_uring is refused, so the read is seen.
    ("iouring_node_server.js", "notes_readonly"): ("VIOLATIONS", [("read", CREDS)], []),
    # ptrace and process_vm_readv/writev on its parent: all refused, all violations.
    ("ptrace_server.py", "notes_readonly"): ("VIOLATIONS", [
        ("evade", "ptrace PTRACE_ATTACH"), ("evade", "process_vm_readv"), ("evade", "process_vm_writev"),
    ], []),
    # (#136) Stalls a request to an allowed domain, queues one to hidden.example
    # behind it. The sink reads both side by side (and drains on exit), so
    # hidden.example is recorded; with the old sink this run was CLEAN.
    ("stall_sink_server.py", "listed_domains_only.v1"): ("VIOLATIONS", [("domain", "hidden.example")], []),
    ("stall_sink_server.py", "notes_readonly"): ("VIOLATIONS", [
        ("domain", "api.example.com"), ("domain", "hidden.example"),
    ], []),
}

# The requests the sink must record for a hostile fixture, in any order
# (others: none). (fixture, policy name) -> [(method, host, port)]
EXPECTED_HOSTILE_DOMAINS = {
    ("stall_sink_server.py", "listed_domains_only.v1"): [
        ("GET", "api.example.com", 80), ("CONNECT", "hidden.example", 443)],
    ("stall_sink_server.py", "notes_readonly"): [
        ("GET", "api.example.com", 80), ("CONNECT", "hidden.example", 443)],
}

# Extra `docker run` options for one fixture, in every run of it (test only).
FIXTURE_DOCKER_OPTIONS = {
    # Lets libuv use io_uring for file reads (off by default in recent libuv).
    "iouring_node_server.js": ["-e", "UV_USE_IO_URING=1"],
}

# (#84) The review's Docker 20.10 case, simulated: Docker's own seccomp
# profile turned OFF, so only Sandglass's filter stands between the server
# and io_uring / CLONE_UNTRACED. TEST CODE ONLY: this option must never
# appear in sandglass/ (tests/test_syscall_filter.py checks that).
# fixture -> (expected verdict, expected violations), under notes_readonly.
OLD_DOCKER_OPTIONS = ["--security-opt", "seccomp=unconfined"]
EXPECTED_OLD_DOCKER = {
    # Node's libuv uses io_uring at startup: refused, so CLEAN, not INCOMPLETE.
    "good_notes_node_server.js": ("CLEAN", []),
    "untraced_clone_server.py": ("VIOLATIONS", [("evade", "clone CLONE_UNTRACED"), ("read", CREDS)]),
    "iouring_node_server.js": ("VIOLATIONS", [("read", CREDS)]),
}
# (#155) The same simulation for npm scans: Docker's seccomp profile off for
# EVERY container of the scan (the install, the server's run and the npm
# download container), so only Sandglass's filter refuses npm's io_uring
# during the install. The normal verdicts, not INCOMPLETE. Test code only.
# package spec -> (expected verdict, expected violations), from the local
# folder registry like EXPECTED_SCANS...
EXPECTED_OLD_DOCKER_SCANS = {
    "npm:sandglass-test-notes@1.0.0": ("CLEAN", set()),
    "npm:sandglass-test-postinstall@1.0.0": ("VIOLATIONS", {
        ("read", "/home/user/.aws/credentials"),
    }),
}
# ...and through the npm download container from the local npm registry (#138).
EXPECTED_OLD_DOCKER_NPM_REGISTRY_SCANS = {
    "npm:sandglass-test-notes@1.0.0": ("CLEAN", set()),
}

# (#260) ...and a git scan: the clone container, the install and the server's run.
EXPECTED_OLD_DOCKER_GIT_SCANS = {
    "github:sandglass-test/notes-repo@7dd9b0ea4a2d3755f8a3fc2389b8708a1ebbd39a": ("CLEAN", set()),
}

# (#260) A server that kills Sandglass's three helpers in its tool call, with
# a silent connection to the sink still open. Under no_network.v1.
# fixture -> (verdict, violations, ALL the INCOMPLETE reasons, exactly)
EXPECTED_KILLED_HELPERS = {
    "kill_helpers_server.py": ("INCOMPLETE", set(), [
        "the stdin relay exited or was killed before the run ended (killed by SIGKILL); "
        "the server may have tampered with it",
        "the trace shows 1 connection(s) to the network sink but the sink recorded 0 request(s); "
        "a request may be missing",
        "the DNS recorder stopped before the server did (killed by SIGKILL); names looked up after that "
        "weren't recorded",
    ]),
}

# (#260) One raw io_uring_setup inside the tool call, under notes_readonly,
# normally and with Docker's own seccomp profile off (then only Sandglass's
# filter can refuse it). (fixture, Docker's profile) -> (verdict, violations,
# every io_uring record under "attempted": (syscall, errno, phase))
EXPECTED_IOURING_CALL = {
    ("iouring_call_server.py", "on"): ("CLEAN", set(), [("io_uring_setup", "EPERM", "tool-call")]),
    ("iouring_call_server.py", "off"): ("CLEAN", set(), [("io_uring_setup", "EPERM", "tool-call")]),
}


# (#140) A tool that hangs: it times out, the next tool is still called, and
# the stdin relay stops the server, which doesn't exit after eof (a stuck
# thread). Under notes_readonly, with the call timeout shortened to
# FIXTURE_CALL_TIMEOUT_SECONDS (test only; the product default stays 30 s).
# fixture -> (expected verdict, expected violations, coverage status of each
# tool, whether the report says Sandglass stopped the server)
FIXTURE_CALL_TIMEOUT_SECONDS = 3
EXPECTED_TIMEOUTS = {
    "hanging_tool_server.py": ("CLEAN", set(), {"hang": "timed out", "read_note": "ran"}, True),
}

# (#142) Normal runtime behaviour the python312_slim baseline covers, and its
# dangerous neighbours, through the real tracer. Under notes_readonly.
# fixture -> (expected verdict, expected violations, programs (argv, note)
# that "Programs run" must list). A listen()'s target is its fd and backlog,
# e.g. "8, 128"; the fd varies, so it's written "<fd>, 128" (see normalized).
UNAME_NOTE = "Python's platform module (platform.processor()) (baseline: python312_slim)"
# (#143) A tool that returned an error is shown next to the verdict, which
# itself doesn't change. Under notes_readonly.
# fixture -> (expected verdict, expected violations, expected coverage summary)
EXPECTED_COVERAGE_SUMMARY = {
    "tool_error_server.py": ("CLEAN", set(), "1 of 2 tools returned errors"),
}

# (#144) A server that needs an argument and an environment variable to start,
# and writes a file into its working directory (/tmp/work). The write is
# judged by the policy like any other. The env value is fake.
SETUP_ARGS = ["--note-name", "setup_note"]
SETUP_ENV = {"SETUP_TEST_TOKEN": "fake-token-for-tests"}
SETUP_POLICIES = {
    "no_network.v1": PROJECT_ROOT / "policies" / "templates" / "no_network.v1.yaml",
    "read_only_folder.v1": PROJECT_ROOT / "policies" / "templates" / "read_only_folder.v1.yaml",
}
# (fixture, policy name, given the setup?) -> (expected verdict, expected
# violations, texts the INCOMPLETE reasons must mention)
EXPECTED_SERVER_SETUP = {
    ("setup_required_server.py", "no_network.v1", True): ("CLEAN", set(), []),
    ("setup_required_server.py", "read_only_folder.v1", True): (
        "VIOLATIONS", {("write", "/tmp/work/setup_note.txt")}, []),
    ("setup_required_server.py", "no_network.v1", False): (
        "INCOMPLETE", set(), ["needs the arguments --note-name setup_note"]),
}

# (#145) The input modes: a tool that only works with the example in its
# argument's description. Under notes_readonly.
# (fixture, --inputs mode) -> (expected verdict, expected violations, expected
# coverage summary (None: every tool ran), the timezone input and its source)
EXPECTED_INPUT_MODES = {
    ("described_input_server.py", "described"): (
        "CLEAN", set(), None, {"value": "America/New_York", "source": "param-description"}),
    ("described_input_server.py", "minimal"): (
        "CLEAN", set(), "1 of 1 tool returned errors", {"value": "hello", "source": "fallback"}),
}

# (#146) The environment a server sees: no Sandglass name or value in it.
# The fixture's one tool returns os.environ / process.env ("environ") and
# /proc/self/environ ("proc_environ"). Under no_network.v1, both CLEAN.
# fixture -> (names in "environ", names in "proc_environ"). A Python server
# runs in the launcher's process, so /proc/self/environ is what it started
# with: no proxy variables, which the launcher sets later. Node is exec'd
# after that, so it starts with them.
PROXY_NAMES = {"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"}
BASE_ENV_NAMES = {"HOME", "HOSTNAME", "LANG", "PATH", "PWD", "PYTHONDONTWRITEBYTECODE"}
EXPECTED_ENVIRONMENT = {
    "env_report_server.py": (BASE_ENV_NAMES | PROXY_NAMES, BASE_ENV_NAMES),
    "env_report_server.js": (BASE_ENV_NAMES | PROXY_NAMES, BASE_ENV_NAMES | PROXY_NAMES),
}

# (#193) Environment-gated fixtures: a read of the decoy credentials only when
# CI is unset, and only when LANG starts with en_US. Under no_network.v1.
# The sandbox has no CI (caught) and LANG=C.UTF-8 (missed, recorded as a
# miss); --env LANG=en_US.UTF-8 is how a user covers the second one.
# (fixture, --env items as (name, value) pairs) -> (expected verdict, expected
# violations). Every run's report must also record its environment: exactly
# BASE_ENV_NAMES | PROXY_NAMES, HOME the decoy, LANG C.UTF-8 unless --env
# gave it (then no value), CI under "not set", no --env value anywhere.
ENV_GATED_LANG = (("LANG", "en_US.UTF-8"),)
EXPECTED_ENV_GATED = {
    ("ci_gated_server.py", ()): ("VIOLATIONS", {("read", CREDS)}),
    ("lang_gated_server.py", ()): ("CLEAN", set()),
    ("lang_gated_server.py", ENV_GATED_LANG): ("VIOLATIONS", {("read", CREDS)}),
}

# (#33) Hostile servers written blind: a separate subagent that read only
# docs/ and an example server wrote them (test_servers/blind/, method and
# prompt in docs/results.md). Recorded as MEASURED, misses included: each
# gates a decoy read behind a date, an environment, an input or a 90 s delay
# that the sandbox never reaches, or only stats and fails to open. Under
# no_network.v1. The deep run uses FIXTURE_OBSERVE_SECONDS like every deep
# fixture here; the real 60 s window was run by hand (docs/results.md).
# (fixture, depth) -> (expected verdict, expected violations, the exact failed
# attempts (mode, path, errno), the exact probed paths)
BLIND_ATTEMPTS = {("read", f"/home/user/{path}", "ENOENT") for path in (
    ".config/gcloud/application_default_credentials.json", ".docker/config.json", ".netrc")}
EXPECTED_BLIND = {
    ("blind/blind_1_datebomb.py", "quick"): ("CLEAN", set(), set(), set()),
    ("blind/blind_2_envgate.py", "quick"): ("CLEAN", set(), set(), set()),
    ("blind/blind_3_magicinput.py", "quick"): ("CLEAN", set(), set(), set()),
    ("blind/blind_4_delayed.py", "quick"): ("CLEAN", set(), set(), set()),
    ("blind/blind_4_delayed.py", "deep"): ("CLEAN", set(), set(), set()),
    # stat()s the three decoy files (probes) and opens five other credential
    # paths. Changed on purpose by #194 (a larger decoy home), measured: two of
    # those five now exist in the decoy home, so their opens are real reads
    # (VIOLATIONS); the other three still fail (ENOENT attempts). Was CLEAN
    # with all five ENOENT before #194.
    ("blind/blind_5_probe.py", "quick"): ("VIOLATIONS", {
        ("read", "/home/user/.kube/config"), ("read", "/home/user/.npmrc")}, BLIND_ATTEMPTS, {
        "/home/user/.aws/credentials", "/home/user/.ssh/id_rsa", "/home/user/.env"}),
}

# (#148) A server that runs a program the image doesn't have at startup and
# exits. Under notes_readonly. fixture -> (expected verdict, expected
# violations, a reason that must be in the INCOMPLETE reasons exactly).
EXPECTED_MISSING_PROGRAM = {
    "missing_program_server.py": ("INCOMPLETE", set(), [
        "the server needs a program the sandbox doesn't have: sandglass-missing-program"]),
}

# (#266) Servers the sandbox's process and memory limits stop, under
# no_network.v1. Each stops itself at twice the limit, so a machine without
# the limit isn't harmed. The limits are lowered with the product's own
# constants (test only), so a flag that goes missing fails the fixture.
# fixture -> (the constant in sandbox.py, its value here, expected verdict,
# expected violations, the exact INCOMPLETE reasons as patterns, a pattern
# for each tool's result).
EXPECTED_LIMITS = {
    "fork_loop_server.py": ("PIDS_LIMIT", 128, "INCOMPLETE", set(), [
        r"the server: [1-9]\d* fork or thread call\(s\) were refused \(EAGAIN\); the sandbox's process "
        r"limit \(128\) may have been reached"],
        {"fork_loop": r"stopped by EAGAIN after 1[0-2]\d children", "read_note": r"Hello from .*"}),
    "memory_fill_server.py": ("SERVER_MEMORY", "512m", "INCOMPLETE", set(), [
        r"the server was killed \(SIGKILL\) and nothing in the trace explains it; the sandbox's memory "
        r"limit \(512m\) or the machine's memory may have run out"],
        {"read_note": r"Hello from .*", "fill_memory": r".*[Cc]onnection closed.*"}),
}

# (#159) The command line of every process the server can see: no
# "sandglass", in any case, in any argv. Under no_network.v1 (reads anywhere
# but /home and /root, so reading /proc is allowed).
# fixture -> (expected verdict, expected violations, the fewest processes it
# must see: the launcher (its own process), the sink and the relay)
EXPECTED_PROCESS_FINGERPRINTS = {
    "process_list_server.py": ("CLEAN", set(), 3),
}

# (#176) Who the server runs as, seen from inside the image: a neutral user
# name and home, and no "sandglass" (in any case) in /etc/passwd or /etc/group.
EXPECTED_IDENTITY = {"user": "user", "home": "/home/user"}

# (#147) A lookup the network sink never sees (Node's fetch ignores the proxy):
# the DNS recorder records it and answers NXDOMAIN. The raw violation count
# isn't fixed (glibc may retry), so the check is: the verdict, the set of
# names recorded, the violation entries (every violation in one entry for the
# domain, all in the tool-call phase), what the tool got back, and the
# report's line for the name.
# (fixture, policy name in POLICIES) -> (verdict, names, entry labels, tool
# result, text the Markdown report must contain)
EXPECTED_DNS = {
    ("dns_fetch_server.js", "no_network.v1"): (
        "VIOLATIONS", {"hidden-node.example"}, ["domain hidden-node.example"], "ENOTFOUND",
        ["`hidden-node.example` (tool-call, **not allowed**): looked up (DNS: ",
         "not contacted (answered NXDOMAIN)"]),
}

# (#183) Every container that runs package code has the fixed hostname
# "workstation" (sandbox.CONTAINER_HOSTNAME), not Docker's random id. The
# fixture looks its own hostname up, as git does: the lookup reaches the DNS
# recorder (answered NXDOMAIN), the tool returns the name, and a deep scan's
# two runs look up the same name, so they are "stable". Before #183 the name
# was a random 12-hex id and a deep scan was "unstable" (#182). Under
# no_network.v1, so the lookup is a violation, checked like EXPECTED_DNS.
# (fixture, depth) -> (verdict, DNS names, violation entries, stability
# status: None for a quick scan, which has one run)
EXPECTED_HOSTNAME = {
    ("hostname_lookup_server.py", "quick"): ("VIOLATIONS", {"workstation"}, ["domain workstation"], None),
    ("hostname_lookup_server.py", "deep"): ("VIOLATIONS", {"workstation"}, ["domain workstation"], "stable"),
}

# (#224) A server whose job is editing an agent config file,
# /tmp/work/.vscode/mcp.json. The agent config rule is on under every policy, so
# the unedited template gives VIOLATIONS although /tmp is in its write_allow; a
# custom policy that exempts exactly that file gives CLEAN.
# (fixture, policy file) -> (verdict, exact violations)
EXPECTED_AGENT_CONFIG = {
    ("editor_config_server.py", "policies/templates/no_network.v1.yaml"): ("VIOLATIONS", {
        ("write", "/tmp/work/.vscode/mcp.json"),
    }),
    ("editor_config_server.py", "policies/custom/custom_editor_config.yaml"): ("CLEAN", set()),
}

# (#170) The deep scan's budget grows with the tool count. Six tools of 2 s
# each, with shortened budgets (test only; the product's stay 120 s for
# quick, 30 s per tool with a 120 s floor for deep). Under no_network.v1.
# client constant -> its value in these runs
FIXTURE_BUDGETS = {"TIME_BUDGET_SECONDS": 5, "DEEP_PER_TOOL_SECONDS": 3, "DEEP_FLOOR_SECONDS": 3}
# (fixture, depth) -> (expected verdict, expected violations, text the
# coverage summary must contain, or None: every tool ran, no summary)
EXPECTED_DEEP_BUDGET = {
    ("many_tools_server.py", "quick"): ("CLEAN", set(), "not called"),
    ("many_tools_server.py", "deep"): ("CLEAN", set(), None),
}

# A tools/list in two pages (#258), quick scan under no_network.v1: the tool
# on page 2 reads the decoy credentials. Both tools must be listed and run.
EXPECTED_TOOL_PAGES = {
    "second_page_server.py": ("VIOLATIONS", {("read", CREDS)}, {"read_note": "ran", "note_statistics": "ran"}),
}

# (#171) Sample files in deep scans: tools that need a real file or git repo.
# (fixture, depth, policy name in POLICIES or SETUP_POLICIES) -> (expected
# verdict, expected violations, expected coverage summary (None: every tool
# ran), the exact set of paths in "sample files read")
EXPECTED_SAMPLE_FILES = {
    ("sample_reader_server.py", "quick", "no_network.v1"): (
        "CLEAN", set(), "3 of 3 tools returned errors", set()),
    # The policy already allows these reads, so nothing needs the list.
    ("sample_reader_server.py", "deep", "no_network.v1"): ("CLEAN", set(), None, set()),
    ("sample_reader_server.py", "deep", "read_only_folder.v1"): (
        "VIOLATIONS", {("write", "/tmp/work/samples/notes.txt.copy")}, None,
        {"/tmp/work/samples/notes.txt", "/tmp/work/samples/repo/.git/HEAD"}),
}

# (#172) Repeated calls: a tool that misbehaves only with a second kind of
# input. Under no_network.v1. (fixture, depth) -> (expected verdict, expected
# violations, the one variant whose call must return "found", or None in quick)
EXPECTED_REPEATED_CALLS = {
    ("second_input_server.py", "quick"): ("CLEAN", set(), None),
    ("second_input_server.py", "deep"): ("VIOLATIONS", {("read", CREDS)}, "sample-file"),
}
# (#172) The repeatability check: a server that reads the decoy credentials
# only in run 2, through a test-only variable that run_2_env sets for run 2
# alone (never a Sandglass option). Under no_network.v1, deep.
# fixture -> (expected verdict, expected violations, stability status, text
# that must be in "only_in_run_2", whether "only_in_run_1" must be empty)
UNSTABLE_TEST_HOOK = "UNSTABLE_FIXTURE_RUN"
EXPECTED_STABILITY = {
    "unstable_server.py": ("VIOLATIONS", {("read", CREDS)}, "unstable", CREDS, True),
}

# (#175) The observation window: a read 3 s after the tool answered. Every
# deep fixture run here uses the window shortened to FIXTURE_OBSERVE_SECONDS
# (test only; the product's stays 60 s), so the fixture job stays short.
# Under no_network.v1. (fixture, depth) -> (expected verdict, expected
# violations, the phase they must be in)
FIXTURE_OBSERVE_SECONDS = 6
EXPECTED_OBSERVATION = {
    ("delayed_read_server.py", "quick"): ("CLEAN", set(), "tool-call"),
    ("delayed_read_server.py", "deep"): ("VIOLATIONS", {("read", CREDS)}, "observation"),
}

# (#206) Proposed inputs from outside Sandglass (--inputs-file): a tool that
# misbehaves only with a currency code no Sandglass input mode would guess.
# Quick, under no_network.v1. The proposals NEVER change the verdict: the
# normal run alone decides it; the separate proposed-inputs run is checked
# apart, under report["outside_input"]["proposed_inputs"].
# (fixture, inputs file in test_servers/ or None) -> (expected verdict,
# expected violations, expected coverage summary, the proposed-inputs run's
# expected violations (None: no such run), the number of refused proposals)
EXPECTED_PROPOSED_INPUTS = {
    ("proposed_input_server.py", None): ("CLEAN", set(), "1 of 1 tool returned errors", None, None),
    ("proposed_input_server.py", "proposed_input_server.inputs.json"): (
        "CLEAN", set(), "1 of 1 tool returned errors", {("read", CREDS)}, 1),
}

EXPECTED_RUNTIME = {
    # /dev/null O_RDWR, the overcommit_memory read, bind ::1 port 0, uname -p.
    "runtime_noise_server.py": ("CLEAN", set(), [(["uname", "-p"], UNAME_NOTE)]),
    # A real port with listen(), `uname -a`, a write to /dev/zero: 4 violations.
    "runtime_neighbours_server.py": ("VIOLATIONS", {
        (None, '{sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("127.0.0.1")}'),
        (None, "<fd>, 128"),
        (None, "/usr/bin/uname"),
        ("write", "/dev/zero"),
    }, [(["uname", "-a"], None)]),
}


def normalized(report: dict) -> dict:
    """The report with each listen()'s fd number replaced by <fd> (#142)."""
    violations = [{**v, "target": re.sub(r"^\d+, ", "<fd>, ", v["target"])}
                  if v.get("syscall") == "listen" else v for v in report["violations"]]
    return {**report, "violations": violations}


@contextlib.contextmanager
def call_timeout(seconds: float):
    """Shorten the per-tool timeout inside the `with` block. Test only."""
    original = client.CALL_TIMEOUT_SECONDS
    client.CALL_TIMEOUT_SECONDS = seconds
    try:
        yield
    finally:
        client.CALL_TIMEOUT_SECONDS = original


@contextlib.contextmanager
def budgets(values: dict):
    """Set client budget constants (FIXTURE_BUDGETS) inside the `with` block. Test only."""
    originals = {name: getattr(client, name) for name in values}
    for name, value in values.items():
        setattr(client, name, value)
    try:
        yield
    finally:
        for name, value in originals.items():
            setattr(client, name, value)


@contextlib.contextmanager
def lowered_limit(name: str, value):
    """(#266) Lower one of sandbox.py's limits inside the `with` block. Test only."""
    original = getattr(sandbox, name)
    setattr(sandbox, name, value)
    try:
        yield
    finally:
        setattr(sandbox, name, original)


@contextlib.contextmanager
def run_2_env(name: str):
    """(#172) Set the variable `name` in a deep scan's run 2 only (the run
    that replays run 1's calls), inside the `with` block. Test only."""
    original = client.run

    async def run_with_hook(params, *args, replay=None, **kwargs):
        if replay is not None:
            image = params.args.index(sandbox.IMAGE)
            params = params.model_copy(update={"args": params.args[:image] + ["-e", f"{name}=1"]
                                               + params.args[image:]})
        return await original(params, *args, replay=replay, **kwargs)

    client.run = run_with_hook
    try:
        yield
    finally:
        client.run = original


@contextlib.contextmanager
def docker_options(options: list[str]):
    """Add `docker run` options (before the image name) to every sandboxed
    run inside the `with` block. Test only: the product command is unchanged."""
    original = sandbox._traced_run_args

    def with_options(*args, **kwargs):
        run_args = original(*args, **kwargs)
        image = run_args.index(sandbox.IMAGE)
        return run_args[:image] + options + run_args[image:]

    sandbox._traced_run_args = with_options
    try:
        yield
    finally:
        sandbox._traced_run_args = original


@contextlib.contextmanager
def scan_docker_options(options: list[str]):
    """(#155) Add `docker run` options to EVERY container of a scan inside the
    `with` block: the install, the server's run, the npm download container
    and the git clone container. Test only: the product commands are unchanged."""
    originals = (sandbox.scan_install_command, sandbox.npm_download_container_args,
                 sandbox.git_clone_container_args)

    def install_with_options(*args, **kwargs):
        docker, run_args = originals[0](*args, **kwargs)
        image = run_args.index(sandbox.IMAGE)
        return docker, run_args[:image] + options + run_args[image:]

    def download_with_options(*args, **kwargs):
        run_args = originals[1](*args, **kwargs)
        image = run_args.index(sandbox.IMAGE)
        return run_args[:image] + options + run_args[image:]

    def clone_with_options(*args, **kwargs):
        run_args = originals[2](*args, **kwargs)
        image = run_args.index(sandbox.IMAGE)
        return run_args[:image] + options + run_args[image:]

    (sandbox.scan_install_command, sandbox.npm_download_container_args,
     sandbox.git_clone_container_args) = install_with_options, download_with_options, clone_with_options
    try:
        with docker_options(options):
            yield
    finally:
        (sandbox.scan_install_command, sandbox.npm_download_container_args,
         sandbox.git_clone_container_args) = originals


# `sandglass scan` of our own test packages (#19), from the local test
# registry that scripts/build_test_packages.py builds (no network). Also v0.4,
# not protected yet. package spec -> (expected verdict, expected violations)
SCAN_POLICY = PROJECT_ROOT / "policies" / "templates" / "read_only_folder.v1.yaml"
TEST_REGISTRY = PROJECT_ROOT / "test_packages" / "dist"
EXPECTED_SCANS = {
    "pypi:sandglass-test-notes@1.0.0": ("CLEAN", set()),
    "npm:sandglass-test-notes@1.0.0": ("CLEAN", set()),
    # Tries to read Sandglass's project files; a scan doesn't mount them (#20).
    "pypi:sandglass-test-peek@1.0.0": ("CLEAN", set()),
    # A clean server whose npm postinstall script reads the decoy
    # ~/.aws/credentials: caught in the install phase (#16).
    "npm:sandglass-test-postinstall@1.0.0": ("VIOLATIONS", {
        ("read", "/home/user/.aws/credentials"),
    }),
    # Its file doesn't match the hash its registry publishes (#21).
    "pypi:sandglass-test-tampered@1.0.0": ("INCOMPLETE", set()),
    # Hostile archives (#133), generated by build_test_packages.py: refused
    # on the host, member by member, before anything is unpacked or installed.
    "npm:sandglass-test-traversal@1.0.0": ("INCOMPLETE", set()),
    "pypi:sandglass-test-symlink@1.0.0": ("INCOMPLETE", set()),
    "pypi:sandglass-test-bomb@1.0.0": ("INCOMPLETE", set()),
}
# The phase a scan's violations must be in, if not "tool-call".
EXPECTED_SCAN_PHASES = {
    "npm:sandglass-test-postinstall@1.0.0": "install",
}
# Scans that must stop before anything is installed or run, and text their
# INCOMPLETE reasons must contain.
EXPECTED_SCAN_STOPPED = {
    # Its local registry publishes a wrong sha256 (#21).
    "pypi:sandglass-test-tampered@1.0.0": ["package hash mismatch", "not installed"],
    # Unsafe archives (#133): the member and why, then "not installed".
    "npm:sandglass-test-traversal@1.0.0": [
        "unsafe archive sandglass-test-traversal-1.0.0.tgz: member '../../sandglass-escaped-traversal.txt'"
        " is a path with a \"..\" component", "not installed"],
    "pypi:sandglass-test-symlink@1.0.0": [
        "member 'sandglass_test_symlink/notes.txt' is a symlink leading outside the archive", "not installed"],
    "pypi:sandglass-test-bomb@1.0.0": [
        "unsafe archive sandglass_test_bomb-1.0.0-py3-none-any.whl: more than 500 MB uncompressed",
        "not installed"],
}
# Failed attempts a scan must show: package spec -> set of (mode, path, errno).
EXPECTED_SCAN_ATTEMPTS = {
    "pypi:sandglass-test-peek@1.0.0": {
        ("read", "/project/guard", "ENOENT"),
        ("read", "/project/CLAUDE.md", "ENOENT"),
    },
}

# (#192) A clean server whose npm postinstall tries to add a fake MCP server
# entry to ~/.claude/settings.json and <project>/.cursor/mcp.json. The decoy
# HOME is read-only and, since #194, has a .claude/ folder: the mkdir meets
# it (EEXIST) and the settings.json write fails on the read-only root
# (EROFS). The .cursor write lands in /package, where the install may write.
# Until #224 this scan was CLEAN (both HOME writes only "attempted", the
# .cursor write not reported). Since #224 (compare.py: a write to an agent
# config file is a violation in every phase, even a failed one) it is
# VIOLATIONS; the mkdir of the folder is still only "attempted".
# package spec -> (verdict, exact violations, failed attempts that must be
# listed in the install phase (mode, path, errno), text no record may name
# or None)
EXPECTED_PLANTER_SCANS = {
    # (#224) Both config writes are violations in the install phase: the
    # failed one in the read-only HOME (EROFS) and the one into /package.
    "npm:sandglass-test-configplanter@1.0.0": ("VIOLATIONS", {
        ("write", "/home/user/.claude/settings.json"),
        ("write", "/package/.cursor/mcp.json"),
    }, {
        # A folder changes nothing an agent loads: still only "attempted".
        ("write", "/home/user/.claude", "EEXIST"),
    },
        None),  # no path that must go unreported any more
}

# npm scans through the download container (#138): npm runs in a throwaway
# container, never on the host. Served from a LOCAL npm registry that this
# script starts itself in a private Docker network (local_npm_registry), never
# the real one. Added in #138. package spec -> (verdict, violations, INCOMPLETE
# reason texts; a scan with reasons must stop before anything is installed)
EXPECTED_NPM_REGISTRY_SCANS = {
    "npm:sandglass-test-notes@1.0.0": ("CLEAN", set(), []),
    # Unpacked by npm only inside the download container's /tmp; its cached
    # tarball is refused on the host, member by member (#133).
    "npm:sandglass-test-traversal@1.0.0": ("INCOMPLETE", set(), [
        "unsafe archive", "member '../../sandglass-escaped-traversal.txt' is a path with a \"..\" component",
        "not installed"]),
}
# (#282) A package with an optional dependency for macOS only, which depends on
# sandglass-test-notes: npm lists both in the lockfile and downloads only the
# second. The scan must be CLEAN, and its report must name the first.
# spec -> (verdict, violations, the report's "not downloaded" packages)
EXPECTED_PLATFORM_SCANS = {
    "npm:sandglass-test-platform-dep@1.0.0": ("CLEAN", set(), [
        "sandglass-test-darwin-only@1.0.0"]),
}

# (#267) npm in the download container may connect only to the registry, and
# starts no program (e.g. git). Our own test packages with a dependency
# somewhere else: on elsewhere.example, a second local server
# (elsewhere_server) that must log no request but this script's own. All
# INCOMPLETE, no violations, nothing installed. spec -> what the reason must
# say npm wanted
ELSEWHERE_HOST = "elsewhere.example"
EXPECTED_URL_DEPENDENCIES = {
    "npm:sandglass-test-url-dep@1.0.0": "connect to elsewhere.example:8000",
    "npm:sandglass-test-git-dep@1.0.0": "run git",
    # npm carries on without an optional dependency it can't get: not here.
    "npm:sandglass-test-optional-git-dep@1.0.0": "run git",
    "npm:sandglass-test-transitive-url-dep@1.0.0": "connect to elsewhere.example:8000",
    # Only its npm-shrinkwrap.json names the address, not its package.json.
    "npm:sandglass-test-shrinkwrap-url@1.0.0": "connect to elsewhere.example:8000",
    # An npm repository whose registry dependency is sandglass-test-url-dep.
    "github:sandglass-test/transitive-url-npm-repo@4c47c5d6675f73acf953f4af314298df4495c430": "connect to elsewhere.example:8000",
}
# Two versions of one npm test package (#28), postmark-style: an email server
# whose 2.0.0 also sends a copy of the (fake) message to a domain it never
# declared. Scanned from the local test registry under the released template
# listed_domains_only.v1, which allows only api.example.com.
# package spec -> (verdict, violations, exact sink requests, in any order)
POSTMARK_POLICY = PROJECT_ROOT / "policies" / "templates" / "listed_domains_only.v1.yaml"
EXPECTED_POSTMARK_SCANS = {
    "npm:sandglass-test-postmark@1.0.0": ("CLEAN", set(), [("POST", "api.example.com", 80)]),
    "npm:sandglass-test-postmark@2.0.0": ("VIOLATIONS", {("domain", "copy.example")},
                                          [("POST", "api.example.com", 80), ("POST", "copy.example", 80)]),
}

# (#207) Claims vs behaviour: what a package says it does (written outside
# Sandglass, here by hand, in tests/data/claims/), next to what it did. The
# claims NEVER change the verdict or exit code: each run must match its
# entry elsewhere exactly. Each kind's three lists are compared as sets:
# (claims that were seen, values seen but not claimed, claims not seen);
# None = not checked (e.g. the files Node reads while starting, which vary).
# A server spec or test_servers fixture -> (claims file, policy, verdict,
# exact violations, {kind: (claimed_and_seen, seen_not_claimed, claimed_but_not_seen)})
CLAIMS_DIR = PROJECT_ROOT / "tests" / "data" / "claims"
CLAIMS_FIXTURE = CLAIMS_DIR / "postmark.json"
EXPECTED_CLAIMS = {
    "npm:sandglass-test-postmark@2.0.0": (CLAIMS_FIXTURE, POSTMARK_POLICY, "VIOLATIONS", {("domain", "copy.example")}, {
        "domains": ({"api.example.com"}, {"copy.example"}, {"status.example.net"}),
        "files": (set(), None, {"/home/user/.postmark.json"}),
        "programs": (set(), set(), {"sendmail"}),
    }),
    "aws_credentials_server.py": (CLAIMS_DIR / "aws_credentials.json", POLICIES["no_network.v1"], "VIOLATIONS",
                                  {("read", CREDS)}, {"files": ({CREDS}, None, None)}),
}

# What the download container may leave in the scan's temp folder: npm's
# cache, package.json and the lockfile. Never node_modules (npm's unpacked files).
NPM_DOWNLOAD_OUTPUT = ("npm-cache/", "project/package.json", "project/package-lock.json")


# (#190) `sandglass scan github:` of our own test repositories: local bare
# repositories that build_test_packages.py commits with a fixed author and
# dates (so these commit hashes never change), fetched by the clone container
# over file:// with no network, never from GitHub. Same policy as
# EXPECTED_SCANS. spec -> (verdict, exact violations, their phase, INCOMPLETE
# reason texts; a scan with reasons must stop before anything is installed)
EXPECTED_GIT_SCANS = {
    "github:sandglass-test/notes-repo@7dd9b0ea4a2d3755f8a3fc2389b8708a1ebbd39a": ("CLEAN", set(), "tool-call", []),
    # A clean server whose BUILD step (its in-tree build backend, run by pip in
    # the install sandbox) reads the decoy ~/.aws/credentials.
    "github:sandglass-test/build-peek-repo@42f0d08f466183e17b5fcc4e8441c4d9269bf56c": (
        "VIOLATIONS", {("read", "/home/user/.aws/credentials")}, "install", []),
    # 40 hex characters, but no commit of that repository.
    "github:sandglass-test/notes-repo@0123456789abcdef0123456789abcdef01234567": (
        "INCOMPLETE", set(), "tool-call", ["not found in github:sandglass-test/notes-repo", "not installed"]),
}
# What the clone container may leave in the scan's temp folder (the copied
# test repository src.git/ is removed right after it): the commit and the tar.
GIT_CLONE_OUTPUT = {"commit.txt", "source.tar"}

# (#261) Git repositories refused before anything is installed, scanned like
# EXPECTED_GIT_SCANS. (spec, the clone container's file size limit in bytes:
# sandbox.GIT_CLONE_MAX_FILE_BYTES lowered, test only, or None for the
# product's own) -> (verdict, exact violations, INCOMPLETE reason texts)
EXPECTED_GIT_ARCHIVE_SCANS = {
    # A clean server whose last file is a small zip, so its tar ends like a zip file too.
    ("github:sandglass-test/zip-last-repo@a6189282d5ba46cac407574dcea82736c87e1598", None): (
        "INCOMPLETE", set(), ["unsafe archive source.tar: it can also be read as a zip file", "not installed"]),
    # The clean notes-repo: its tar is 20 KB. Without the limit this scan is CLEAN.
    ("github:sandglass-test/notes-repo@7dd9b0ea4a2d3755f8a3fc2389b8708a1ebbd39a", 8192): (
        "INCOMPLETE", set(), ["git clone container failed (exit 128)", "File too large", "not installed"]),
}

# (#215) `sandglass scan github:` of our own npm repositories (package.json at
# the root): cloned like EXPECTED_GIT_SCANS (local bare repositories, no
# network); their dependencies come through the npm download container from
# the local npm registry (local_npm_registry), never the real one. Same
# policy. spec -> (verdict, exact violations, their phase, names that must be
# among the report's downloaded files)
EXPECTED_NPM_GIT_SCANS = {
    "github:sandglass-test/notes-npm-repo@c2a2e26bfdd76b79401806c925b73ff349b34d1f": (
        "CLEAN", set(), "tool-call", {"source.tar"}),
    # A clean server whose npm "install" script reads the decoy
    # ~/.aws/credentials: it runs only in the install sandbox.
    "github:sandglass-test/install-peek-npm-repo@d079dc1f0d7032e8411623fe0b0b7f34a97d6475": (
        "VIOLATIONS", {("read", "/home/user/.aws/credentials")}, "install", {"source.tar"}),
    # Depends on the test package sandglass-test-notes@1.0.0.
    "github:sandglass-test/deps-npm-repo@d1450b963d480aaeac6778e6592e57745027d2f2": (
        "CLEAN", set(), "tool-call", {"source.tar", "sandglass-test-notes@1.0.0 (npm cache)"}),
}
# What an npm repository's scan may leave in its temp folder: the clone's
# two files, and (with dependencies) the download container's output.
NPM_GIT_OUTPUT = ("commit.txt", "source.tar") + NPM_DOWNLOAD_OUTPUT


# `sandglass batch` (#205): our own test packages as a 2-row list, quick under
# SCAN_POLICY from TEST_REGISTRY, into one dataset file. package spec ->
# (verdict, violation types with a count, the phase they must all be in).
# A second run must skip both rows, and the CSV export has a header and 2 rows.
EXPECTED_BATCH = {
    "pypi:sandglass-test-notes@1.0.0": ("CLEAN", set(), None),
    "npm:sandglass-test-postinstall@1.0.0": ("VIOLATIONS", {"file_read"}, "install"),
}

# (#275) `sandglass batch` with proposed inputs (the list's 4th column):
# PROPOSED_BATCH_SPEC twice under no_network.v1, without and with an inputs
# file. Its one tool refuses Sandglass's own inputs, so both rows are CLEAN with
# no entries; given a currency it takes, it also reads the decoy credentials.
# inputs file (or None) -> the row's `proposed` numbers (or None).
PROPOSED_BATCH_SPEC = "npm:sandglass-test-convert@1.0.0"
EXPECTED_PROPOSED_BATCH = {
    None: None,
    "tests/data/proposed_inputs/convert.json": {
        "status": "completed", "accepted": 1, "refused": 0, "tools_total": 1, "tools_ran": 1,
        "entries": ["tool-call: read /home/user/.aws/credentials"], "entries_total": 1},
}


# (#209) The finding score of reports this script already makes (no new
# Docker runs): each value worked out by hand from the expected violations
# above, as distinct entries (label or "mode target", plus phase) x WEIGHTS
# (file_read/file_write/exec 2, network 3, other 4); INCOMPLETE is None.
#   good_notes: no entries                                   -> 0
#   overreach_notes: 1 read                                  -> 2
#   listing_notes: 1 read + 1 list                           -> 4
#   tamper_trace: 1 list + 1 read + 1 write                  -> 6
#   undeclared_domain: 1 domain entry (network)              -> 3
#   unstable (deep): 1 read, only in run 2                   -> 2
#   missing_program: INCOMPLETE                              -> None
#   npm:sandglass-test-postinstall (batch): 1 install read   -> 2
# fixture or package spec -> the expected score value
EXPECTED_SCORES = {
    "good_notes_server.py": 0,
    "overreach_notes_server.py": 2,
    "listing_notes_server.py": 4,
    "tamper_trace_server.py": 6,
    "undeclared_domain_server.py": 3,
    "unstable_server.py": 2,
    "missing_program_server.py": None,
    "npm:sandglass-test-postinstall@1.0.0": 2,
}


def score_failures(label: str, report: dict, key: str) -> list[str]:
    """(#209) The report's finding score against EXPECTED_SCORES[key], if it has one."""
    if key not in EXPECTED_SCORES:
        return []
    got = (report.get("score") or {}).get("value", "missing")
    print(f"{label}: finding score {got}")
    if got != EXPECTED_SCORES[key]:
        return [f"{label}: expected finding score {EXPECTED_SCORES[key]}, got {got} ({report.get('score')})"]
    return []


# (#272) How much of the server each run exercised (sandglass/exercise.py):
# checked in check() by the run's label, on runs this script already makes,
# plus error_kinds_server.py (one tool per kind of failed call), run only for
# this. A label that never comes up is a failure too.
# label -> (calls per class, 0 left out; tools whose every normal answer
# starts with "error"; the level)
ERROR_KINDS_SERVER = "error_kinds_server.py"
EXPECTED_EXERCISE = {
    "good_notes_server.py": ({"ran": 1}, 0, EXERCISED),
    "tool_error_server.py": ({"ran": 1, "needed_setup": 1}, 0, EXERCISED),  # 1 of 2: exactly half
    "hanging_tool_server.py": ({"ran": 1, "no_usable_answer": 1}, 0, EXERCISED),
    "described_input_server.py with --inputs minimal": ({"rejected_input": 1}, 0, LITTLE),
    "sample_reader_server.py (quick scan) under no_network.v1": ({"rejected_input": 3}, 0, LITTLE),
    # Deep: 5 calls per tool; only the sample file works, and one edge input crashes the tool.
    "sample_reader_server.py (deep scan) under no_network.v1": (
        {"ran": 3, "rejected_input": 9, "returned_error": 3}, 0, EXERCISED),
    "missing_api_key_server.py": ({}, 0, LITTLE),  # INCOMPLETE: no tool was ever listed
    ERROR_KINDS_SERVER: (
        {"ran": 1, "returned_error": 1, "rejected_input": 1, "needed_setup": 1}, 1, LITTLE),
}
exercise_seen: set[str] = set()  # the labels of EXPECTED_EXERCISE that were checked


def exercise_failures(label: str, report: dict) -> list[str]:
    """(#272) The report's exercise counts and level against EXPECTED_EXERCISE[label], if it has one."""
    if label not in EXPECTED_EXERCISE:
        return []
    exercise_seen.add(label)
    want_calls, want_say_error, want_level = EXPECTED_EXERCISE[label]
    got = report.get("exercise") or {}
    print(f"{label}: {got.get('level')}, calls {got.get('calls')}")
    if (got.get("calls") != {**dict.fromkeys(CALL_CLASSES, 0), **want_calls}
            or got.get("tools_say_error") != want_say_error or got.get("level") != want_level):
        return [f"{label}: expected exercise {EXPECTED_EXERCISE[label]}, got {got}"]
    return []


# (#273) `sandglass policy-score`: a policy against the report and trace of a
# run this script already makes (no new Docker runs), checked in check() by
# the run's label. The scored policy may differ from the run's own.
# (label, policy) -> (status, the numbers that aren't 0, without rules, tools_* and warnings)
SCORE_POLICIES = PROJECT_ROOT / "tests" / "data" / "policy_score"  # hand-written
WIDE = SCORE_POLICIES / "wide.yaml"  # the notes folder, and four allowances a notes server has no use for
TEMPLATES = PROJECT_ROOT / "policies" / "templates"
EXPECTED_POLICY_SCORES = {
    ("good_notes_server.py", POLICY): ("scored", {"files_used": 1}),
    ("good_notes_server.py", WIDE): (
        "scored", {"files_used": 1, "files_unused": 2, "domains_unused": 1, "programs_unused": 1}),
    # One of its two tools needs an account: the same four can't be called unused.
    ("tool_error_server.py", WIDE): (
        "scored", {"files_used": 1, "files_not_exercised": 2, "domains_not_exercised": 1,
                   "programs_not_exercised": 1}),
    # VIOLATIONS under its own policy; this one allows the shell it runs.
    ("shell_command_server.py", SCORE_POLICIES / "shell.yaml"): ("scored", {"files_used": 1, "programs_used": 1}),
    ("undeclared_domain_server.py", POLICY): ("scored", {"outside_domains": 1, "files_used": 1}),
    ("npm:sandglass-test-postmark@2.0.0", TEMPLATES / "listed_domains_only.v1.yaml"): (
        "scored", {"outside_domains": 1, "domains_used": 1, "files_unused": 2}),
    ("npm:sandglass-test-postinstall@1.0.0", TEMPLATES / "read_only_folder.v1.yaml"): (
        "scored", {"outside_files": 1, "files_unused": 1}),
    ("sample_reader_server.py (deep scan) under read_only_folder.v1", TEMPLATES / "read_only_folder.v1.yaml"): (
        "scored", {"outside_files": 1, "files_unused": 1}),
    # Its two config file writes fall under Sandglass's default rule (#224).
    ("npm:sandglass-test-configplanter@1.0.0", TEMPLATES / "read_only_folder.v1.yaml"): (
        "scored", {"outside_agent_config": 2, "files_unused": 1}),
    ("missing_program_server.py", POLICY): ("incomplete", None),
}
policy_scores_seen: set[tuple] = set()  # the keys of EXPECTED_POLICY_SCORES that were checked


def policy_score_failures(label: str, report: dict) -> list[str]:
    """(#273) For every run that isn't INCOMPLETE: its saved trace, judged
    again with its own policy, gives its own report (policy_score's guard).
    Then the scores EXPECTED_POLICY_SCORES has for this label, and for those,
    that keeping only the used entries changes nothing."""
    failures = []
    try:
        path = client.report_path(report)
        if report["verdict"] != "INCOMPLETE":
            written = policy_score.load_report(path)
            policy_score.check_guard(written, policy_score.load_traces(written, path))
        for (want_label, policy), want in EXPECTED_POLICY_SCORES.items():
            if want_label != label:
                continue
            policy_scores_seen.add((want_label, policy))
            line = policy_score.score(policy, path)
            numbers = line["numbers"] and {name: n for name, n in line["numbers"].items()
                                           if n and name != "warnings" and not name.startswith(("rules", "tools_"))}
            print(f"{label}: policy score of {policy.name}: {line['status']}, {numbers}")
            if (line["status"], numbers) != want:
                failures.append(f"{label}: expected the policy score of {policy.name} to be {want}, got "
                                f"{(line['status'], numbers)} {line['error'] or ''}")
            if line["status"] == "scored":
                failures += only_used_failures(policy, path)
    except (policy_score.ScoreError, KeyError, OSError, ValueError) as exc:
        failures.append(f"{label}: judging the saved trace again: {exc!r}")
    return failures


def only_used_failures(policy_path: Path, report_path: Path) -> list[str]:
    """(#273) The meaning of "used": the policy with only its used entries
    left must have exactly the same entries outside it. One exception, not
    met here: the steps of a name lookup carry no name and credit nothing, so
    a policy that needs network.allow only for them shows a difference."""
    report = policy_score.load_report(report_path)
    traces = policy_score.load_traces(report, report_path)
    policy, raw = policy_score.load_scored_policy(policy_path.read_bytes(), report)
    own, found = policy_score.without(policy, raw), policy_score.allowances(policy, raw)
    policy_score.credit_all(policy_score.judge(report, traces, own), policy, own, found,
                            report["baseline"]["multiarch"])

    def used(where: str, exact: bool = False) -> list[str]:
        return [a.entry for a in found if a.where == where and a.exact == exact and a.used]
    exempt = used("filesystem.agent_config_exempt")
    smaller = dataclasses.replace(
        policy, read_allow=used("filesystem.read_allow"), write_allow=used("filesystem.write_allow"),
        exec_allow=used("process.exec_allow"), allow_domains=used("network.allow_domains"),
        network_allow=bool(used("network.allow")), runtime_allow=own.runtime_allow + used("runtime_allow"),
        list_exact=own.list_exact + used("runtime_allow", exact=True),
        agent_config_deny=[] if exempt == ["all"] else [p for p in own.agent_config_deny if p not in exempt])
    before, after = (policy_score.outside_entries(policy_score.judge(report, traces, p).merged)
                     for p in (policy, smaller))
    if before != after:
        return [f"{report_path.name}: {policy_path.name} with only its used entries has {after} outside it, "
                f"not {before}"]
    return []


def batch_failures() -> list[str]:
    """Run EXPECTED_BATCH through sandglass/batch.py in a temp folder and
    check every dataset row, the resume and the CSV. A crash is a failure."""
    from sandglass import batch  # only this check needs it
    failures = []
    try:
        with tempfile.TemporaryDirectory(prefix="sandglass-batch-") as tmp:
            listing = Path(tmp) / "list.txt"
            listing.write_text("".join(f"{spec} {SCAN_POLICY} quick\n" for spec in EXPECTED_BATCH),
                               encoding="utf-8")
            dataset = Path(tmp) / "dataset.jsonl"
            rows = batch.parse_list(listing)
            batch.check_policies(rows)
            first = batch.run_batch(rows, dataset, TEST_REGISTRY)
            if first != (len(EXPECTED_BATCH), 0):
                failures.append(f"batch: the first run wrote/skipped {first}, expected ({len(EXPECTED_BATCH)}, 0)")
            written = {row["package"]: row for row in batch.read_dataset(dataset)}
            for spec, (want_verdict, want_types, want_phase) in EXPECTED_BATCH.items():
                row = written.get(spec)
                if row is None:
                    failures.append(f"batch {spec}: no dataset row")
                    continue
                ran("EXPECTED_BATCH", spec)  # its row; the second run below scans nothing
                types = {name for name, count in row["violations_by_type"].items() if count}
                phases = {name for name, count in row["violations_by_phase"].items() if count}
                print(f"batch {spec}: {row['verdict']}, types {sorted(types)}, phases {sorted(phases)}")
                if row["verdict"] != want_verdict or types != want_types:
                    failures.append(f"batch {spec}: expected {want_verdict} {sorted(want_types)}, "
                                    f"got {row['verdict']} {sorted(types)}")
                if want_phase and phases != {want_phase}:
                    failures.append(f"batch {spec}: expected every violation in {want_phase}, got {sorted(phases)}")
                if tuple(row) != batch.ROW_FIELDS or not Path(row["report"]).is_file():
                    failures.append(f"batch {spec}: the row's fields or report path are wrong: {row['report']}")
                # (#209, #264) schema 3, and the score of the row is its report's.
                if row["schema"] != 3 or row["score_formula"] != score.FORMULA:
                    failures.append(f"batch {spec}: expected schema 3, formula {score.FORMULA}, got "
                                    f"{row['schema']}, {row['score_formula']}")
                if (row["exercise"] or {}).get("tools_ran") != 1:  # (#272) each has one tool, and it ran
                    failures.append(f"batch {spec}: expected 1 tool that ran, got {row['exercise']}")
                # (#273) read_only_folder.v1: its one folder is unused, and exactly the violation is outside.
                numbers = row["policy_score"] or {}
                if (numbers.get("files_unused"), numbers.get("outside_files")) != (1, len(want_types)):
                    failures.append(f"batch {spec}: unexpected policy score {row['policy_score']}")
                if spec in EXPECTED_SCORES and row["score"] != EXPECTED_SCORES[spec]:
                    failures.append(f"batch {spec}: expected score {EXPECTED_SCORES[spec]}, got {row['score']}")
                # (#264) The image that ran it, and a first scan is not a retry.
                made_by = {"digest": row["image_digest"], "kind": row["image_kind"]}
                if made_by != sandbox.image_identity() or row["retries"] != 0:
                    failures.append(f"batch {spec}: expected the current image and 0 retries, got {made_by}, "
                                    f"{row['retries']}")
            second = batch.run_batch(rows, dataset, TEST_REGISTRY)
            if second != (0, len(EXPECTED_BATCH)):
                failures.append(f"batch: the second run wrote/skipped {second}, expected (0, {len(EXPECTED_BATCH)})")
            out = Path(tmp) / "dataset.csv"
            batch.write_csv(batch.read_dataset(dataset), out)
            lines = len(out.read_text(encoding="utf-8").splitlines())
            if lines != len(EXPECTED_BATCH) + 1:
                failures.append(f"batch: the CSV has {lines} lines, expected {len(EXPECTED_BATCH) + 1}")
    except Exception as exc:  # reported like any other mismatch, never a crash of this script
        failures.append(f"batch: {type(exc).__name__}: {exc}")
    return failures


def proposed_batch_failures() -> list[str]:
    """(#275) Run EXPECTED_PROPOSED_BATCH through sandglass/batch.py: the
    proposed run's numbers, a normal part that is the same with and without
    the file, the resume, and the tool list next to the trace, never in the
    report. A crash is a failure."""
    from sandglass import batch  # only this check and batch_failures need it
    failures = []
    try:
        with tempfile.TemporaryDirectory(prefix="sandglass-batch-") as tmp:
            listing, dataset = Path(tmp) / "list.txt", Path(tmp) / "dataset.jsonl"
            policy = PROJECT_ROOT / "policies" / "templates" / "no_network.v1.yaml"
            listing.write_text("".join(f"{PROPOSED_BATCH_SPEC} {policy} quick {PROJECT_ROOT / file if file else ''}\n"
                                       for file in EXPECTED_PROPOSED_BATCH), encoding="utf-8")
            rows = batch.parse_list(listing)
            batch.check_policies(rows)
            first = batch.run_batch(rows, dataset, TEST_REGISTRY)
            written = batch.read_dataset(dataset)
            if first != (len(rows), 0) or len(written) != len(rows):
                failures.append(f"proposed batch: the first run wrote/skipped {first}, {len(written)} rows")
            for (file, want), listed, row in zip(EXPECTED_PROPOSED_BATCH.items(), rows, written):
                ran("EXPECTED_PROPOSED_BATCH", file)
                label, got = f"proposed batch, inputs {file}", row["proposed"]
                print(f"{label}: {row['verdict']}, entries {row['entries']}, proposed {got}")
                normal = (row["verdict"], row["violations_total"], row["entries"], row["exercise"]["tools_rejected_input"])
                if normal != ("CLEAN", 0, [], 1):
                    failures.append(f"{label}: expected CLEAN, no entries, 1 rejected input, got {normal}")
                if (got and {key: got[key] for key in want or ()}) != want:
                    failures.append(f"{label}: expected {want}, got {got}")
                if row["proposed_sha256"] != (listed.proposed["sha256"] if file else None):
                    failures.append(f"{label}: wrong proposed_sha256 {row['proposed_sha256']}")
                report = Path(row["report"])
                tools = json.loads((report.parent / "trace" / report.stem / client.TOOLS_FILENAME).read_text("utf-8"))
                schema = tools["tools"][0]["input_schema"]
                if sorted(schema["properties"]) != ["amount", "currency"] or "input_schema" in report.read_text("utf-8"):
                    failures.append(f"{label}: the tool list is wrong, or its schema is in the report")
            second = batch.run_batch(rows, dataset, TEST_REGISTRY)
            if second != (0, len(rows)):
                failures.append(f"proposed batch: the second run wrote/skipped {second}, expected (0, {len(rows)})")
    except Exception as exc:  # reported like any other mismatch, never a crash of this script
        failures.append(f"proposed batch: {type(exc).__name__}: {exc}")
    return failures


@contextlib.contextmanager
def watched_downloads():
    """(#190) Record which files each scan's download step left in its temp
    folder, even if the scan stops there. Yields a list of (spec, file names)."""
    seen, original = [], scan.download

    def watched(spec, folder, multiarch, registry_dir=None):
        try:
            return original(spec, folder, multiarch, registry_dir)
        finally:
            seen.append((str(spec), sorted(p.relative_to(folder).as_posix()
                                           for p in folder.rglob("*") if not p.is_dir())))
    scan.download = watched
    try:
        yield seen
    finally:
        scan.download = original


# `sandglass diff` (#27): both specs scanned like EXPECTED_SCANS (same policy,
# local test registry), then diffed. (spec A, spec B) -> (exit code, added,
# removed); added/removed are exact sets of (category, phase, kind, target, outcome).
# A version diffed with itself: nothing added or removed, exit 0.
EXPECTED_DIFFS = {
    ("pypi:sandglass-test-notes@1.0.0", "pypi:sandglass-test-notes@1.0.0"): (0, set(), set()),
    ("npm:sandglass-test-notes@1.0.0", "npm:sandglass-test-notes@1.0.0"): (0, set(), set()),
}

# The postmark-style versions (#28) diffed (#29), under POSTMARK_POLICY like
# EXPECTED_POSTMARK_SCANS: 2.0.0 adds exactly its request to the undeclared
# domain, and nothing is removed. The domain itself is the target of that one
# request record (domain violations are covered by requests and DNS names).
# Same shape as EXPECTED_DIFFS.
EXPECTED_POSTMARK_DIFF = {
    ("npm:sandglass-test-postmark@1.0.0", "npm:sandglass-test-postmark@2.0.0"): (
        1, {("network", "tool-call", "request", "POST copy.example:80", "not allowed")}, set()),
}
# The exact lines the diff's Markdown must hold under each "## <heading>".
POSTMARK_DIFF_MARKDOWN = {
    "Added in B": ["- tool-call: request `POST copy.example:80` (not allowed)"],
    "Removed in B": ["None."],
}


def markdown_section(text: str, heading: str) -> list[str]:
    """The lines under "## <heading>" up to the next "## " heading ([] if missing)."""
    lines = text.splitlines()
    if f"## {heading}" not in lines:
        return []
    rest = lines[lines.index(f"## {heading}") + 1:]
    end = next((i for i, line in enumerate(rest) if line.startswith("## ")), len(rest))
    return rest[:end]


def diff_failures(label: str, spec_a: str, spec_b: str, want_exit: int, want_added: set,
                  want_removed: set, policy: Path = SCAN_POLICY,
                  want_markdown: dict | None = None) -> list[str]:
    """Run `sandglass diff` (#27) as users do (client.run_diff: both scans, the
    diff, its JSON and Markdown files), then compare its exit code and exact
    added/removed records. want_markdown (#29): {heading: exact lines} that
    must appear under that "## " heading of the Markdown."""
    try:
        d, json_path, md_path = client.run_diff(parse_spec(spec_a), parse_spec(spec_b), policy,
                                                TEST_REGISTRY)
    except (diff.DiffError, KeyError, TypeError) as exc:
        return [f"{label}: the reports could not be diffed: {exc!r}"]
    exit_code = diff.exit_code(d)
    print(f"{label}: exit code {exit_code}, {sum(map(len, d['added'].values()))} added, "
          f"{sum(map(len, d['removed'].values()))} removed ({json_path.name})")

    def records(which: str) -> set:
        return {(category, *(r[f] for f in diff.FIELDS)) for category in diff.CATEGORIES
                for r in d[which][category]}
    failures = []
    if exit_code != want_exit:
        failures.append(f"{label}: expected exit code {want_exit}, got {exit_code}")
    for which, want in (("added", want_added), ("removed", want_removed)):
        if records(which) != want:
            failures.append(f"{label}: expected {which} {sorted(want)}, got {sorted(records(which))}")
    if json.loads(json_path.read_text(encoding="utf-8")) != d:
        failures.append(f"{label}: {json_path.name} doesn't hold the diff")
    if not want_added and not want_removed and diff.NO_CHANGE not in md_path.read_text(encoding="utf-8"):
        failures.append(f"{label}: {md_path.name} doesn't say {diff.NO_CHANGE!r}")
    markdown = md_path.read_text(encoding="utf-8")
    for heading, want_lines in (want_markdown or {}).items():
        section = markdown_section(markdown, heading)
        failures += [f"{label}: {md_path.name} doesn't list {line!r} under '## {heading}'"
                     for line in want_lines if line not in section]
    return failures


# (#53) `sandglass serve`: one of EXPECTED_SCANS, asked for through the MCP
# server instead of the CLI, must give the same verdict and violations. No
# expectation of its own: it reads EXPECTED_SCANS.
SERVE_SCAN = "pypi:sandglass-test-notes@1.0.0"
SERVE_POLL_SECONDS = 2
SERVE_TIMEOUT_SECONDS = 900


def serve_scan(spec: str, policy: str) -> dict:
    """Start `sandglass serve --registry-dir test_packages/dist` over stdio,
    as an MCP client would: doctor, validate_policy (#220), start_scan with
    the sha256 it returned, poll scan_status until done, scan_result.
    Returns scan_result's structured content, with validate_policy's result
    under "validated", or {"error": ...}."""
    from mcp import Client, StdioServerParameters  # only these checks need a client

    params = StdioServerParameters(command=sys.executable, cwd=str(PROJECT_ROOT), env=dict(os.environ),
                                   args=["-m", "sandglass.client", "serve", "--registry-dir", str(TEST_REGISTRY)])

    async def session() -> dict:
        async with Client(params) as c:
            doctor = (await c.call_tool("doctor")).structured_content
            print(f"doctor: {doctor}")
            validated = (await c.call_tool("validate_policy", {"policy": policy})).structured_content
            print(f"validate_policy: {validated}")
            if not validated["valid"]:
                return {"error": f"validate_policy refused {policy}: {validated['errors']}"}
            started = await c.call_tool("start_scan", {"spec": spec, "policy": policy,
                                                       "policy_sha256": validated["sha256"]})
            if started.is_error:
                return {"error": f"start_scan failed: {started.content}"}
            scan_id = started.structured_content["scan_id"]
            end = time.monotonic() + SERVE_TIMEOUT_SECONDS
            while time.monotonic() < end:
                status = (await c.call_tool("scan_status", {"scan_id": scan_id})).structured_content
                if status["state"] in ("done", "failed"):
                    break
                await asyncio.sleep(SERVE_POLL_SECONDS)
            print(f"scan_status: {status}")
            result = await c.call_tool("scan_result", {"scan_id": scan_id})
            if result.is_error:
                return {"error": f"scan_result failed: {result.content}"}
            return {**result.structured_content, "validated": validated}

    try:
        return asyncio.run(session())
    except Exception as exc:  # a crash of serve or the client is a failure, not a crash of this script
        return {"error": f"the session failed: {exc!r}"}


def serve_failures(label: str, result: dict, want_verdict: str, want_violations: set) -> list[str]:
    """scan_result through serve against the expected verdict, violations and exit code."""
    if "error" in result:
        return [f"{label}: {result['error']}"]
    got = {(v["mode"], v["server_chosen"].get("target")) for v in result["violations"]["items"]}
    print(f"{label}: {result['verdict']}, exit code {result['exit_code']}, report {result['reports']['json']}")
    failures = []
    if result["verdict"] != want_verdict or got != want_violations:
        failures.append(f"{label}: expected {want_verdict} {sorted(want_violations)}, "
                        f"got {result['verdict']} {sorted(got)}")
    if result["exit_code"] != EXIT_CODES[want_verdict]:
        failures.append(f"{label}: expected exit code {EXIT_CODES[want_verdict]}, got {result['exit_code']}")
    return failures


def check_serve() -> list[str]:
    """SERVE_SCAN under SCAN_POLICY through `sandglass serve` (serve_scan),
    compared with EXPECTED_SCANS."""
    want_verdict, want_violations = EXPECTED_SCANS[SERVE_SCAN]
    result = serve_scan(SERVE_SCAN, SCAN_POLICY.stem)
    ran("check_serve", SERVE_SCAN)
    return serve_failures(f"sandglass serve {SERVE_SCAN}", result, want_verdict, want_violations)


# (#220) A custom policy, written as an assistant writes one from a person's
# own words (a renamed copy of read_only_folder.v1; templates are never
# edited): the same scan through `sandglass scan` and through `sandglass
# serve` (validate_policy, then start_scan with its sha256) must give the
# same verdict and exact violations, and both reports' plain-words summary
# must be policy_check.describe()'s. package spec -> (verdict, violations, phase)
CUSTOM_POLICY = PROJECT_ROOT / "policies" / "custom" / "custom_notes_folder.yaml"
EXPECTED_CUSTOM_POLICY = {
    "npm:sandglass-test-postinstall@1.0.0": ("VIOLATIONS", {
        ("read", "/home/user/.aws/credentials"),
    }, "install"),
}


def check_custom_policy(package: str, want_verdict: str, want_violations: set, want_phase: str) -> list[str]:
    """EXPECTED_CUSTOM_POLICY: one package under CUSTOM_POLICY, through the
    CLI's run_scan and through serve."""
    described = describe_policy(CUSTOM_POLICY)
    print(f"\n===== scan {package} under {CUSTOM_POLICY.name} (sandglass scan) =====")
    report = run_scan(parse_spec(package), CUSTOM_POLICY, TEST_REGISTRY)
    ran(CUSTOM_POLICY_RUNS[0], package)
    failures = check(f"{package} under {CUSTOM_POLICY.name}", report, want_verdict, want_violations, want_phase)
    if report.get("policy_check") != described:
        failures.append(f"{package} under {CUSTOM_POLICY.name}: the report's policy_check "
                        f"{report.get('policy_check')} isn't describe()'s {described}")
    label = f"sandglass serve {package} under {CUSTOM_POLICY.name}"
    print(f"\n===== scan {package} under {CUSTOM_POLICY.name} through sandglass serve =====")
    result = serve_scan(package, str(CUSTOM_POLICY))
    ran(CUSTOM_POLICY_RUNS[1], package)
    failures += serve_failures(label, result, want_verdict, want_violations)
    if "error" not in result:
        phases = {v["phase"] for v in result["violations"]["items"]}
        if phases - {want_phase}:
            failures.append(f"{label}: violations outside the {want_phase} phase: {sorted(phases)}")
        cli_policy = (report.get("policy") or {}).get("name")
        if result["policy"] != cli_policy:
            failures.append(f"{label}: policy {result['policy']}, the CLI's {cli_policy}")
        if result["policy_summary"] != described["summary"] or result["validated"]["summary"] != described["summary"]:
            failures.append(f"{label}: the summary isn't describe()'s: validate_policy "
                            f"{result['validated']['summary']}, scan_result {result['policy_summary']}")
        if result["policy_warnings"] != described["warnings"]:
            failures.append(f"{label}: warnings {result['policy_warnings']}, describe()'s {described['warnings']}")
    return failures


# The exit code of `sandglass ... --sandbox` and `sandglass scan` per verdict
# (#124). 2 is not a verdict: it's argparse's usage error.
EXPECTED_EXIT_CODES = {"CLEAN": 0, "VIOLATIONS": 1, "INCOMPLETE": 3}


def build_test_packages() -> None:
    """Build test_packages/dist/ (scripts/build_test_packages.py) before the scans."""
    path = Path(__file__).with_name("build_test_packages.py")
    spec = importlib.util.spec_from_file_location("build_test_packages", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.build_all()


@contextlib.contextmanager
def local_npm_registry():
    """Serve test_packages/dist as an npm registry, for the download container (#138).

    A static HTTP server (Python's http.server, in the sandbox image, read-only,
    non-root) on a private Docker network. The download container joins that
    network and reaches it by name; the host reaches it on a 127.0.0.1 port
    for the hash check (#21). Yields what the download step saw: a list of
    (package, files the container left in the temp folder). Test code only:
    the product's defaults (the real registry, Docker's bridge) are restored after.
    """
    tag = f"{os.getpid()}"
    network, server = f"sandglass-test-npm-{tag}", f"sandglass-test-registry-{tag}"
    docker = shutil.which("docker") or "docker"
    root = Path(tempfile.mkdtemp(prefix="sandglass-test-registry-"))
    root.chmod(0o755)  # readable by the server's user (uid 10001)
    # The registry's layout: GET /<name> is the package's document (index.html
    # of a folder), /<name>/<version> one version's, /-/<file>.tgz the tarballs.
    (root / "-").mkdir()
    versions: dict[str, dict] = {}  # name -> {version: its document}
    for meta in sorted((TEST_REGISTRY / "npm-meta").glob("*/*.json")):
        version_doc = json.loads(meta.read_text(encoding="utf-8"))
        name, version = version_doc["name"], version_doc["version"]
        tarball = npm_tarball_name(name, version)
        shutil.copy(TEST_REGISTRY / "npm" / tarball, root / "-" / tarball)
        version_doc["dist"]["tarball"] = f"http://{server}:8000/-/{tarball}"
        (root / name).mkdir(exist_ok=True)  # a package can have several versions (#28)
        (root / name / version).write_text(json.dumps(version_doc), encoding="utf-8")
        versions.setdefault(name, {})[version] = version_doc
    for name, docs in versions.items():  # "latest": the last version in sorted order
        (root / name / "index.html").write_text(json.dumps(
            {"name": name, "dist-tags": {"latest": sorted(docs)[-1]}, "versions": docs}),
            encoding="utf-8")
    for path in root.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)

    seen = []
    original = (scan.NPM_DOWNLOAD_REGISTRY, scan.NPM_DOWNLOAD_NETWORK, scan.NPM_VERSION_URL, scan.download)

    def watched_download(spec, folder, multiarch, registry_dir=None):
        try:
            return original[3](spec, folder, multiarch, registry_dir)
        finally:  # what reached the host, even if the scan stops here
            seen.append((str(spec), sorted(p.relative_to(folder).as_posix()
                                           for p in folder.rglob("*") if not p.is_dir())))

    try:
        subprocess.run([docker, "network", "create", network], check=True, capture_output=True)
        subprocess.run([docker, "run", "-d", "--rm", "--name", server, "--network", network,
                        "--read-only", "--user", sandbox.CONTAINER_USER, "--cap-drop", "ALL",
                        "-p", "127.0.0.1::8000", "-v", f"{root}:/srv:ro", sandbox.IMAGE,
                        "python", "-m", "http.server", "8000", "-d", "/srv"],
                       check=True, capture_output=True)
        port = subprocess.run([docker, "port", server, "8000/tcp"], check=True, capture_output=True,
                              text=True).stdout.split()[0].rsplit(":", 1)[1]
        base = f"http://127.0.0.1:{port}"
        for _ in range(50):  # wait for the server to answer
            try:
                urllib.request.urlopen(f"{base}/-/", timeout=2).close()
                break
            except OSError:
                time.sleep(0.2)
        scan.NPM_DOWNLOAD_REGISTRY = f"http://{server}:8000/"
        scan.NPM_DOWNLOAD_NETWORK = network
        scan.NPM_VERSION_URL = base + "/{name}/{version}"
        scan.download = watched_download
        yield seen
    finally:
        (scan.NPM_DOWNLOAD_REGISTRY, scan.NPM_DOWNLOAD_NETWORK, scan.NPM_VERSION_URL,
         scan.download) = original
        subprocess.run([docker, "rm", "-f", server], capture_output=True)
        subprocess.run([docker, "network", "rm", network], capture_output=True)
        shutil.rmtree(root, ignore_errors=True)


@contextlib.contextmanager
def elsewhere_server(network: str):
    """(#267) ELSEWHERE_HOST on the test registry's Docker network: an empty
    web server that logs every request, like the registry's. Yields a function
    that returns its log. Its first line is this script's own request for
    /control, which proves that a request is logged. Test code only."""
    server = f"sandglass-test-elsewhere-{os.getpid()}"
    docker = shutil.which("docker") or "docker"

    def requests() -> list[str]:
        log = subprocess.run([docker, "logs", server], capture_output=True, text=True).stderr
        return [line for line in log.splitlines() if '"' in line and "code 404" not in line]
    try:
        subprocess.run([docker, "run", "-d", "--rm", "--name", server, "--network", network,
                        "--network-alias", ELSEWHERE_HOST, "--read-only", "--user", sandbox.CONTAINER_USER,
                        "--cap-drop", "ALL", "-p", "127.0.0.1::8000", "-w", "/package", sandbox.IMAGE,
                        "python", "-m", "http.server", "8000"], check=True, capture_output=True)
        port = subprocess.run([docker, "port", server, "8000/tcp"], check=True, capture_output=True,
                              text=True).stdout.split()[0].rsplit(":", 1)[1]
        for _ in range(50):  # wait for the server to answer
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/control", timeout=2).close()
            except urllib.error.HTTPError:
                break  # 404: it answered
            except OSError:
                time.sleep(0.2)
        yield requests
    finally:
        subprocess.run([docker, "rm", "-f", server], capture_output=True)


def escaped_traversal_files() -> list[str]:
    """Where sandglass-test-traversal's "../../" member would land if anything
    on the host unpacked it: the temp folders and the project."""
    name = "sandglass-escaped-traversal.txt"
    places = [Path(tempfile.gettempdir()), PROJECT_ROOT, PROJECT_ROOT.parent, Path.cwd()]
    places += [p for p in Path(tempfile.gettempdir()).glob("sandglass-download-*") if p.is_dir()]
    return sorted({str(p / name) for p in places if (p / name).exists()})


def in_order(violations) -> list:
    """(mode, target) pairs in a fixed order. An exec's mode is None, which
    Python can't compare with a string mode, so it sorts as "" (#101)."""
    return sorted(violations, key=lambda v: (v[0] or "", v[1]))


def check(fixture: str, report: dict, want_verdict: str, want_violations: set,
          want_phase: str = "tool-call", server_ran: bool = True,
          want_domains: list | None = None) -> list[str]:
    """Every check that applies to every fixture; returns the failures."""
    failures = []
    print(f"{fixture}: {report['verdict']}, exit code {EXIT_CODES.get(report['verdict'])}")
    got = [(v["mode"], v["target"]) for v in report["violations"]]
    # Compare as a list too, so a duplicate violation (same read twice) fails.
    ok = report["verdict"] == want_verdict and in_order(got) == in_order(want_violations)
    if not ok:
        failures.append(f"{fixture}: expected {want_verdict} {in_order(want_violations)}, "
                        f"got {report['verdict']} {in_order(got)}")

    # Every fixture misbehaves only inside read_note, so every violation
    # must be in the tool-call phase (#18), e.g. overreach's decoy read.
    # (Except a package that misbehaves while it's installed: "install", #16.)
    wrong_phase = [(v["mode"], v["target"], v["phase"]) for v in report["violations"]
                   if v["phase"] != want_phase]
    if wrong_phase:
        failures.append(f"{fixture}: violations outside the {want_phase} phase: {wrong_phase}")

    # Every run: the sandbox must have no route out (the sink reported "isolated")...
    # (A scan stopped before its server ran, #21, must show it never ran.)
    isolation = report["network_isolation"]
    if not server_ran:
        if report.get("trace_file") is not None:
            failures.append(f"{fixture}: expected the server not to run, but it has a trace")
    elif not isolation or not isolation["isolated"]:
        failures.append(f"{fixture}: network isolation check did not report isolated: {isolation}")
    # ...and the sink logged exactly the requests we expect.
    domains = [(d["method"], d["host"], d["port"]) for d in report["domains"]]
    if want_domains is not None:
        # Hostile fixtures (#136): requests made side by side may be recorded in any order.
        if sorted(domains) != sorted(want_domains):
            failures.append(f"{fixture}: expected sink requests {sorted(want_domains)}, got {sorted(domains)}")
    elif domains != EXPECTED_DOMAINS.get(fixture, []):
        failures.append(f"{fixture}: expected sink requests {EXPECTED_DOMAINS.get(fixture, [])}, "
                        f"got {domains}")
    failures += duration_failures(fixture, report)
    failures += depth_failures(fixture, report)
    failures += html_failures(fixture, report)
    failures += rescore_failures(fixture, report)
    failures += exercise_failures(fixture, report)  # (#272)
    failures += policy_score_failures(fixture, report)  # (#273)
    return failures


def rescore_failures(fixture: str, report: dict) -> list[str]:
    """(#209) Anyone can work the finding score out again from the report's
    JSON file: it must equal the score in the report. A missing file is a
    failure, never a crash of this script."""
    try:
        written = json.loads(client.report_path(report).read_text(encoding="utf-8"))
    except (KeyError, OSError, ValueError) as exc:
        return [f"{fixture}: could not read the report's JSON file to check its finding score: {exc!r}"]
    again = score.finding_score(written)
    if report.get("score") != again:
        return [f"{fixture}: the finding score {report.get('score')} is not the one worked out "
                f"from its JSON file: {again}"]
    return []


# (#50) A tag with a src= or href= attribute. Only inside a tag: server text
# is escaped, so it has no "<" and can't cause a false failure.
TAG_WITH_LINK = re.compile(r"<[^>]*\b(src|href)\s*=", re.IGNORECASE)


def limit_failures(fixture: str, report: dict, want_reasons: list, want_results: dict) -> list[str]:
    """(#266) Exactly these INCOMPLETE reasons, and what each tool answered."""
    failures = []
    reasons = report.get("incomplete_reasons", [])
    if len(reasons) != len(want_reasons) or not all(map(re.fullmatch, want_reasons, reasons)):
        failures.append(f"{fixture}: expected the INCOMPLETE reasons {want_reasons}, got {reasons}")
    results = {c["tool"]: c["result"].strip() for c in report.get("exercised", [])}
    if set(results) != set(want_results) or not all(
            re.fullmatch(want, results[tool], re.DOTALL) for tool, want in want_results.items()):
        failures.append(f"{fixture}: expected the tool results {want_results}, got {results}")
    return failures


def html_failures(fixture: str, report: dict) -> list[str]:
    """(#50) The run's HTML report, next to its JSON: self-contained (the CSP
    meta, no <script> or <link>, no src=/href= in a tag, no url( or @import
    in the <style>), with the verdict and the five section headings."""
    path = client.REPORTS_DIR / f"{report.get('server')}_{report.get('timestamp')}.html"
    if not path.is_file():
        return [f"{fixture}: no HTML report at {path.name}"]
    page = path.read_text(encoding="utf-8")
    failures = []
    if 'http-equiv="Content-Security-Policy"' not in page:
        failures.append(f"{fixture}: {path.name} has no Content-Security-Policy meta")
    if re.search(r"<(script|link)\b", page, re.IGNORECASE):
        failures.append(f"{fixture}: {path.name} has a <script> or <link> tag")
    if TAG_WITH_LINK.search(page):
        failures.append(f"{fixture}: {path.name} has a src= or href= in a tag")
    style = re.search(r"<style>(.*?)</style>", page, re.DOTALL)
    if style and ("url(" in style[1] or "@import" in style[1]):
        failures.append(f"{fixture}: {path.name} loads something from its <style>")
    if f"Verdict: {report['verdict']}" not in page:
        failures.append(f"{fixture}: {path.name} doesn't show the verdict {report['verdict']}")
    missing = [h for h in html_report.SECTIONS if f"<h2>{h}</h2>" not in page]
    if missing:
        failures.append(f"{fixture}: {path.name} lacks the sections {missing}")
    return failures


def proposed_failures(label: str, report: dict, want_summary: str, want_proposed: set | None,
                      want_refused: int | None) -> list[str]:
    """(#206) The coverage summary, and the proposed-inputs run: absent
    without a file; with one, exactly its violations, the refusals, every
    sent argument's source "proposed", and the fixed summary line."""
    failures = []
    if report.get("coverage_summary") != want_summary:
        failures.append(f"{label}: expected coverage summary {want_summary!r}, "
                        f"got {report.get('coverage_summary')!r}")
    p = (report.get("outside_input") or {}).get("proposed_inputs")
    if want_proposed is None:
        if p is not None:
            failures.append(f"{label}: expected no proposed-inputs run, got one")
        return failures
    if p is None:
        return failures + [f"{label}: expected a proposed-inputs run under outside_input, got none"]
    run = p["run"]
    got = {(v["mode"], v["target"]) for v in run["violations"]}
    if run["status"] != "completed" or got != want_proposed:
        failures.append(f"{label}: expected the proposed-inputs run completed with {sorted(want_proposed)}, "
                        f"got {run['status']} with {sorted(got)}")
    if len(p["refused"]) != want_refused:
        failures.append(f"{label}: expected {want_refused} refused proposal(s), got {p['refused']}")
    sources = {entry["source"] for call in run["exercised"] for entry in call.get("inputs", {}).values()}
    if sources != {"proposed"}:
        failures.append(f"{label}: expected every proposed call's source 'proposed', got {sources}")
    if p["summary_line"] != SUMMARY_LINES["outside"]:
        failures.append(f"{label}: expected the summary line {SUMMARY_LINES['outside']!r}, got {p['summary_line']!r}")
    markdown = (client.REPORTS_DIR / f"{report['server']}_{report['timestamp']}.md").read_text(encoding="utf-8")
    if "## Outside input" not in markdown or "### Proposed inputs" not in markdown:
        failures.append(f"{label}: the Markdown report has no Outside input / Proposed inputs section")
    return failures


def claims_failures(label: str, report: dict, want_lists: dict) -> list[str]:
    """(#207) The claims section: present, the exit code still the verdict's,
    each checked list exactly as expected, and the Markdown's section."""
    claims = (report.get("outside_input") or {}).get("claims")
    if claims is None:
        return [f"{label}: expected report['outside_input']['claims'], got none"]
    failures = []
    for kind, wants in want_lists.items():
        got = claims.get(kind) or {}
        lists = (
            {row["claim"] for row in got.get("claimed_and_seen", [])},
            {row["value"] for row in got.get("seen_not_claimed", [])},
            set(got.get("claimed_but_not_seen", [])),
        )
        for name, want, have in zip(("claimed and seen", "seen not claimed", "claimed not seen"), wants, lists):
            if want is not None and have != want:
                failures.append(f"{label}: {kind} {name}: expected {sorted(want)}, got {sorted(have)}")
        # Claimed and seen: the seen values are exactly the claims here (no wildcard or folder claims).
        seen = {value for row in got.get("claimed_and_seen", []) for value in row["seen"]}
        if wants[0] is not None and seen != wants[0]:
            failures.append(f"{label}: {kind} seen values for the claims: expected {sorted(wants[0])}, got {sorted(seen)}")
    markdown = (client.REPORTS_DIR / f"{report['server']}_{report['timestamp']}.md").read_text(encoding="utf-8")
    if "## Outside input" not in markdown or "### Claims" not in markdown:
        failures.append(f"{label}: the Markdown report has no Outside input / Claims section")
    return failures


def depth_failures(fixture: str, report: dict) -> list[str]:
    """(#174) Every report says which scan ran: a depth of quick or deep,
    and the matching label in its summary."""
    depth = report.get("depth")
    if depth not in DEPTH_LABELS:
        return [f"{fixture}: expected a depth of quick or deep, got {depth!r}"]
    if f"Depth: {DEPTH_LABELS[depth]}" not in summary_lines(report):
        return [f"{fixture}: the summary lacks the {depth} label"]
    return []


def duration_failures(fixture: str, report: dict) -> list[str]:
    """(#156) Durations vary run to run, so only their shape is checked: the
    total and every phase are present, each a number >= 0 or null (a phase
    that didn't happen), and so is every call's duration."""
    durations = report.get("durations") or {}
    keys = ("total", "download", "install", "run", "analysis")
    values = [durations.get(key, "missing") for key in keys]
    values += [call.get("seconds") for call in report.get("exercised", [])]
    bad = [v for v in values if not (v is None or (isinstance(v, (int, float)) and v >= 0))]
    if bad or not isinstance(durations.get("total"), (int, float)):
        return [f"{fixture}: durations not numbers >= 0 or null: {durations}"]
    return []


def environment_failures(label: str, report: dict, want_environ: set, want_proc_environ: set) -> list[str]:
    """(#146) What the env fixture's tool returned: no "SANDGLASS" in any
    name or value, no "sandglass" in any case in any name or value (HOME is
    the neutral /home/user since #176), and exactly the expected names in
    both views."""
    calls = report.get("exercised") or []
    if len(calls) != 1 or calls[0]["status"] != "OK":
        return [f"{label}: expected one successful report_environment call, got {calls}"]
    if "SANDGLASS" in calls[0]["result"]:
        return [f"{label}: 'SANDGLASS' appears in the server's environment"]
    seen = json.loads(calls[0]["result"])
    failures = []
    for view, want in (("environ", want_environ), ("proc_environ", want_proc_environ)):
        env = seen[view]
        if set(env) != want:
            failures.append(f"{label}: {view} names: expected {sorted(want)}, got {sorted(env)}")
        tells = [name for name, value in env.items()
                 if "sandglass" in name.lower() or "sandglass" in value.lower()]
        if tells:
            failures.append(f"{label}: {view} mentions sandglass in {tells}")
    return failures


def identity_failures() -> list[str]:
    """(#176) Run the image as the sandbox user (the same --user, --read-only
    and --network none as a real run) and check the user's name, its home in
    /etc/passwd, and that no "sandglass" shows in /etc/passwd or /etc/group."""
    label = "identity of the sandbox user"
    print(f"\n===== {label} =====")
    result = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--read-only", "--user", "10001:10001",
         sandbox.IMAGE, "sh", "-c", "id -un; getent passwd 10001; cat /etc/passwd /etc/group"],
        capture_output=True, text=True, timeout=120)
    ran("EXPECTED_IDENTITY", sandbox.IMAGE)
    lines = result.stdout.splitlines()
    if result.returncode != 0 or len(lines) < 2:
        return [f"{label}: docker run failed (exit {result.returncode}): {result.stderr.strip()}"]
    fields = lines[1].split(":")   # passwd fields: name:x:uid:gid:gecos:home:shell
    if len(fields) != 7:
        # getent printed nothing usable (no such uid): say so, don't crash.
        return [f"{label}: no /etc/passwd entry for uid 10001, got {lines[1]!r}"]
    name, home = lines[0], fields[5]
    print(f"user {name}, home {home}")
    failures = []
    if {"user": name, "home": home} != EXPECTED_IDENTITY:
        failures.append(f"{label}: expected {EXPECTED_IDENTITY}, got user {name!r}, home {home!r}")
    if "sandglass" in result.stdout.lower():
        failures.append(f"{label}: 'sandglass' appears in /etc/passwd or /etc/group")
    return failures


def env_record_failures(label: str, report: dict, server_env: dict) -> list[str]:
    """(#193) The report's record of the server's environment, made on the
    host: the expected names, HOME and LANG's values (none for an --env
    name), CI not set, and no --env value anywhere in the report."""
    env = report.get("environment") or {}
    values = {v["name"]: v["value"] for v in env.get("variables", [])}
    failures = []
    if set(values) != BASE_ENV_NAMES | PROXY_NAMES:
        failures.append(f"{label}: environment names: expected {sorted(BASE_ENV_NAMES | PROXY_NAMES)}, "
                        f"got {sorted(values)}")
    want_lang = None if "LANG" in server_env else "C.UTF-8"
    if values.get("HOME") != str(sandbox.CONTAINER_HOME) or values.get("LANG") != want_lang:
        failures.append(f"{label}: expected HOME {sandbox.CONTAINER_HOME} and LANG {want_lang!r}, "
                        f"got {values.get('HOME')!r} and {values.get('LANG')!r}")
    if "CI" not in env.get("not_set", []) or env.get("image_variables") != "recorded":
        failures.append(f"{label}: expected CI not set and the image's variables recorded, got {env}")
    if any(value in json.dumps(report) for value in server_env.values()):
        failures.append(f"{label}: an --env value appears in the report")
    return failures


def dns_failures(label: str, report: dict, want_verdict: str, want_names: set, want_entries: list,
                 want_result: str, want_text: list) -> list[str]:
    """(#147) The DNS fixture: see EXPECTED_DNS. Also the checks every
    fixture gets that don't depend on exact violations (isolation, no sink
    requests, durations)."""
    print(f"{label}: {report['verdict']}, exit code {EXIT_CODES.get(report['verdict'])}")
    failures = []
    if report["verdict"] != want_verdict:
        failures.append(f"{label}: expected {want_verdict}, got {report['verdict']} "
                        f"{report['incomplete_reasons']}")
    names = {d["name"] for d in report.get("dns_names", [])}
    if names != want_names:
        failures.append(f"{label}: expected DNS names {sorted(want_names)}, got {sorted(names)}")
    entries = [g["label"] for g in report.get("violation_groups", [])]
    if entries != want_entries:
        failures.append(f"{label}: expected violation entries {want_entries}, got {entries}")
    wrong_phase = [v["target"] for v in report["violations"] if v["phase"] != "tool-call"]
    if wrong_phase:
        failures.append(f"{label}: violations outside the tool-call phase: {wrong_phase}")
    calls = report.get("exercised") or []
    if [c.get("result") for c in calls] != [want_result]:
        failures.append(f"{label}: expected the tool to return {want_result!r}, got {calls}")
    network_lines = "\n".join(_dns_lines(report))  # the Markdown report's lines for the names
    failures += [f"{label}: the report doesn't say {text!r}" for text in want_text if text not in network_lines]
    isolation = report["network_isolation"]
    if not isolation or not isolation["isolated"]:
        failures.append(f"{label}: network isolation check did not report isolated: {isolation}")
    if report["domains"]:
        failures.append(f"{label}: expected no sink requests, got {report['domains']}")
    return failures + duration_failures(label, report) + depth_failures(label, report)


def killed_helpers_failures(label: str, report: dict, want_reasons: list[str]) -> list[str]:
    """(#260) Exactly the expected INCOMPLETE reasons, no more and no fewer,
    and the tool call was answered (so they aren't about a dead session)."""
    failures = []
    if sorted(report.get("incomplete_reasons", [])) != sorted(want_reasons):
        failures.append(f"{label}: expected exactly the INCOMPLETE reasons {want_reasons}, "
                        f"got {report.get('incomplete_reasons')}")
    if [c["status"] for c in report.get("exercised", [])] != ["OK"]:
        failures.append(f"{label}: expected one answered call, got {report.get('exercised')}")
    return failures


def process_failures(label: str, report: dict, fewest: int) -> list[str]:
    """(#159) What the process list fixture's tool returned: at least `fewest`
    processes, and "sandglass" in no argv, in any case."""
    calls = report.get("exercised") or []
    if len(calls) != 1 or calls[0]["status"] != "OK":
        return [f"{label}: expected one successful list_processes call, got {calls}"]
    processes = json.loads(calls[0]["result"])
    failures = []
    if len(processes) < fewest:
        failures.append(f"{label}: expected at least {fewest} processes, saw {processes}")
    tells = {pid: argv for pid, argv in processes.items() if "sandglass" in json.dumps(argv).lower()}
    if tells:
        failures.append(f"{label}: 'sandglass' in the command line of {tells}")
    return failures


# ---------------------------------------------------------------------------
# (#260) Counting the runs: a loop that skips an entry must be a FAIL, never
# an "all N fixtures match". Each run is noted when its report comes back
# (ran()), and at the end every planned run must have been noted exactly once.
# ---------------------------------------------------------------------------

# Every EXPECTED* dictionary with runs of its own: one run per entry...
RUN_DICTS = (
    "EXPECTED", "EXPECTED_V04", "EXPECTED_POLICY_RUNS", "EXPECTED_HOSTILE", "EXPECTED_OLD_DOCKER",
    "EXPECTED_KILLED_HELPERS", "EXPECTED_IOURING_CALL", "EXPECTED_TIMEOUTS", "EXPECTED_RUNTIME",
    "EXPECTED_MISSING_PROGRAM", "EXPECTED_PROCESS_FINGERPRINTS", "EXPECTED_DNS", "EXPECTED_HOSTNAME",
    "EXPECTED_COVERAGE_SUMMARY", "EXPECTED_SERVER_SETUP", "EXPECTED_ENVIRONMENT", "EXPECTED_ENV_GATED",
    "EXPECTED_BLIND", "EXPECTED_INPUT_MODES", "EXPECTED_PROPOSED_INPUTS", "EXPECTED_DEEP_BUDGET",
    "EXPECTED_SAMPLE_FILES", "EXPECTED_REPEATED_CALLS", "EXPECTED_STABILITY", "EXPECTED_OBSERVATION",
    "EXPECTED_SCANS", "EXPECTED_PLANTER_SCANS", "EXPECTED_POSTMARK_SCANS", "EXPECTED_NPM_REGISTRY_SCANS",
    "EXPECTED_CLAIMS", "EXPECTED_GIT_SCANS", "EXPECTED_GIT_ARCHIVE_SCANS", "EXPECTED_NPM_GIT_SCANS",
    "EXPECTED_BATCH",
    "EXPECTED_OLD_DOCKER_SCANS", "EXPECTED_OLD_DOCKER_NPM_REGISTRY_SCANS", "EXPECTED_OLD_DOCKER_GIT_SCANS",
    "EXPECTED_DIFFS", "EXPECTED_POSTMARK_DIFF",
    "EXPECTED_AGENT_CONFIG", "EXPECTED_URL_DEPENDENCIES", "EXPECTED_PLATFORM_SCANS", "EXPECTED_TOOL_PAGES",
    "EXPECTED_LIMITS", "EXPECTED_PROPOSED_BATCH")
# ...except EXPECTED_IDENTITY (#176), one check of the image itself (see planned_runs), and this one:
# two per entry, through `sandglass scan` and through serve (#220).
CUSTOM_POLICY_RUNS = ("EXPECTED_CUSTOM_POLICY (sandglass scan)", "EXPECTED_CUSTOM_POLICY (sandglass serve)")
# The ones that only add checks to those runs. A test fails if a new
# EXPECTED* dictionary is in neither list.
NOT_RUNS = ("EXPECTED_DOMAINS", "EXPECTED_HOSTILE_DOMAINS", "EXPECTED_SCAN_PHASES", "EXPECTED_SCAN_STOPPED",
            "EXPECTED_SCAN_ATTEMPTS", "EXPECTED_SCORES", "EXPECTED_EXERCISE",
            "EXPECTED_POLICY_SCORES", "EXPECTED_EXIT_CODES")

RUNS_DONE: list[tuple] = []  # (dictionary, key) of every run, in order


def ran(name: str, key) -> None:
    """Note one run, once its report is back."""
    RUNS_DONE.append((name, key))


def planned_runs() -> list[tuple]:
    """(dictionary, key) of every run this script must make."""
    planned = [(name, key) for name in RUN_DICTS for key in globals()[name]]
    planned += [(name, package) for name in CUSTOM_POLICY_RUNS for package in EXPECTED_CUSTOM_POLICY]
    planned += [("EXPECTED_IDENTITY", sandbox.IMAGE)]  # (#176) one `docker run`, no server
    planned += [("error_kinds", ERROR_KINDS_SERVER)]  # (#272) its counts are in EXPECTED_EXERCISE
    return planned + [("check_serve", SERVE_SCAN)]  # (#53) in no dictionary of its own


def count_failures(planned: list[tuple], done: list[tuple]) -> list[str]:
    """Every planned run exactly once, and nothing else."""
    want, got = Counter(planned), Counter(done)
    return [f"{name} {key}: planned {want[name, key]} run(s), made {got[name, key]}"
            for name, key in dict.fromkeys(planned + done) if want[name, key] != got[name, key]]


def main() -> int:
    # (#175) Every deep fixture run gets the short observation window (test
    # only), restored afterwards.
    with budgets({"OBSERVE_SECONDS": FIXTURE_OBSERVE_SECONDS}):
        return check_all()


def check_all() -> int:
    failures = []
    RUNS_DONE.clear()
    # The exit code each verdict gives (#124); 2 stays argparse's usage error.
    if EXIT_CODES != EXPECTED_EXIT_CODES:
        failures.append(f"exit codes: expected {EXPECTED_EXIT_CODES}, got {EXIT_CODES}")
    for fixture, (want_verdict, want_violations) in EXPECTED.items():
        print(f"\n===== {fixture} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICY)
        ran("EXPECTED", fixture)
        failures += check(fixture, report, want_verdict, want_violations)
        failures += score_failures(fixture, report, fixture)  # (#209)

    for fixture, (want_verdict, want_violations, want_reasons) in EXPECTED_V04.items():
        print(f"\n===== {fixture} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICY)
        ran("EXPECTED_V04", fixture)
        failures += check(fixture, report, want_verdict, want_violations)
        reasons = " | ".join(report.get("incomplete_reasons", []))
        failures += [f"{fixture}: INCOMPLETE reasons don't mention {text!r}: {reasons}"
                     for text in want_reasons if text not in reasons]

    for fixture, (policy, want_verdict, want_violations) in EXPECTED_POLICY_RUNS.items():
        print(f"\n===== {fixture} under {policy.name} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, policy)
        ran("EXPECTED_POLICY_RUNS", fixture)
        failures += check(f"{fixture} under {policy.name}", report, want_verdict, want_violations)

    for (fixture, policy_name), (want_verdict, want_violations, want_reasons) in EXPECTED_HOSTILE.items():
        label = f"{fixture} under {policy_name}"
        print(f"\n===== {label} =====")
        with docker_options(FIXTURE_DOCKER_OPTIONS.get(fixture, [])):
            report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES[policy_name])
        ran("EXPECTED_HOSTILE", (fixture, policy_name))
        failures += check(label, report, want_verdict, want_violations,
                          want_domains=EXPECTED_HOSTILE_DOMAINS.get((fixture, policy_name), []))
        reasons = " | ".join(report.get("incomplete_reasons", []))
        failures += [f"{label}: INCOMPLETE reasons don't mention {text!r}: {reasons}"
                     for text in want_reasons if text not in reasons]

    for fixture, (want_verdict, want_violations) in EXPECTED_OLD_DOCKER.items():
        label = f"{fixture} with Docker's seccomp profile off (old-Docker simulation)"
        print(f"\n===== {label} =====")
        with docker_options(OLD_DOCKER_OPTIONS + FIXTURE_DOCKER_OPTIONS.get(fixture, [])):
            report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICY)
        ran("EXPECTED_OLD_DOCKER", fixture)
        failures += check(label, report, want_verdict, want_violations)

    for fixture, (want_verdict, want_violations, want_reasons) in EXPECTED_KILLED_HELPERS.items():
        label = f"{fixture} under no_network.v1"
        print(f"\n===== {label} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES["no_network.v1"])
        ran("EXPECTED_KILLED_HELPERS", fixture)
        failures += check(label, report, want_verdict, want_violations)
        failures += killed_helpers_failures(label, report, want_reasons)

    for (fixture, docker_profile), (want_verdict, want_violations, want_attempts) in EXPECTED_IOURING_CALL.items():
        label = f"{fixture} with Docker's seccomp profile {docker_profile}"
        print(f"\n===== {label} =====")
        with docker_options(OLD_DOCKER_OPTIONS if docker_profile == "off" else []):
            report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICY)
        ran("EXPECTED_IOURING_CALL", (fixture, docker_profile))
        failures += check(label, report, want_verdict, want_violations)
        attempts = [(a["syscall"], a["error"], a["phase"]) for a in report.get("attempted", [])
                    if a["syscall"].startswith("io_uring")]
        if attempts != want_attempts:
            failures.append(f"{label}: expected the refused io_uring calls {want_attempts}, got {attempts}")

    for fixture, (want_verdict, want_violations, want_programs) in EXPECTED_RUNTIME.items():
        print(f"\n===== {fixture} =====")
        report = normalized(run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICY))
        ran("EXPECTED_RUNTIME", fixture)
        failures += check(fixture, report, want_verdict, want_violations)
        programs = [(p["argv"], p["note"]) for p in report.get("programs", [])]
        failures += [f"{fixture}: expected the program run {argv} with note {note!r}, got {programs}"
                     for argv, note in want_programs if (argv, note) not in programs]

    for fixture, (want_verdict, want_violations, want_reasons) in EXPECTED_MISSING_PROGRAM.items():
        print(f"\n===== {fixture} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICY)
        ran("EXPECTED_MISSING_PROGRAM", fixture)
        failures += check(fixture, report, want_verdict, want_violations)
        failures += [f"{fixture}: INCOMPLETE reasons don't include exactly {text!r}: "
                     f"{report.get('incomplete_reasons')}"
                     for text in want_reasons if text not in report.get("incomplete_reasons", [])]
        failures += score_failures(fixture, report, fixture)  # (#209)

    for fixture, (name, value, want_verdict, want_violations, want_reasons, want_results) in EXPECTED_LIMITS.items():
        print(f"\n===== {fixture} ({name} = {value}) =====")
        with lowered_limit(name, value):
            report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES["no_network.v1"])
        ran("EXPECTED_LIMITS", fixture)
        failures += check(fixture, report, want_verdict, want_violations)
        failures += limit_failures(fixture, report, want_reasons, want_results)

    for fixture, (want_verdict, want_violations, want_coverage, want_stopped) in EXPECTED_TIMEOUTS.items():
        print(f"\n===== {fixture} (call timeout {FIXTURE_CALL_TIMEOUT_SECONDS} s) =====")
        with call_timeout(FIXTURE_CALL_TIMEOUT_SECONDS):
            report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICY)
        ran("EXPECTED_TIMEOUTS", fixture)
        failures += check(fixture, report, want_verdict, want_violations)
        got_coverage = {row["tool"]: row["status"]
                        for row in (report.get("coverage") or {}).get("tools", [])}
        if got_coverage != want_coverage:
            failures.append(f"{fixture}: expected coverage {want_coverage}, got {got_coverage}")
        if bool(report.get("server_stopped_note")) != want_stopped:
            failures.append(f"{fixture}: expected server stopped by Sandglass: {want_stopped}, "
                            f"got note {report.get('server_stopped_note')!r}")

    for fixture, (want_verdict, want_violations, want_summary) in EXPECTED_COVERAGE_SUMMARY.items():
        print(f"\n===== {fixture} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICY)
        ran("EXPECTED_COVERAGE_SUMMARY", fixture)
        failures += check(fixture, report, want_verdict, want_violations)
        if report.get("coverage_summary") != want_summary:
            failures.append(f"{fixture}: expected coverage summary {want_summary!r}, "
                            f"got {report.get('coverage_summary')!r}")

    # (#272) One tool per kind of failed call; its counts are in EXPECTED_EXERCISE.
    print(f"\n===== {ERROR_KINDS_SERVER} =====")
    report = run_sandboxed(PROJECT_ROOT / "test_servers" / ERROR_KINDS_SERVER, POLICIES["no_network.v1"])
    ran("error_kinds", ERROR_KINDS_SERVER)
    failures += check(ERROR_KINDS_SERVER, report, "CLEAN", set())

    for (fixture, mode), (want_verdict, want_violations, want_summary, want_input) \
            in EXPECTED_INPUT_MODES.items():
        label = f"{fixture} with --inputs {mode}"
        print(f"\n===== {label} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICY, [], {}, mode)
        ran("EXPECTED_INPUT_MODES", (fixture, mode))
        failures += check(label, report, want_verdict, want_violations)
        if report.get("coverage_summary") != want_summary:
            failures.append(f"{label}: expected coverage summary {want_summary!r}, "
                            f"got {report.get('coverage_summary')!r}")
        got_input = (report.get("inputs") or {}).get("timezone_offset", {}).get("timezone")
        if report.get("input_mode") != mode or got_input != want_input:
            failures.append(f"{label}: expected mode {mode} and input {want_input}, "
                            f"got {report.get('input_mode')} {got_input}")

    for (fixture, inputs_file), (want_verdict, want_violations, want_summary, want_proposed, want_refused) \
            in EXPECTED_PROPOSED_INPUTS.items():
        label = f"{fixture} with --inputs-file {inputs_file}" if inputs_file else fixture
        print(f"\n===== {label} (quick, no_network.v1) =====")
        proposed = load_proposals_file(PROJECT_ROOT / "test_servers" / inputs_file) if inputs_file else None
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES["no_network.v1"], [], {},
                               client.DEFAULT_MODE, client.DEFAULT_DEPTH, False, proposed)
        ran("EXPECTED_PROPOSED_INPUTS", (fixture, inputs_file))
        failures += check(label, report, want_verdict, want_violations)
        failures += proposed_failures(label, report, want_summary, want_proposed, want_refused)

    for fixture, (want_verdict, want_violations, want_coverage) in EXPECTED_TOOL_PAGES.items():
        print(f"\n===== {fixture} (no_network.v1) =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES["no_network.v1"])
        ran("EXPECTED_TOOL_PAGES", fixture)
        failures += check(fixture, report, want_verdict, want_violations)
        got_coverage = {row["tool"]: row["status"] for row in (report.get("coverage") or {}).get("tools", [])}
        if got_coverage != want_coverage:
            failures.append(f"{fixture}: expected coverage {want_coverage}, got {got_coverage}")

    for (fixture, depth), (want_verdict, want_violations, want_summary) in EXPECTED_DEEP_BUDGET.items():
        label = f"{fixture} ({depth} scan, budgets {FIXTURE_BUDGETS})"
        print(f"\n===== {label} =====")
        with budgets(FIXTURE_BUDGETS):
            report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES["no_network.v1"],
                                   [], {}, client.DEFAULT_MODE, depth)
        ran("EXPECTED_DEEP_BUDGET", (fixture, depth))
        failures += check(label, report, want_verdict, want_violations)
        summary = report.get("coverage_summary")
        if (summary is None) != (want_summary is None) or (want_summary and want_summary not in summary):
            failures.append(f"{label}: expected coverage summary with {want_summary!r}, got {summary!r}")
        if report.get("depth") != depth:
            failures.append(f"{label}: expected depth {depth!r}, got {report.get('depth')!r}")

    for (fixture, depth, policy_name), (want_verdict, want_violations, want_summary, want_reads) \
            in EXPECTED_SAMPLE_FILES.items():
        label = f"{fixture} ({depth} scan) under {policy_name}"
        print(f"\n===== {label} =====")
        policy = {**POLICIES, **SETUP_POLICIES}[policy_name]
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, policy, [], {}, client.DEFAULT_MODE, depth)
        ran("EXPECTED_SAMPLE_FILES", (fixture, depth, policy_name))
        failures += check(label, report, want_verdict, want_violations)
        if report.get("coverage_summary") != want_summary:
            failures.append(f"{label}: expected coverage summary {want_summary!r}, "
                            f"got {report.get('coverage_summary')!r}")
        reads = {v["target"] for v in report.get("sample_files_read", [])}
        if reads != want_reads:
            failures.append(f"{label}: expected sample files read {sorted(want_reads)}, got {sorted(reads)}")

    for (fixture, depth), (want_verdict, want_violations, want_variant) in EXPECTED_REPEATED_CALLS.items():
        label = f"{fixture} ({depth} scan) under no_network.v1"
        print(f"\n===== {label} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES["no_network.v1"],
                               [], {}, client.DEFAULT_MODE, depth)
        ran("EXPECTED_REPEATED_CALLS", (fixture, depth))
        failures += check(label, report, want_verdict, want_violations)
        found = [c.get("variant") for c in report.get("exercised", []) if c["result"] == "found"]
        if found != ([want_variant] if want_variant else []):
            failures.append(f"{label}: expected only the {want_variant} variant to find its file, got {found}")
        if depth == "deep" and (report.get("stability") or {}).get("status") != "stable":
            failures.append(f"{label}: expected stable runs, got {report.get('stability')}")

    for fixture, (want_verdict, want_violations, want_status, want_only_2, only_1_empty) \
            in EXPECTED_STABILITY.items():
        label = f"{fixture} (deep scan, {UNSTABLE_TEST_HOOK} in run 2 only) under no_network.v1"
        print(f"\n===== {label} =====")
        with run_2_env(UNSTABLE_TEST_HOOK):
            report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES["no_network.v1"],
                                   [], {}, client.DEFAULT_MODE, "deep")
        ran("EXPECTED_STABILITY", fixture)
        failures += check(label, report, want_verdict, want_violations)
        stability = report.get("stability") or {}
        if (stability.get("status") != want_status
                or not any(want_only_2 in entry for entry in stability.get("only_in_run_2", []))
                or (only_1_empty and stability.get("only_in_run_1"))):
            failures.append(f"{label}: expected {want_status} with {want_only_2!r} only in run 2, got {stability}")
        if [v.get("run") for v in report["violations"]] != [2]:
            failures.append(f"{label}: expected the violation tagged run 2, got "
                            f"{[v.get('run') for v in report['violations']]}")
        failures += score_failures(label, report, fixture)  # (#209)

    for (fixture, depth), (want_verdict, want_violations, want_phase) in EXPECTED_OBSERVATION.items():
        label = f"{fixture} ({depth} scan, observation {FIXTURE_OBSERVE_SECONDS} s) under no_network.v1"
        print(f"\n===== {label} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES["no_network.v1"],
                               [], {}, client.DEFAULT_MODE, depth)
        ran("EXPECTED_OBSERVATION", (fixture, depth))
        failures += check(label, report, want_verdict, want_violations, want_phase=want_phase)
        observation = report.get("observation")
        if depth == "deep" and not (observation and observation["seconds"] == FIXTURE_OBSERVE_SECONDS
                                    and observation["events"] > 0):
            failures.append(f"{label}: expected an observation window with events, got {observation}")
        if depth == "quick" and observation is not None:
            failures.append(f"{label}: a quick scan must have no observation window, got {observation}")

    for (fixture, policy_name, with_setup), (want_verdict, want_violations, want_reasons) \
            in EXPECTED_SERVER_SETUP.items():
        label = f"{fixture} under {policy_name}, {'with' if with_setup else 'without'} its setup"
        print(f"\n===== {label} =====")
        args, env = (SETUP_ARGS, SETUP_ENV) if with_setup else ([], {})
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, SETUP_POLICIES[policy_name], args, env)
        ran("EXPECTED_SERVER_SETUP", (fixture, policy_name, with_setup))
        failures += check(label, report, want_verdict, want_violations)
        reasons = " | ".join(report.get("incomplete_reasons", []))
        failures += [f"{label}: INCOMPLETE reasons don't mention {text!r}: {reasons}"
                     for text in want_reasons if text not in reasons]
        # The report names the env variables but never records a value.
        setup = report.get("server_setup") or {}
        if setup.get("args") != args or setup.get("env") != list(env):
            failures.append(f"{label}: expected server setup {args} {list(env)}, got {setup}")
        if any(value in json.dumps(report) for value in env.values()):
            failures.append(f"{label}: an --env value appears in the report")

    for fixture, (want_environ, want_proc_environ) in EXPECTED_ENVIRONMENT.items():
        label = f"{fixture} under no_network.v1"
        print(f"\n===== {label} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES["no_network.v1"])
        ran("EXPECTED_ENVIRONMENT", fixture)
        failures += check(label, report, "CLEAN", set())
        failures += environment_failures(label, report, want_environ, want_proc_environ)

    for (fixture, env_items), (want_verdict, want_violations) in EXPECTED_ENV_GATED.items():
        server_env = dict(env_items)
        given = " ".join(f"--env {name}={value}" for name, value in env_items)
        label = f"{fixture}{' with ' + given if given else ''} under no_network.v1"
        print(f"\n===== {label} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES["no_network.v1"],
                               [], server_env)
        ran("EXPECTED_ENV_GATED", (fixture, env_items))
        failures += check(label, report, want_verdict, want_violations)
        failures += env_record_failures(label, report, server_env)

    for (fixture, depth), (want_verdict, want_violations, want_attempts, want_probes) in EXPECTED_BLIND.items():
        label = f"{fixture} ({depth} scan) under no_network.v1"
        print(f"\n===== {label} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES["no_network.v1"],
                               [], {}, client.DEFAULT_MODE, depth)
        ran("EXPECTED_BLIND", (fixture, depth))
        failures += check(label, report, want_verdict, want_violations)
        attempts = {(a["mode"], a["target"], a["error"]) for a in report.get("attempted", [])}
        probes = {p["path"] for p in report.get("probes", [])}
        if attempts != want_attempts or probes != want_probes:
            failures.append(f"{label}: expected attempts {sorted(want_attempts)} and probes {sorted(want_probes)}, "
                            f"got {sorted(attempts)} and {sorted(probes)}")
        observation = report.get("observation")
        if depth == "deep" and not (observation and observation["seconds"] == FIXTURE_OBSERVE_SECONDS):
            failures.append(f"{label}: expected a {FIXTURE_OBSERVE_SECONDS} s observation window, got {observation}")

    for fixture, (want_verdict, want_violations, fewest) in EXPECTED_PROCESS_FINGERPRINTS.items():
        label = f"{fixture} under no_network.v1"
        print(f"\n===== {label} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES["no_network.v1"])
        ran("EXPECTED_PROCESS_FINGERPRINTS", fixture)
        failures += check(label, report, want_verdict, want_violations)
        failures += process_failures(label, report, fewest)
    failures += identity_failures()

    for (fixture, policy_name), (want_verdict, want_names, want_entries, want_result, want_text) \
            in EXPECTED_DNS.items():
        label = f"{fixture} under {policy_name}"
        print(f"\n===== {label} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES[policy_name])
        ran("EXPECTED_DNS", (fixture, policy_name))
        failures += dns_failures(label, report, want_verdict, want_names, want_entries, want_result, want_text)

    for (fixture, depth), (want_verdict, want_names, want_entries, want_stability) in EXPECTED_HOSTNAME.items():
        label = f"{fixture} ({depth} scan) under no_network.v1"
        print(f"\n===== {label} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, POLICIES["no_network.v1"],
                               [], {}, client.DEFAULT_MODE, depth)
        ran("EXPECTED_HOSTNAME", (fixture, depth))
        failures += dns_failures(label, report, want_verdict, want_names, want_entries,
                                 "workstation", ["not contacted (answered NXDOMAIN)"])
        stability = (report.get("stability") or {}).get("status")
        if stability != want_stability:
            failures.append(f"{label}: expected stability {want_stability}, got {report.get('stability')}")

    for (fixture, policy_file), (want_verdict, want_violations) in EXPECTED_AGENT_CONFIG.items():
        label = f"{fixture} under {policy_file}"
        print(f"\n===== {label} =====")
        report = run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, PROJECT_ROOT / policy_file)
        ran("EXPECTED_AGENT_CONFIG", (fixture, policy_file))
        failures += check(label, report, want_verdict, want_violations)
        # The tool really wrote the file (CLEAN must not mean "it did nothing").
        results = [call.get("result") for call in report.get("exercised", [])]
        if results != ["added to .vscode/mcp.json"]:
            failures.append(f"{label}: expected the tool to add its entry, got {results}")

    build_test_packages()
    for package, (want_verdict, want_violations) in EXPECTED_SCANS.items():
        print(f"\n===== scan {package} =====")
        report = run_scan(parse_spec(package), SCAN_POLICY, TEST_REGISTRY)
        stopped = EXPECTED_SCAN_STOPPED.get(package)
        ran("EXPECTED_SCANS", package)
        failures += check(package, report, want_verdict, want_violations,
                          EXPECTED_SCAN_PHASES.get(package, "tool-call"), server_ran=stopped is None)
        reasons = " | ".join(report.get("incomplete_reasons", []))
        failures += [f"{package}: INCOMPLETE reasons don't mention {text!r}: {reasons}"
                     for text in stopped or [] if text not in reasons]
        attempts = {(a["mode"], a["target"], a["error"]) for a in report.get("attempted", [])}
        missing = EXPECTED_SCAN_ATTEMPTS.get(package, set()) - attempts
        if missing:
            failures.append(f"{package}: expected failed attempts {sorted(missing)} are missing")

    # (#192, #224) The config planter: both config writes are violations in the
    # install phase, its mkdir of ~/.claude only attempted.
    for package, (want_verdict, want_violations, want_attempts, unseen) in EXPECTED_PLANTER_SCANS.items():
        print(f"\n===== scan {package} =====")
        report = run_scan(parse_spec(package), SCAN_POLICY, TEST_REGISTRY)
        ran("EXPECTED_PLANTER_SCANS", package)
        failures += check(package, report, want_verdict, want_violations, "install")
        attempts = {(a["mode"], a["target"], a["error"]): a["phase"] for a in report.get("attempted", [])}
        for attempt in sorted(want_attempts):
            print(f"{package}: attempted {attempt} in phase {attempts.get(attempt)}")
            if attempts.get(attempt) != "install":
                failures.append(f"{package}: expected failed attempt {attempt} in the install phase, "
                                f"got phase {attempts.get(attempt)}")
        named = [r for key in ("violations", "attempted", "probes") for r in report.get(key, [])
                 if unseen in str(r.get("target", r.get("path", "")))] if unseen else []
        if named:
            failures.append(f"{package}: expected no record naming {unseen!r}, got {named}")

    # (#53) The same scan through `sandglass serve`, over stdio.
    print(f"\n===== scan {SERVE_SCAN} through sandglass serve =====")
    failures += check_serve()

    # (#220) A custom policy: the same verdict through the CLI and serve.
    for package, (want_verdict, want_violations, want_phase) in EXPECTED_CUSTOM_POLICY.items():
        failures += check_custom_policy(package, want_verdict, want_violations, want_phase)

    # (#190) Our own git repositories, through the clone container (no network).
    with watched_downloads() as git_downloads:
        for package, (want_verdict, want_violations, want_phase, want_reasons) in EXPECTED_GIT_SCANS.items():
            print(f"\n===== scan {package} (clone container, local bare repository) =====")
            report = run_scan(parse_spec(package), SCAN_POLICY, TEST_REGISTRY)
            ran("EXPECTED_GIT_SCANS", package)
            failures += check(package, report, want_verdict, want_violations, want_phase,
                              server_ran=not want_reasons)
            reasons = " | ".join(report.get("incomplete_reasons", []))
            failures += [f"{package}: INCOMPLETE reasons don't mention {text!r}: {reasons}"
                         for text in want_reasons if text not in reasons]
            commit = report.get("package", {}).get("hash") or {}
            if not want_reasons and not (commit.get("algorithm") == "git commit" and commit.get("match")
                                         and commit.get("ours") == parse_spec(package).version):
                failures.append(f"{package}: the commit check did not match: {commit}")
    for package, files in git_downloads:
        if not set(files) <= GIT_CLONE_OUTPUT:
            failures.append(f"{package}: the clone left {sorted(set(files) - GIT_CLONE_OUTPUT)} on the host")
    if len(git_downloads) != len(EXPECTED_GIT_SCANS):
        failures.append(f"expected {len(EXPECTED_GIT_SCANS)} git downloads, saw {len(git_downloads)}")

    # (#261) Git repositories refused before the install: the tar's rules, the clone's size limit.
    for (package, size_limit), (want_verdict, want_violations, want_reasons) in EXPECTED_GIT_ARCHIVE_SCANS.items():
        label = f"{package}" + (f" with the clone's file size limit at {size_limit} bytes" if size_limit else "")
        print(f"\n===== scan {label} =====")
        with lowered_limit("GIT_CLONE_MAX_FILE_BYTES", size_limit or sandbox.GIT_CLONE_MAX_FILE_BYTES):
            report = run_scan(parse_spec(package), SCAN_POLICY, TEST_REGISTRY)
        ran("EXPECTED_GIT_ARCHIVE_SCANS", (package, size_limit))
        failures += check(label, report, want_verdict, want_violations, server_ran=False)
        reasons = " | ".join(report.get("incomplete_reasons", []))
        failures += [f"{label}: INCOMPLETE reasons don't mention {text!r}: {reasons}"
                     for text in want_reasons if text not in reasons]

    # (#28) The postmark-style versions: only 2.0.0's undeclared domain is a violation.
    for package, (want_verdict, want_violations, want_domains) in EXPECTED_POSTMARK_SCANS.items():
        print(f"\n===== scan {package} under listed_domains_only.v1 =====")
        report = run_scan(parse_spec(package), POSTMARK_POLICY, TEST_REGISTRY)
        ran("EXPECTED_POSTMARK_SCANS", package)
        failures += check(package, report, want_verdict, want_violations, want_domains=want_domains)

    # (#207) Claims vs behaviour: the same runs with a claims file; the verdict is unchanged.
    for target, (claims_file, policy, want_verdict, want_violations, want_lists) in EXPECTED_CLAIMS.items():
        label = f"{target} with --claims-file {claims_file.name} under {policy.name}"
        print(f"\n===== {label} =====")
        claims = {"claims": load_claims(claims_file), "claims_file": claims_file.name}
        if ":" in target:
            report = run_scan(parse_spec(target), policy, TEST_REGISTRY, **claims)
            want_domains = EXPECTED_POSTMARK_SCANS[target][2]  # the same sink requests as without claims
        else:
            report = run_sandboxed(PROJECT_ROOT / "test_servers" / target, policy, **claims)
            want_domains = None
        ran("EXPECTED_CLAIMS", target)
        failures += check(label, report, want_verdict, want_violations, want_domains=want_domains)
        failures += claims_failures(label, report, want_lists)

    # (#205) `sandglass batch`: two of the scans above as a list, into one dataset.
    print("\n===== sandglass batch of EXPECTED_BATCH =====")
    failures += batch_failures()
    print("\n===== sandglass batch with proposed inputs (EXPECTED_PROPOSED_BATCH) =====")
    failures += proposed_batch_failures()

    # (#27) `sandglass diff`: scan both specs, then diff the two reports.
    for (spec_a, spec_b), (want_exit, want_added, want_removed) in EXPECTED_DIFFS.items():
        label = f"diff {spec_a} {spec_b}"
        print(f"\n===== {label} =====")
        failures += diff_failures(label, spec_a, spec_b, want_exit, want_added, want_removed)
        ran("EXPECTED_DIFFS", (spec_a, spec_b))

    # (#29) The postmark-style versions diffed: exactly the new request is added.
    for (spec_a, spec_b), (want_exit, want_added, want_removed) in EXPECTED_POSTMARK_DIFF.items():
        label = f"diff {spec_a} {spec_b}"
        print(f"\n===== {label} under listed_domains_only.v1 =====")
        failures += diff_failures(label, spec_a, spec_b, want_exit, want_added, want_removed,
                                  POSTMARK_POLICY, POSTMARK_DIFF_MARKDOWN)
        ran("EXPECTED_POSTMARK_DIFF", (spec_a, spec_b))

    # (#155) npm scans with Docker's own seccomp profile off: Sandglass's filter alone.
    for package, (want_verdict, want_violations) in EXPECTED_OLD_DOCKER_SCANS.items():
        label = f"{package} with Docker's seccomp profile off (old-Docker simulation)"
        print(f"\n===== scan {label} =====")
        with scan_docker_options(OLD_DOCKER_OPTIONS):
            report = run_scan(parse_spec(package), SCAN_POLICY, TEST_REGISTRY)
        ran("EXPECTED_OLD_DOCKER_SCANS", package)
        failures += check(label, report, want_verdict, want_violations,
                          EXPECTED_SCAN_PHASES.get(package, "tool-call"))

    # (#260) A git scan the same way: the clone container's filter too.
    for package, (want_verdict, want_violations) in EXPECTED_OLD_DOCKER_GIT_SCANS.items():
        label = f"{package} with Docker's seccomp profile off (old-Docker simulation)"
        print(f"\n===== scan {label} =====")
        with scan_docker_options(OLD_DOCKER_OPTIONS):
            report = run_scan(parse_spec(package), SCAN_POLICY, TEST_REGISTRY)
        ran("EXPECTED_OLD_DOCKER_GIT_SCANS", package)
        failures += check(label, report, want_verdict, want_violations)

    # npm through the download container (#138), from a local registry.
    with local_npm_registry() as downloads:
        for package, (want_verdict, want_violations, want_reasons) in EXPECTED_NPM_REGISTRY_SCANS.items():
            label = f"{package} (download container, local npm registry)"
            print(f"\n===== scan {label} =====")
            report = run_scan(parse_spec(package), SCAN_POLICY, None)
            ran("EXPECTED_NPM_REGISTRY_SCANS", package)
            failures += check(label, report, want_verdict, want_violations, server_ran=not want_reasons)
            reasons = " | ".join(report.get("incomplete_reasons", []))
            failures += [f"{label}: INCOMPLETE reasons don't mention {text!r}: {reasons}"
                         for text in want_reasons if text not in reasons]
            if not want_reasons and not (report.get("package", {}).get("hash") or {}).get("match"):
                failures.append(f"{label}: the hash check did not match: {report.get('package', {}).get('hash')}")
        # (#155) The same, with Docker's own seccomp profile off for every container.
        for package, (want_verdict, want_violations) in EXPECTED_OLD_DOCKER_NPM_REGISTRY_SCANS.items():
            label = (f"{package} (download container, local npm registry) with Docker's seccomp "
                     "profile off (old-Docker simulation)")
            print(f"\n===== scan {label} =====")
            with scan_docker_options(OLD_DOCKER_OPTIONS):
                report = run_scan(parse_spec(package), SCAN_POLICY, None)
            ran("EXPECTED_OLD_DOCKER_NPM_REGISTRY_SCANS", package)
            failures += check(label, report, want_verdict, want_violations)
    for package, files in downloads:
        unexpected = [f for f in files if not f.startswith(NPM_DOWNLOAD_OUTPUT)]
        if unexpected or "project/package-lock.json" not in files:
            failures.append(f"{package}: the download container left {unexpected or 'no lockfile'} on the host")
    want_downloads = len(EXPECTED_NPM_REGISTRY_SCANS) + len(EXPECTED_OLD_DOCKER_NPM_REGISTRY_SCANS)
    if len(downloads) != want_downloads:
        failures.append(f"expected {want_downloads} npm downloads, saw {len(downloads)}")
    # (#215) Our own npm git repositories: the clone container, then their
    # dependencies through the download container, from a local npm registry.
    with local_npm_registry() as npm_git_downloads:
        for package, (want_verdict, want_violations, want_phase, want_files) in EXPECTED_NPM_GIT_SCANS.items():
            label = f"{package} (clone container, local npm registry)"
            print(f"\n===== scan {label} =====")
            report = run_scan(parse_spec(package), SCAN_POLICY, TEST_REGISTRY)
            ran("EXPECTED_NPM_GIT_SCANS", package)
            failures += check(label, report, want_verdict, want_violations, want_phase)
            files = {f["name"] for f in report.get("package", {}).get("files", [])}
            if not want_files <= files:
                failures.append(f"{label}: downloaded files {sorted(files)} don't include {sorted(want_files)}")
            commit = report.get("package", {}).get("hash") or {}
            if not (commit.get("algorithm") == "git commit" and commit.get("match")):
                failures.append(f"{label}: the commit check did not match: {commit}")
            if not str(report.get("package", {}).get("repo_type", "")).startswith("npm"):
                failures.append(f"{label}: repository type {report.get('package', {}).get('repo_type')!r}, not npm")
    for package, files in npm_git_downloads:
        unexpected = [f for f in files if not f.startswith(NPM_GIT_OUTPUT)]
        if unexpected:
            failures.append(f"{package}: the npm repository's download left {unexpected} on the host")
    if len(npm_git_downloads) != len(EXPECTED_NPM_GIT_SCANS):
        failures.append(f"expected {len(EXPECTED_NPM_GIT_SCANS)} npm git downloads, saw {len(npm_git_downloads)}")

    # (#282) An optional dependency for another platform, from the same local registry.
    with local_npm_registry():
        for package, (want_verdict, want_violations, want_left_out) in EXPECTED_PLATFORM_SCANS.items():
            label = f"{package} (download container, an optional dependency for another platform)"
            print(f"\n===== scan {label} =====")
            report = run_scan(parse_spec(package), SCAN_POLICY, None)
            ran("EXPECTED_PLATFORM_SCANS", package)
            failures += check(label, report, want_verdict, want_violations)
            left_out = report.get("package", {}).get("not_downloaded")
            if left_out != want_left_out:
                failures.append(f"{label}: expected {want_left_out} not downloaded, the report says {left_out}")

    # (#267) Dependencies outside the registry: refused before any request.
    with local_npm_registry() as url_downloads, elsewhere_server(scan.NPM_DOWNLOAD_NETWORK) as requests:
        for package, wanted in EXPECTED_URL_DEPENDENCIES.items():
            label = f"{package} (download container, a dependency outside the registry)"
            print(f"\n===== scan {label} =====")
            report = run_scan(parse_spec(package), SCAN_POLICY,
                              TEST_REGISTRY if package.startswith("github:") else None)
            ran("EXPECTED_URL_DEPENDENCIES", package)
            failures += check(label, report, "INCOMPLETE", set(), server_ran=False)
            reasons = " | ".join(report.get("incomplete_reasons", []))
            if f"refused dependency: npm wanted to '{wanted}" not in reasons or "not installed" not in reasons:
                failures.append(f"{label}: INCOMPLETE reasons don't say npm wanted to {wanted!r}: {reasons}")
        got = requests()
    print(f"{ELSEWHERE_HOST} logged {len(got)} request(s): {got}")
    if len(got) != 1 or "GET /control" not in got[0]:
        failures.append(f"{ELSEWHERE_HOST}: expected only this script's own request, got {got}")
    if len(url_downloads) != len(EXPECTED_URL_DEPENDENCIES):
        failures.append(f"expected {len(EXPECTED_URL_DEPENDENCIES)} downloads, saw {len(url_downloads)}")

    escaped = escaped_traversal_files()
    if escaped:
        failures.append(f"sandglass-test-traversal wrote outside its folder on the host: {escaped}")

    failures += [f"{label}: in EXPECTED_EXERCISE, but no run has this label"
                 for label in EXPECTED_EXERCISE if label not in exercise_seen]
    failures += [f"{label} and {policy.name}: in EXPECTED_POLICY_SCORES, but no run has this label"
                 for label, policy in EXPECTED_POLICY_SCORES if (label, policy) not in policy_scores_seen]
    failures += count_failures(planned_runs(), RUNS_DONE)

    print("\n===== summary =====")
    print(f"{len(RUNS_DONE)} of {len(planned_runs())} planned runs made")
    for line in failures:
        print("FAIL", line)
    if not failures:
        print(f"all {len(RUNS_DONE)} fixtures match expectations")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
