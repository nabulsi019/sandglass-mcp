"""Minimal Sandglass client.

Launches an MCP server as a subprocess over stdio, lists its tools, calls
each tool once with a valid, harmless input built from its JSON schema
(sandglass/inputs.py), and prints what came back.

With --sandbox, the server runs inside Docker under strace instead, and
afterwards the trace is compared with the policy and a report is written
to reports/<server>_<timestamp>.json, .md and .html (#50); --pdf also
writes a .pdf of the HTML.

Usage:
    uv run python -m sandglass.client <server.py> [--policy <policy.yaml>] [--sandbox]
    uv run sandglass scan <pypi|npm>:<package>@<exact-version> --policy <policy.yaml>
    uv run sandglass diff <spec-A> <spec-B> --policy <policy.yaml>
    uv run sandglass diff --reports <a.json> <b.json>
    uv run sandglass serve [--registry-dir <folder>]
    uv run sandglass validate-policy <policy.yaml>
    uv run sandglass batch <list.txt> [--policy <policy.yaml>] [--dataset <file.jsonl>]

`scan` (#19) downloads a published package on the host, installs it inside
the sandbox and runs it the same way (see sandglass/scan.py). `diff` (#27)
scans two versions and lists the behaviour added and removed (sandglass/diff.py).
`serve` (#53) runs Sandglass itself as an MCP server over stdio (sandglass/serve.py).
`validate-policy` (#220) checks a policy as a scan would and reads it back in
plain words, with warnings for risky lines (sandglass/policy_check.py).
`batch` (#205) scans a list of packages into one dataset file (sandglass/batch.py).

With --sandbox (and for scan) the exit code is the verdict: 0 CLEAN,
1 VIOLATIONS, 3 INCOMPLETE. 2 is a usage error (argparse's own code).
"""

import argparse
import asyncio
import contextlib
import itertools
import json
import math
import re
import shlex
import sys
import tempfile
import time
import warnings
from datetime import datetime
from pathlib import Path

from mcp import ClientSession, StdioServerParameters, stdio_client
from mcp.shared.exceptions import MCPDeprecationWarning, MCPError
from mcp.types import REQUEST_TIMEOUT, CallToolResult, PaginatedRequestParams, TextContent, Tool

from sandglass import (PROJECT_ROOT, __version__, claims as claims_module, diff, environment, html_report,
                       is_checkout, outside_input, policy_check, sandbox, scan)
from sandglass.compare import (build_report, compare, compare_install, coverage, coverage_summary,
                               group_violations, not_run, setup_line, summary_lines, with_install,
                               with_second_run, write_reports)
from sandglass.inputs import (DEFAULT_MODE, MAX_PROPOSALS_PER_TOOL, MAX_VARIANTS, MODES, TOOL_NOT_LISTED,
                              BuildLimits, InputError, ProposalError, argument_summary, arguments_of,
                              build_arguments, build_inputs, check_proposal, fit_tools, input_variants,
                              load_proposals_file, new_pattern_budget, proposed_inputs, sample_path)
from sandglass.policy import (AGENT_CONFIG_PATHS, BASELINE_FILES, Policy, PolicyError, check_scan_paths,
                              load_install_baseline, load_policy)
from sandglass.text import terminal, terminal_lines
from sandglass.trace_parser import parse_trace_file



def say(line="", file=None) -> None:
    """Print one line, cleaned (text.py, #259). Nothing in this file calls
    print() itself, so no text from a package, server, trace or policy can
    move the cursor or fake a line."""
    print(terminal(line), file=file)


def say_lines(text) -> None:
    """The same for text that may have several lines (a tool's result, a
    log): every line after the first is marked with "  | "."""
    for line in terminal_lines(text):
        print(line)


def reports_dir(root: Path = PROJECT_ROOT) -> Path:
    """(#51) Where reports go: the checkout's reports/ folder (as always), or,
    for an installed wheel (no checkout, root is site-packages), reports/ in
    the folder Sandglass is run from."""
    return root / "reports" if is_checkout(root) else Path.cwd() / "reports"


REPORTS_DIR = reports_dir()
# (#172) A deep scan's second run's trace, next to the first (trace.txt).
TRACE_2_FILENAME = "trace-2.txt"
# (#206) The proposed-inputs run's trace, next to them.
PROPOSED_TRACE_FILENAME = "trace-proposed.txt"
# (#275) The normal run's full tool list (names, descriptions, input schemas),
# next to its trace, never in the report (#206): the prompts of
# scripts/model_answers.py are made from it. At most MAX_TOOLS_JSON
# characters, whatever the server sends (inputs.fit_tools).
TOOLS_FILENAME = "tools.json"
MAX_TOOLS_JSON = 1024 * 1024
# The work dir in every run's path mapping (#144).
WORKDIR_MAPPING = {str(sandbox.CONTAINER_WORKDIR): "the server's working directory: "
                                                   "an empty folder in the scratch /tmp (in memory)"}

# Total time budget for the tool calls (#140). Once it is used up, no more
# tools are called; the ones left are reported "not called (time budget)".
TIME_BUDGET_SECONDS = 120
# Upper bound for one tool call (#23); a call that takes longer is recorded
# as TIMED OUT and the next tool is still called (#140).
CALL_TIMEOUT_SECONDS = 30
# After a timed-out call, the server must answer a ping within this time, or
# no more tools are called: a stuck server would time out every call (#140).
PING_TIMEOUT_SECONDS = 5
# Safety net on top of the budget, for a handshake or shutdown that hangs.
# Hitting it is a session failure (INCOMPLETE).
SESSION_GRACE_SECONDS = 30

# (#258) A server can hand out its tools in pages (tools/list's nextCursor).
# Sandglass stops asking for more after this many pages or tools, or this
# many seconds for all the pages after the first: the run is then INCOMPLETE.
# A single page is always used whole, however long.
MAX_TOOL_PAGES = 20
MAX_LISTED_TOOLS = 500
LATER_PAGES_SECONDS = 30
# Why the listing stopped early (the only texts compare.py's reason can have).
STOPPED_REPEATED = "it gave the same cursor twice"
STOPPED_PAGES = f"more than {MAX_TOOL_PAGES} pages"
STOPPED_TOOLS = f"more pages after {MAX_LISTED_TOOLS} tools"
STOPPED_SLOW = f"the later pages took more than {LATER_PAGES_SECONDS} s"
STOPPED_FAILED = "a later page could not be read"
LISTING_STOPS = (STOPPED_REPEATED, STOPPED_PAGES, STOPPED_TOOLS, STOPPED_SLOW, STOPPED_FAILED)
# (#258) The argument summaries of all tools together may take this long;
# past it, the remaining tools get an empty one and are called as usual.
SUMMARIES_SECONDS = 10

# Scan depth (#170): "quick" (the default) is the scan above, unchanged;
# "deep" (--deep) gives the calls a budget that grows with the tool count.
DEPTHS = ("quick", "deep")
DEFAULT_DEPTH = "quick"
# Deep budget: DEEP_PER_TOOL_SECONDS per tool (one full call timeout each),
# at least DEEP_FLOOR_SECONDS, at most DEEP_CAP_SECONDS. 2 tools get 120 s,
# 22 tools 600 s (660 capped).
DEEP_PER_TOOL_SECONDS = 30
DEEP_FLOOR_SECONDS = 120
DEEP_CAP_SECONDS = 600
# Deep only: no call starts with less than this left of the budget. The tool
# is "not called (time budget)" instead of "no answer within 0 s".
DEEP_MIN_CALL_SECONDS = 5


def deep_budget(tools: int) -> int:
    """The deep scan's time budget in seconds for `tools` tools (#170)."""
    return min(max(DEEP_FLOOR_SECONDS, DEEP_PER_TOOL_SECONDS * tools), DEEP_CAP_SECONDS)


# (#175) Deep only: after the last call, the session stays open and idle this
# long, so what a server does a little later (a delayed thread, a timer) is
# still traced. Fixed (the owner's decision); in both runs of #172.
OBSERVE_SECONDS = 60
OBSERVE_POLL_SECONDS = 0.25  # how often the window checks that the server is still there


def depth_argument(depth: str) -> dict:
    """`depth=` for a call, only for a deep scan (#170): a quick scan calls
    run(), run_scan() and run_sandboxed() exactly as before deep existed."""
    return {"depth": depth} if depth == "deep" else {}


def session_limit(depth: str) -> float:
    """The safety net around run() (#170): the largest budget the depth can
    have, plus SESSION_GRACE_SECONDS for the handshake and shutdown. Deep
    adds the observation window (#175)."""
    budget = DEEP_CAP_SECONDS + OBSERVE_SECONDS if depth == "deep" else TIME_BUDGET_SECONDS
    return budget + SESSION_GRACE_SECONDS

# --sandbox exit codes, so scripts and CI can check the verdict. INCOMPLETE
# is 3, not 2: argparse exits with 2 on a usage error, and a script must be
# able to tell "you called it wrong" from "the run can't be trusted" (#124).
EXIT_CODES = {"CLEAN": 0, "VIOLATIONS": 1, "INCOMPLETE": 3}

# --env names the user may not set (#144), with the reason. "X*" is a prefix.
# Compared upper-cased, so http_proxy is refused like HTTP_PROXY. The values
# reach the whole container (sh and strace too), not only the server.
REFUSED_ENV = [
    (("PATH", "HOME"), "set by Sandglass (HOME is the decoy home)"),
    (("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"), "set or removed by the launcher for the network sink"),
    (("SANDGLASS_*",), "read by Sandglass's launcher"),
    (("LD_*", "PYTHON*"), "read before the launcher hides the trace stream"),
    (("NODE_OPTIONS",), "changes how Sandglass starts Node"),
    (("DOCKER_*",), "read by the docker command on the host, which passes the values on"),
    (("GCONV_PATH", "LOCPATH", "GLIBC_TUNABLES", "MALLOC_*", "IFS", "ENV", "BASH_ENV"),
     "read by glibc or the shell before tracing starts"),
]
ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def env_refusal(name: str) -> str | None:
    """Why Sandglass refuses this --env name, or None if it's allowed."""
    upper = name.upper()
    for names, reason in REFUSED_ENV:
        for refused in names:
            if upper == refused or (refused.endswith("*") and upper.startswith(refused[:-1])):
                return reason
    return None


def parse_server_env(items: list[str]) -> dict[str, str]:
    """--env KEY=VALUE items -> {KEY: VALUE} (#144). Raises ValueError with a
    message for the usage error: no "=", a bad or repeated name, a refused name."""
    env = {}
    for item in items:
        name, sep, value = item.partition("=")
        if not sep:
            raise ValueError(f"--env {item!r}: expected KEY=VALUE")
        if not ENV_NAME_RE.fullmatch(name):
            raise ValueError(f"--env {name!r}: not a valid variable name (letters, digits, _)")
        if name in env:
            raise ValueError(f"--env {name}: given twice")
        reason = env_refusal(name)
        if reason:
            raise ValueError(f"--env {name}: refused, {reason} (see README)")
        env[name] = value
    return env


def server_setup(command: list[str], server_args: list[str], server_env: dict,
                 inputs_mode: str = DEFAULT_MODE, depth: str = DEFAULT_DEPTH,
                 inputs_file: str | None = None, claims_file: str | None = None) -> dict:
    """The server setup for the report (#144): the arguments as given, the
    environment's NAMES only (values are never recorded), the work dir, the
    input mode (#145), and a command line that reproduces the run, with the
    values redacted. `--deep` is in that command only for a deep scan (#170),
    `--inputs-file` only when proposals were given (#206), `--claims-file`
    only with claims (#207)."""
    full = (command + (["--deep"] if depth == "deep" else []) + ["--inputs", inputs_mode]
            + ([f"--inputs-file={inputs_file}"] if inputs_file else [])
            + ([f"--claims-file={claims_file}"] if claims_file else [])
            + [f"--server-arg={arg}" for arg in server_args]
            + [f"--env={name}=<redacted>" for name in server_env])
    return {"args": list(server_args), "env": list(server_env),
            "workdir": str(sandbox.CONTAINER_WORKDIR), "inputs": inputs_mode,
            "command": shlex.join(full)}


def build_safe_arguments(tool: Tool) -> dict:
    """Build a harmless, valid argument dict from the tool's JSON input schema
    (see sandglass/inputs.py). Raises InputError if the schema is unsupported."""
    return build_arguments(tool.input_schema)


def build_tool_inputs(tool: Tool, inputs_mode: str = DEFAULT_MODE) -> dict:
    """{argument: {"value", "source"}} for one call in the given input mode
    (#145, see sandglass/inputs.py). Raises InputError like build_safe_arguments."""
    return build_inputs(tool.input_schema, tool.description, inputs_mode)


def result_text(result) -> tuple[str, str]:
    """Return (status, text) for a tool result."""
    if not isinstance(result, CallToolResult):
        return "UNEXPECTED", f"(unexpected result type: {type(result).__name__})"
    texts = [c.text for c in result.content if isinstance(c, TextContent)]
    return ("ERROR" if result.is_error else "OK"), "\n".join(texts).strip()


def describe_error(exc: BaseException) -> str:
    """"Type: message" for the report. anyio wraps errors in an ExceptionGroup
    ("unhandled errors in a TaskGroup"), so name the first real error inside."""
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    return f"{type(exc).__name__}: {exc}"


def print_policy(policy: Policy, enforced: bool) -> None:
    """Print the policy. `enforced` is True only in --sandbox mode, where the
    trace is compared with it; host mode just loads and shows it."""
    status = "enforced" if enforced else "not enforced (host mode)"
    say(f"Policy: {policy.name} ({status})")
    say_lines(f"  {policy.description}")
    say(f"  read_allow:    {[str(p) for p in policy.read_allow]}")
    if policy.read_deny:
        say(f"  read_deny:     {[str(p) for p in policy.read_deny]}  (wins over every allow-list)")
    say(f"  write_allow:   {[str(p) for p in policy.write_allow]}")
    exempt = [p for p in AGENT_CONFIG_PATHS if p not in policy.agent_config_deny]
    if exempt:  # (#224) only when the policy lifts the rule
        say(f"  agent_config_exempt: {exempt}  (judged like any other write)")
    say(f"  network_allow: {policy.network_allow}")
    say("  runtime_allow (reads only, excluded from violations):")
    for p in policy.runtime_allow:
        say(f"    - {p}")
    for p in policy.list_exact:
        say(f"    = {p}  (exact, directory listing only)")
    if policy.baseline_name:
        say(f"  baseline: {policy.baseline_name} ({len(policy.baseline_read_allow)} read paths)")
    say()


def print_policy_check(checked: dict) -> None:
    """(#220) The policy in plain words and its warnings, in the terminal."""
    say("Policy in plain words:")
    for line in checked["summary"]:
        say(f"  {line}")
    say("Policy warnings:" if checked["warnings"] else "Policy warnings: none")
    for warning in checked["warnings"]:
        say(f"  WARNING: {warning}")
    say(f"Note: {checked['sandbox_note']}")


def new_session_record() -> dict:
    """What run() fills in. tools: what the server listed; calls: tools that
    were called (status OK, ERROR, UNEXPECTED, TIMED OUT, FAILED, or NO ANSWER
    if the session ended during the call; a FAILED call that raised an MCP
    error also has its "error_code", #143); skipped: tools we couldn't build
    an input for; not_called: tools left when the calls stopped (#140);
    inputs: per called tool, each argument's value and source (#145)."""
    return {"tools": [], "calls": [], "skipped": [], "not_called": [], "inputs": {}}


def is_timeout(exc: BaseException) -> bool:
    """Did this call fail because it took longer than its timeout?"""
    return isinstance(exc, MCPError) and exc.code == REQUEST_TIMEOUT


async def server_answers_ping(session: ClientSession) -> bool:
    """Any answer counts, even an MCP error such as method-not-found: the
    server is still reading its messages. Only silence means it is stuck."""
    try:
        await asyncio.wait_for(session.send_ping(), PING_TIMEOUT_SECONDS)
    except MCPError as exc:
        return not is_timeout(exc)
    except TimeoutError:
        return False
    return True


class ScanSession(ClientSession):
    """The SDK's client session without its check of each result against the
    tool's output schema (#258). That check runs the server's own regexes and
    $refs in our process with no time limit, so a server could hang the scan.
    Sandglass judges what a server does, not the shape of its answers."""

    async def validate_tool_result(self, name: str, result: CallToolResult) -> None:
        return None


async def list_every_tool(session: ClientSession, session_record: dict) -> list[Tool]:
    """Every tool the server lists, over all its pages (#258).

    The first request is the plain tools/list; another page is asked for only
    if the answer has a cursor. If the listing stops early (LISTING_STOPS),
    session_record["tools_not_listed"] says why, which makes the run
    INCOMPLETE (compare.py); the tools listed so far are still called.
    """
    page = await session.list_tools()
    tools, cursor = list(page.tools), page.next_cursor
    if cursor is None:
        return tools
    cursors, pages, stopped = set(), 1, None
    try:
        known = {tool.model_dump_json() for tool in tools}
        async with asyncio.timeout(LATER_PAGES_SECONDS):
            while cursor is not None:  # an empty string is a cursor too
                if cursor in cursors:
                    stopped = STOPPED_REPEATED
                elif pages >= MAX_TOOL_PAGES:
                    stopped = STOPPED_PAGES
                elif len(tools) >= MAX_LISTED_TOOLS:
                    stopped = STOPPED_TOOLS
                if stopped:
                    break
                cursors.add(cursor)
                page = await session.list_tools(params=PaginatedRequestParams(cursor=cursor))
                pages, cursor = pages + 1, page.next_cursor
                for tool in page.tools:
                    # A server that ignores the cursor sends the same page again.
                    text = tool.model_dump_json()
                    if text not in known:
                        known.add(text)
                        tools.append(tool)
    except TimeoutError:
        stopped = STOPPED_SLOW
    except Exception:  # an error answer, a malformed page, a closed connection
        stopped = STOPPED_FAILED
    if stopped:
        say(f"Tool list cut short: {stopped}")
        session_record["tools_not_listed"] = stopped
    return tools


async def run(params: StdioServerParameters, server_name: str, errlog=sys.stderr,
              session_record: dict | None = None, inputs_mode: str = DEFAULT_MODE,
              depth: str = DEFAULT_DEPTH, replay: dict | None = None,
              proposed: dict | None = None) -> dict:
    """Run one MCP session and return a record of what was exercised.

    `errlog` receives the subprocess's stderr. In the sandbox that stream is
    the strace trace, so run_sandboxed passes the trace file here.
    `session_record` is filled in as the session goes, so if the session
    fails half-way the caller still has everything recorded until then (#23).
    The calls share TIME_BUDGET_SECONDS, counted from the start (#140).
    `inputs_mode` (#145): how each tool's input is built (minimal, schema, described).
    `depth` (#170): "deep" replaces that budget, once the tools are listed,
    with deep_budget(tool count), and starts no call with under
    DEEP_MIN_CALL_SECONDS left. "quick" is exactly the behaviour above.
    Deep calls each tool up to MAX_VARIANTS times, round robin (#172).
    `replay` (deep run 2, #172): run 1's session record; its calls are made
    again in the same order, under run 1's budget.
    `proposed` (#206, the separate proposed-inputs run only): the loaded
    proposals. Only the accepted ones are called, under the quick budget,
    with no observation window.
    """
    if session_record is None:
        session_record = new_session_record()
    deadline = budget_clock() + TIME_BUDGET_SECONDS
    # The least time a call needs left to start: any time at all in quick (as
    # before #170), DEEP_MIN_CALL_SECONDS in deep.
    min_left = DEEP_MIN_CALL_SECONDS if depth == "deep" else 0

    # stdio_client spawns the subprocess and gives us its stdin/stdout streams.
    async with stdio_client(params, errlog=errlog) as (read_stream, write_stream):
        async with ScanSession(read_stream, write_stream) as session:
            await session.initialize()  # MCP handshake

            tools = await list_every_tool(session, session_record)
            say(f"Server: {server_name}")
            say(f"Tools ({len(tools)}):")
            summaries_end = time.monotonic() + SUMMARIES_SECONDS
            for tool in tools:
                say_lines(f"  - {terminal(tool.name)}: {tool.description}")
                say(f"    input schema: {json.dumps(tool.input_schema)}")
                # (#206) "arguments": names, types, required, enum/const and bounds
                # only, for an outside assistant that proposes inputs.
                summary = argument_summary(tool.input_schema, BuildLimits(summaries_end))
                session_record["tools"].append({"name": tool.name, "description": tool.description,
                                                "arguments": summary})
            say()
            if "tools_file" in session_record:  # (#275) set by _traced_session, for the normal run
                write_tool_list(session_record["tools_file"], tools)
            if proposed is not None:
                # (#206) The proposed-inputs run: the quick budget, set above.
                await _proposed_calls(session, tools, session_record, deadline, proposed)
                return session_record
            if depth == "deep":
                # (#170) The budget grows with the tool count, counted from here.
                # Run 2 (#172) gets run 1's budget, whatever it lists now.
                seconds = ((replay.get("budget") or {}).get("seconds") if replay else None) \
                    or deep_budget(len(tools))
                deadline = budget_clock() + seconds
                session_record["budget"] = {"seconds": seconds, "per_tool": DEEP_PER_TOOL_SECONDS,
                                            "tools": len(tools)}
                say(f"Deep scan: time budget {seconds} s for {len(tools)} tools")
                say()

            if depth == "deep":
                # (#172) Up to MAX_VARIANTS calls per tool, round robin.
                await _deep_calls(session, tools, session_record, deadline, inputs_mode, replay)
                # (#175) Then the idle observation window, in both runs.
                await _observe(session, read_stream, session_record)
                return session_record

            stop_reason = None  # set once no more tools may be called (#140)
            for tool in tools:
                # (#258) Checked before the input is built (at most 5 s), so
                # building counts too: many slow schemas can't add up.
                remaining = deadline - budget_clock()
                if stop_reason is None and remaining <= min_left:
                    stop_reason = "time budget"
                if stop_reason is not None:
                    # Never dropped silently: the report lists it as not called.
                    say(f"Not calling {tool.name}: {stop_reason}")
                    session_record["not_called"].append({"tool": tool.name, "reason": stop_reason})
                    continue
                try:
                    inputs = build_tool_inputs(tool, inputs_mode)
                    args = arguments_of(inputs)
                except InputError as exc:
                    # Not guessed: the tool isn't called, and the report says why.
                    say(f"Skipping {tool.name}: no valid input ({exc})")
                    session_record["skipped"].append({"tool": tool.name, "reason": f"no valid input: {exc}"})
                    continue
                say(f"Calling {tool.name}({args})")
                # Where each value came from (#145), e.g. timezone from its description.
                session_record["inputs"][tool.name] = inputs
                if inputs:
                    say("  inputs from: " + ", ".join(f"{name} = {entry['source']}"
                                                        for name, entry in inputs.items()))
                call = await _call(session, session_record, tool.name, args, min(CALL_TIMEOUT_SECONDS, remaining))
                # The SDK has already sent a cancel for the timed-out call. A
                # server that can't even answer a ping now would time out
                # every remaining call, so stop here instead.
                if call["status"] == "TIMED OUT" and not await server_answers_ping(session):
                    stop_reason = f"server stopped responding after {tool.name} timed out"
    # Leaving the `async with` closes the server's stdin and waits for it to
    # exit. In the sandbox, that's what lets strace finish writing the trace.
    return session_record


async def _call(session: ClientSession, session_record: dict, tool_name: str, args: dict,
                timeout: float, extra: dict | None = None) -> dict:
    """Call one tool once, record the call in session_record["calls"] and
    return it. `extra` (deep, #172): more keys for the record (the variant)."""
    # Recorded BEFORE the call, so a session that dies during it
    # still shows the call was made and never answered (#23).
    call = {"tool": tool_name, "arguments": args, "status": "NO ANSWER",
            "result": "the session ended before the call returned", **(extra or {})}
    session_record["calls"].append(call)
    started = clock()
    try:
        result = await session.call_tool(tool_name, args, read_timeout_seconds=timeout)
        call["status"], call["result"] = result_text(result)
    except Exception as exc:  # recorded, and the next tool is still called (#23)
        call["status"] = "TIMED OUT" if is_timeout(exc) else "FAILED"
        call["result"] = (f"no answer within {timeout:.0f} s" if is_timeout(exc)
                          else describe_error(exc))
        if isinstance(exc, MCPError):
            # Kept for coverage (#143): an error response from the
            # server is "returned an error", not a failed call. The
            # status stays FAILED, so the verdict rules don't change.
            call["error_code"] = exc.code
    # How long the call took (#156). A call the session never
    # answered (NO ANSWER) has none.
    call["seconds"] = round(clock() - started, 2)
    say_lines(f"  -> [{call['status']}] {call['result']}")
    return call


async def _observe(session: ClientSession, read_stream, session_record: dict) -> None:
    """(#175) The observation window: after the last call, send the marker
    notification (an ordinary MCP notifications/roots/list_changed; the
    stdin relay marks the trace just before passing it on), then wait
    OBSERVE_SECONDS with the session open, sending nothing. If the server
    exits (its output stream closes), the wait ends early."""
    # Recorded before it's sent: a session that dies now still shows the window started.
    session_record["observation"] = {"seconds": OBSERVE_SECONDS, "ended_early": False}
    # (#184) Roots are deprecated (SEP-2577), so the SDK warns when this is
    # called, but the notification is still a valid message that servers
    # ignore, which is all the marker needs. It stays the marker because ping
    # and notifications/cancelled are already sent after timeouts in both
    # depths. Only this one warning, for this one call, is silenced: the
    # coroutine is made inside the filter (the SDK warns at call time) and
    # awaited outside it, so the filter isn't in place while other tasks run.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", MCPDeprecationWarning)
        marker = session.send_roots_list_changed()
    await marker
    say()
    say(f"Observing: {OBSERVE_SECONDS} s idle after the last call")
    end = time.monotonic() + OBSERVE_SECONDS
    while time.monotonic() < end:
        if read_stream.statistics().open_send_streams == 0:
            session_record["observation"]["ended_early"] = True  # the server's output closed: it exited
            say("  the server exited during the observation window")
            return
        await asyncio.sleep(min(OBSERVE_POLL_SECONDS, max(0.0, end - time.monotonic())))


def deep_plan(tools: list[Tool], session_record: dict, inputs_mode: str) -> list[tuple[str, str, dict]]:
    """(#172) Every call a deep scan plans, as (tool, variant, inputs), ROUND
    ROBIN: every tool's first variant, then every tool's second, and so on,
    so running out of budget can't starve a tool of its first call. A tool
    with no buildable input is recorded as skipped, as in quick. If
    building alone uses up the scan's budget, the tools left are not called
    (#258)."""
    seconds = (session_record.get("budget") or {}).get("seconds", math.inf)
    end = time.monotonic() + seconds - DEEP_MIN_CALL_SECONDS
    variants = {}
    for tool in tools:
        if time.monotonic() >= end:
            session_record["not_called"].append({"tool": tool.name, "reason": "time budget"})
            continue
        try:
            variants[tool.name] = input_variants(tool.input_schema, tool.description, tool.name, inputs_mode)
        except InputError as exc:
            say(f"Skipping {tool.name}: no valid input ({exc})")
            session_record["skipped"].append({"tool": tool.name, "reason": f"no valid input: {exc}"})
    return [(name, *tool_variants[k]) for k in range(MAX_VARIANTS)
            for name, tool_variants in variants.items() if k < len(tool_variants)]


async def _deep_calls(session: ClientSession, tools: list[Tool], session_record: dict, deadline: float,
                      inputs_mode: str, replay: dict | None, plan: list | None = None) -> None:
    """The deep scan's calls (#172): deep_plan's, or with `replay` (run 1's
    session record, for run 2) exactly run 1's calls in run 1's order.
    `plan` (#206, the proposed-inputs run): exactly these calls instead.

    The same rules as quick for each call: CALL_TIMEOUT_SECONDS, and the
    ping after a timeout (#140). A tool that timed out gets no more calls.
    No call starts with under DEEP_MIN_CALL_SECONDS left (#170). A tool
    that got no call at all is "not called"; planned calls left out are
    counted in "calls_not_made".
    """
    if plan is None and replay is None:
        plan = deep_plan(tools, session_record, inputs_mode)
    elif plan is None:
        plan = [(c["tool"], c["variant"], c["inputs"]) for c in replay.get("calls", [])]
    stop_reason = None
    timed_out = set()
    left = 0
    for name, variant, inputs in plan:
        if name in timed_out:
            continue  # no more variants after a timeout
        remaining = deadline - budget_clock()
        if stop_reason is None and remaining <= DEEP_MIN_CALL_SECONDS:
            stop_reason = "time budget"
            say(f"Stopping the calls: {stop_reason}")
        if stop_reason is not None:
            left += 1
            continue
        args = arguments_of(inputs)
        say(f"Calling {name}({args})  [variant: {variant}]")
        # The first call's inputs per tool, like quick (#145); each call keeps its own.
        session_record["inputs"].setdefault(name, inputs)
        # (#171) Every sample path passed in any call of this run: reads of
        # exactly these are listed apart (compare.py).
        passed = session_record.setdefault("sample_paths", [])
        for value in args.values():
            path = sample_path(value)
            if path and path not in passed:
                passed.append(path)
        call = await _call(session, session_record, name, args, min(CALL_TIMEOUT_SECONDS, remaining),
                           {"variant": variant, "inputs": inputs})
        if call["status"] == "TIMED OUT":
            timed_out.add(name)
            if not await server_answers_ping(session):
                stop_reason = f"server stopped responding after {name} timed out"
    called = {c["tool"] for c in session_record["calls"]}
    for name in dict.fromkeys(name for name, _, _ in plan):
        if name not in called:
            session_record["not_called"].append({"tool": name, "reason": stop_reason or "time budget"})
    session_record["calls_not_made"] = left


async def _proposed_calls(session: ClientSession, tools: list[Tool], session_record: dict, deadline: float,
                          proposed: dict) -> None:
    """(#206) The proposed-inputs run's calls. Each proposal is checked
    against the tool the server listed (inputs.check_proposal); a refused
    one is recorded with its fixed reason and never sent (its values are
    never printed). The accepted ones are called like a deep scan's
    variants ("proposed-1", ...), round robin, with _deep_calls' rules; a
    tool with no accepted proposal is skipped."""
    listed = {tool.name: tool for tool in tools}
    record = session_record["proposed"] = {"sha256": proposed["sha256"], "accepted": {}, "refused": []}
    accepted: dict[str, list] = {}
    pattern_budget = new_pattern_budget()  # the pattern checks this whole run may make
    for name, proposals in proposed["tools"].items():
        for index, proposal in enumerate(proposals, start=1):
            tool = listed.get(name)
            reason = TOOL_NOT_LISTED if tool is None else check_proposal(proposal, tool.input_schema, pattern_budget)
            if reason:
                say(f"Proposed input {index} for {name}: refused ({reason})")
                record["refused"].append({"tool": name, "index": index, "reason": reason})
            else:
                accepted.setdefault(name, []).append(proposed_inputs(proposal))
    # In the server's own tool order.
    accepted = {tool.name: accepted[tool.name] for tool in tools if tool.name in accepted}
    record["accepted"] = {name: len(inputs) for name, inputs in accepted.items()}
    for tool in tools:
        if tool.name not in accepted:
            session_record["skipped"].append({"tool": tool.name, "reason": "no accepted proposed input"})
    plan = [(name, f"proposed-{k + 1}", inputs[k]) for k in range(MAX_PROPOSALS_PER_TOOL)
            for name, inputs in accepted.items() if k < len(inputs)]
    await _deep_calls(session, tools, session_record, deadline, DEFAULT_MODE, None, plan=plan)


# The clock for durations (#156): wall-clock, monotonic, on the host. A name
# of its own so tests can replace it with a fake clock.
clock = time.monotonic
# The clock run() measures the time budget with (#140, #170): the same
# monotonic clock, under its own name so a test can fake the budget alone.
budget_clock = time.monotonic


class Durations:
    """Wall-clock durations of one run (#156), in seconds, measured on the host.

    total     from the start of the run until the report is written
    download  scan only: download, archive checks, hash check, entry point
    install   scan only: the traced install in the sandbox
    run       the server: startup and tool calls
    analysis  trace parsing, compare, building the report (the install's
              trace too); the report's own writing can't be inside it

    A phase that didn't happen stays None, never 0. Durations are reported,
    never judged: they vary run to run and don't touch the verdict.
    """

    PHASES = ("download", "install", "run", "analysis")

    def __init__(self):
        self.start = clock()
        self.phases = dict.fromkeys(self.PHASES)  # None: didn't happen

    @contextlib.contextmanager
    def phase(self, name: str):
        """Time the block and add it to `name`, even if the block raises
        (a download stopped by the hash check still took that long)."""
        start = clock()
        try:
            yield
        finally:
            self.phases[name] = (self.phases[name] or 0) + (clock() - start)

    def record(self) -> dict:
        """For the report: total and each phase, rounded to 2 decimals."""
        return {"total": round(clock() - self.start, 2),
                **{name: None if s is None else round(s, 2) for name, s in self.phases.items()}}


def run_host(server_script: Path, inputs_mode: str = DEFAULT_MODE) -> None:
    """Original behaviour: run the server directly, no tracing, no report."""
    # Start the server with the same Python interpreter running this client,
    # so it sees the same installed packages (the project's .venv). A .js
    # server runs with the `node` on your PATH.
    command = "node" if sandbox.runtime_for(server_script) == "node" else sys.executable
    params = StdioServerParameters(command=command, args=[str(server_script)])
    asyncio.run(run(params, server_script.name, inputs_mode=inputs_mode))


def run_sandboxed(server_script: Path, policy_path: Path, server_args: list[str] = (),
                  server_env: dict | None = None, inputs_mode: str = DEFAULT_MODE,
                  depth: str = DEFAULT_DEPTH, pdf: bool = False, proposed: dict | None = None,
                  inputs_file: str | None = None, claims: dict | None = None,
                  claims_file: str | None = None) -> dict:
    """Run the server in Docker under strace, compare, write and return the report.
    `server_args`, `server_env`: --server-arg and --env (#144), already checked.
    `inputs_mode`: --inputs (#145). `depth`: "quick" or "deep" (--deep, #170).
    `pdf`: also write a PDF of the HTML report (--pdf, #50).
    `proposed` (#206): loaded --inputs-file proposals, run separately after
    the normal run (see _trace_and_report); `inputs_file`: the file's name.
    `claims` (#207): loaded --claims-file claims, compared after the verdict;
    `claims_file`: the file's name."""
    durations = Durations()  # no download or install phase in fixture mode (#156)
    server = server_script.stem

    # Container paths, because that's what the trace will contain. The
    # multiarch triplet comes from inside the image (arm64 Mac vs x86_64 CI).
    multiarch = sandbox.detect_multiarch()
    runtime = sandbox.runtime_for(server_script)  # "python" or "node"
    policy = load_policy(policy_path, server_script=server_script,
                         in_sandbox=True, multiarch=multiarch, runtime=runtime)
    print_policy(policy, enforced=True)
    timestamp = claim_timestamp(server)

    server_env = server_env or {}
    setup = server_setup(["sandglass", str(server_script.relative_to(PROJECT_ROOT)),
                          "--policy", str(policy_path), "--sandbox"], server_args, server_env, inputs_mode,
                         depth, inputs_file, claims_file)
    # (#171) A deep run copies the sample files into the work dir first.
    command, args = sandbox.docker_command(server_script, server_args, list(server_env),
                                           samples=depth == "deep")
    # (#206) The proposed-inputs run: the same command with the sample files
    # copied in (deep's existing samples=True path), so proposals may name them.
    proposed_args = (sandbox.docker_command(server_script, server_args, list(server_env), samples=True)[1]
                     if proposed is not None else None)
    path_mapping = {
        str(sandbox.CONTAINER_PROJECT): f"{PROJECT_ROOT} (read-only)",
        str(sandbox.CONTAINER_REPORTS): "hidden (empty read-only tmpfs)",
        str(sandbox.CONTAINER_VENV): "dependencies baked into the image",
        str(sandbox.CONTAINER_PYTHON_BASE): "Python from python:3.12-slim",
        **WORKDIR_MAPPING,
    }
    return _trace_and_report(server, timestamp, command, args, policy, runtime, multiarch,
                             path_mapping, durations, setup=setup, server_env=server_env, depth=depth,
                             pdf=pdf, proposed=proposed, proposed_args=proposed_args, claims=claims,
                             server_path=str(sandbox.to_container_path(server_script)))


def _trace_and_report(server: str, timestamp: str, command: str, args: list[str], policy: Policy,
                      runtime: str, multiarch: str, path_mapping: dict, durations: Durations,
                      package: dict | None = None,
                      install: dict | None = None, setup: dict | None = None,
                      server_env: dict | None = None, depth: str = DEFAULT_DEPTH,
                      pdf: bool = False, checked_policy: dict | None = None,
                      proposed: dict | None = None, proposed_args: list[str] | None = None,
                      claims: dict | None = None, server_path: str | None = None) -> dict:
    """Run the docker command under strace, compare, write and return the report.

    Shared by fixture mode (run_sandboxed) and scan mode (run_scan). The
    server runs in sandbox.CONTAINER_WORKDIR, so the trace's relative paths
    start there (#144). `install` (scan mode, #16) is compare_install()'s
    result, added in front. `setup` is server_setup()'s record for the report;
    `server_env` the --env values, given only to the docker command's own
    environment (its -e NAME copies them into the container). `durations`
    gets the run and analysis phases (#156). `depth`: "quick" or "deep" (#170).
    `pdf`: also write a PDF of the HTML report (#50). `checked_policy`
    (scan mode, #220): policy_check.describe()'s record, for the report.
    `proposed`, `proposed_args` (#206): the loaded proposals and the docker
    arguments (with the sample files) of the separate proposed-inputs run,
    made after the normal run(s) and reported only under "outside_input".
    `claims` (#207): loaded claims, compared with what the run did after the
    verdict is final, reported only under "outside_input".
    `server_path` (fixture mode, #273): the server's path in the container,
    for `sandglass policy-score` (a scan has its package's entry point).
    """
    if setup:
        say(f"Server setup: {setup_line(setup)}")
        say(f"Inputs: {setup.get('inputs', DEFAULT_MODE)} mode")
    # Written on the HOST from the container's stderr (strace's output). The
    # container never sees this file: reports/ is hidden inside it.
    trace_file = _trace_dir(server, timestamp) / sandbox.TRACE_FILENAME
    params = StdioServerParameters(command=command, args=args, env=server_env or None)
    # The input mode is recorded in the setup (#145); fixture mode and scans always have one.
    inputs_mode = (setup or {}).get("inputs", DEFAULT_MODE)

    with durations.phase("run"):
        session = _traced_session(params, server, trace_file, inputs_mode, depth)
    session_2 = trace_file_2 = result_2 = None
    if depth == "deep":
        # (#172) The repeatability check: the same server again, in a fresh
        # container (the same installed package, nothing downloaded again),
        # making exactly run 1's calls under run 1's budget.
        say()
        say("Run 2 of 2 (repeatability check): the same calls in a fresh container")
        say()
        trace_file_2 = trace_file.with_name(TRACE_2_FILENAME)
        with durations.phase("run"):
            session_2 = _traced_session(params, server, trace_file_2, inputs_mode, depth, replay=session)

    with durations.phase("analysis"):
        # Line by line, up to MAX_TRACE_BYTES: a huge trace can't use up memory (#83).
        events, cut_short = parse_trace_file(trace_file, cwd=str(sandbox.CONTAINER_WORKDIR))
        result = compare(events, policy, session, runtime=runtime, trace_cut_short=cut_short)
        if session_2 is not None:
            events_2, cut_short_2 = parse_trace_file(trace_file_2, cwd=str(sandbox.CONTAINER_WORKDIR))
            result_2 = compare(events_2, policy, session_2, runtime=runtime, trace_cut_short=cut_short_2)
            result = with_second_run(result, result_2, session_2, trace_file_2)
        if install is not None:
            result = with_install(result, install)

        path_mapping = {**path_mapping,
                        "(container stderr)": f"strace output, saved on the host as {trace_file}"
                        + (f" (run 2: {trace_file_2})" if trace_file_2 else "")}
        # (#193) The environment the server started with, worked out on the
        # host from the docker arguments (only read) and the image.
        env_record = environment.environment_record(args, environment.image_env())
        report = build_report(server, timestamp, policy, session, result, trace_file,
                              path_mapping, _baseline(policy, runtime, multiarch), package, setup, depth,
                              environment=env_record, policy_check=checked_policy)
        if server_path is not None:
            report["server_path"] = server_path
        if claims is not None:
            # (#207) Only after the verdict is final: claims never change it.
            # Run 2's own result too, for its programs and files.
            # Like the proposed-inputs run: whatever goes wrong here, the
            # report is still written with its own verdict and exit code.
            samples = session.get("sample_paths", []) + (session_2 or {}).get("sample_paths", [])
            try:
                record = claims_module.compare_claims(claims, result, policy, runtime, samples, result_2)
            except Exception as exc:
                say(f"Claims comparison failed: {describe_error(exc)}")
                record = claims_module.compare_claims(claims, {}, policy, runtime, [], server_ran=False,
                                                      reason=claims_module.FAILED)
            report.setdefault("outside_input", {})["claims"] = record
    if proposed is not None:
        # (#206) Only after the verdict is final: the proposals can't change it.
        # Its time is its own ("seconds" there), never the report's run or
        # analysis phases. Whatever goes wrong in it, the scan's report is
        # still written with its own verdict and exit code.
        started = clock()
        trace_file = _trace_dir(server, timestamp) / PROPOSED_TRACE_FILENAME
        try:
            record = _proposed_run(server, trace_file, command, proposed_args, server_env, policy, runtime,
                                   proposed, report)
        except Exception as exc:
            say(f"Proposed-inputs run failed: {describe_error(exc)}")
            record = proposed_record(proposed, {"error": describe_error(exc)},
                                     not_run(f"the proposed-inputs run failed ({type(exc).__name__})"),
                                     trace_file, report)
        record["seconds"] = round(clock() - started, 2)
        report.setdefault("outside_input", {})["proposed_inputs"] = record
    return _write_and_print(report, durations, pdf)


def _proposed_run(server: str, trace_file: Path, command: str, args: list[str], server_env: dict | None,
                  policy: Policy, runtime: str, proposed: dict, report: dict) -> dict:
    """(#206) The separate proposed-inputs run: a fresh sandbox container
    (the same hardening and policy, the sample files copied in), calling
    only the accepted proposals under the quick budget. Its events are
    judged by the same compare(), and the result is returned for
    report["outside_input"]["proposed_inputs"], never for the verdict. If
    it fails, it is "not completed" there; the scan's verdict stays."""
    say()
    say("Proposed-inputs run (outside input, not part of the verdict): a fresh container")
    say()
    params = StdioServerParameters(command=command, args=args, env=server_env or None)
    session = _traced_session(params, server, trace_file, DEFAULT_MODE, DEFAULT_DEPTH, proposed=proposed)
    events, cut_short = parse_trace_file(trace_file, cwd=str(sandbox.CONTAINER_WORKDIR))
    result = compare(events, policy, session, runtime=runtime, trace_cut_short=cut_short)
    return proposed_record(proposed, session, result, trace_file, report)


def proposed_record(proposed: dict, session: dict, result: dict, trace_file: Path, report: dict) -> dict:
    """(#206) The proposed-inputs run as report["outside_input"]["proposed_inputs"]:
    the proposals' sha256, accepted counts per tool, every refusal with its
    fixed reason, the run's own verdict, violations, calls and coverage, the
    tools it reached that the normal scan didn't run, and the summary line."""
    checked = session.get("proposed")  # None if the session failed before the tools were listed
    if checked is not None and not session.get("error") and not session.get("calls") and not checked["accepted"]:
        status = outside_input.NONE_ACCEPTED
    elif result["verdict"] == "INCOMPLETE" or checked is None:
        status = outside_input.NOT_COMPLETED
    else:
        status = outside_input.COMPLETED
    cov = coverage(session)
    normal = {row["tool"]: row["status"] for row in (report.get("coverage") or {}).get("tools", [])}
    return {
        "note": outside_input.PROPOSED_NOTE,
        "sha256": proposed["sha256"],
        "accepted": (checked or {}).get("accepted", {}),
        "refused": (checked or {}).get("refused", []),
        "run": {
            "status": status,
            "verdict": result["verdict"],  # this run's own, never the scan's
            "incomplete_reasons": result["incomplete_reasons"],
            "violations": result["violations"],
            "violation_groups": group_violations(result["violations"], result["domains"],
                                                 result.get("resolvers"), result.get("dns_names")),
            "attempted": result["attempted"],
            "domains": result["domains"],
            "dns_names": result.get("dns_names", []),
            "exercised": session.get("calls", []),
            "coverage": cov,
            "coverage_summary": coverage_summary(cov),
            "sample_paths": session.get("sample_paths", []),
            "sample_files_read": result.get("sample_reads", []),
            "trace_file": str(trace_file),
            "event_counts": result["event_counts"],
        },
        # Tools whose best call here ran normally, but not in the normal scan.
        "reached": [row["tool"] for row in cov["tools"]
                    if row["status"] == "ran" and normal.get(row["tool"]) != "ran"],
        "summary_line": outside_input.proposed_summary_line(status, result["verdict"]),
    }


def _traced_session(params: StdioServerParameters, server: str, trace_file: Path, inputs_mode: str,
                    depth: str, replay: dict | None = None, proposed: dict | None = None) -> dict:
    """One run of the server: the session's record, with the container's
    stderr (the trace) written straight into `trace_file`. `replay` (deep
    run 2, #172): run 1's record, whose calls are made again. `proposed`
    (#206): the proposed-inputs run's proposals.

    Any failure (image missing, server crash, timeout) is recorded in the
    record's "error", not raised: the report must still be written, with
    verdict INCOMPLETE.
    """
    session = new_session_record()  # filled in by run(), kept even if it fails half-way
    if replay is None and proposed is None:
        session["tools_file"] = trace_file.with_name(TOOLS_FILENAME)  # (#275) run() writes the tool list there
    with open(trace_file, "w", encoding="utf-8") as trace_out:
        try:
            # run() keeps to the time budget itself (#140); this is only the
            # safety net for a handshake or shutdown that hangs (#170: deep's cap).
            extra = {"replay": replay} if replay is not None else {}
            if proposed is not None:
                extra["proposed"] = proposed
            asyncio.run(asyncio.wait_for(run(params, server, trace_out, session, inputs_mode,
                                             **depth_argument(depth), **extra),
                                         session_limit(depth)))
        except BaseException as exc:  # includes ExceptionGroup from anyio task groups
            if isinstance(exc, KeyboardInterrupt) or (
                    # (#275) Ctrl-C during a slow schema check comes out inside anyio's
                    # group: it must stop the scan, not count as a failed session.
                    isinstance(exc, BaseExceptionGroup) and exc.subgroup(KeyboardInterrupt)):
                raise KeyboardInterrupt from None
            session["error"] = describe_error(exc)
            say_lines(f"Session failed: {session['error']}")
    return session


def claim_timestamp(server: str) -> str:
    """This run's time, for every name it uses (reports, trace folder,
    volume), e.g. "20261212-120000". If another run of the same server
    already has that second, "20261212-120000-2", and so on (#259).

    Making the trace folder is the claim: mkdir works for only one of two
    runs. A run with no trace removes its empty folder once its report is
    written, so a report with the name means "taken" too."""
    now = datetime.now().strftime("%Y%m%d-%H%M%S")
    for n in itertools.count(1):
        timestamp = now if n == 1 else f"{now}-{n}"
        folder = _trace_path(server, timestamp)
        folder.parent.mkdir(parents=True, exist_ok=True)
        try:
            folder.mkdir()
        except FileExistsError:
            continue
        if not (REPORTS_DIR / f"{server}_{timestamp}.json").exists():
            return timestamp
        folder.rmdir()


def _trace_path(server: str, timestamp: str) -> Path:
    return REPORTS_DIR / "trace" / f"{server}_{timestamp}"


def write_tool_list(path: Path, tools: list[Tool]) -> None:
    """(#275) Write the server's tool list as compact JSON (inputs.fit_tools).
    Nothing depends on it: if it can't be written, the scan goes on."""
    try:
        tools = [{"name": t.name, "description": t.description, "input_schema": t.input_schema} for t in tools]
        path.write_text(json.dumps(fit_tools(tools, MAX_TOOLS_JSON), separators=(",", ":")) + "\n", encoding="utf-8")
    except Exception as exc:
        say(f"Tool list not written: {describe_error(exc)}")


def _trace_dir(server: str, timestamp: str) -> Path:
    """reports/trace/<server>_<timestamp>/, for this run's trace files."""
    trace_dir = _trace_path(server, timestamp)
    trace_dir.mkdir(parents=True, exist_ok=True)
    return trace_dir


def _baseline(policy: Policy, runtime: str, multiarch: str) -> dict:
    """Which container baseline was applied, and how (for the report)."""
    return {
        "name": policy.baseline_name,
        "file": ", ".join(str(f.relative_to(PROJECT_ROOT)) for f in BASELINE_FILES[runtime]),
        "runtime": runtime,
        "multiarch": multiarch,
    }


def _write_and_print(report: dict, durations: Durations, pdf: bool = False) -> dict:
    """Write the JSON, Markdown and HTML report (#50) and print the summary.
    The total duration (#156) ends here, just before the report is written.
    `pdf` (--pdf): also a PDF of the HTML; if none can be made the run says
    why, and the verdict and exit code stay the same."""
    report["durations"] = durations.record()
    json_path, md_path = write_reports(report, REPORTS_DIR)
    with contextlib.suppress(OSError):  # the server never ran: the claimed folder is empty (#259)
        _trace_path(report["server"], report["timestamp"]).rmdir()
    try:
        html_path = html_report.write_html(report, REPORTS_DIR)
    except Exception as exc:  # like the PDF: a missing HTML never changes the verdict or exit code
        html_path, html_error = None, f"{type(exc).__name__}: {exc}"
    say()
    # Network events grouped per domain / lookup / address (#141), like the Markdown.
    for line in summary_lines(report):
        say(line)
    for line in outside_input.terminal_lines(report):  # (#206) never part of the verdict
        say(line)
    say(f"Report: {_shown(json_path)}")
    say(f"        {_shown(md_path)}")
    if html_path is None:
        say(f"HTML not written: {html_error}")
        if pdf:
            say("PDF not written: there is no HTML report to print")
        return report
    say(f"        {_shown(html_path)}")
    if pdf:
        try:
            pdf_path, message = html_report.write_pdf(html_path)
        except Exception as exc:  # write_pdf doesn't raise; never let a PDF change the outcome
            pdf_path, message = None, f"{type(exc).__name__}: {exc}"
        say(f"        {_shown(pdf_path)} ({message})" if pdf_path else f"PDF not written: {message}")
    return report


def _shown(path: Path) -> Path:
    """A report path as printed: relative to the project when inside it."""
    return path.relative_to(PROJECT_ROOT) if path.is_relative_to(PROJECT_ROOT) else path


# ---------------------------------------------------------------------------
# sandglass scan (#19)
# ---------------------------------------------------------------------------

# The entry point isn't known until the package is downloaded; the policy is
# loaded once before that (so a broken policy fails before any download),
# with this stand-in for {server_script}.
PENDING_ENTRY = f"{sandbox.CONTAINER_PACKAGE}/(entry point not known yet)"


def _scan_policy(policy_path: Path, server_path: str, multiarch: str, runtime: str) -> Policy:
    return load_policy(policy_path, in_sandbox=True, multiarch=multiarch, runtime=runtime,
                       container_script=server_path, package_dir=str(sandbox.CONTAINER_PACKAGE))


def run_scan(spec: scan.PackageSpec, policy_path: Path, registry_dir: Path | None = None,
             entry: str | None = None, server_args: list[str] = (),
             server_env: dict | None = None, inputs_mode: str = DEFAULT_MODE,
             depth: str = DEFAULT_DEPTH, pdf: bool = False, proposed: dict | None = None,
             inputs_file: str | None = None, claims: dict | None = None,
             claims_file: str | None = None) -> dict:
    """Download (host), install (sandbox), run and trace one package; return the report.

    Any failing step makes a report too, with verdict INCOMPLETE and the reason.
    `server_args`, `server_env`: --server-arg and --env (#144), already checked.
    `inputs_mode`: --inputs (#145). `depth`: "quick" or "deep" (--deep, #170).
    `pdf`: also write a PDF of the HTML report (--pdf, #50).
    `proposed` (#206): loaded proposals for the separate proposed-inputs run,
    which uses the same installed package (nothing downloaded again);
    `inputs_file`: their file's name, for the reproduce command. If the
    server never runs, the proposals are never run either.
    `claims` (#207): loaded claims, compared with the server's run; if it
    never runs, the report says they were not compared. `claims_file`: the
    file's name, for the reproduce command.
    """
    durations = Durations()  # every phase can happen here (#156)
    server_env = server_env or {}
    setup = server_setup(["sandglass", "scan", str(spec), "--policy", str(policy_path)]
                         + (["--entry", entry] if entry else [])
                         + (["--registry-dir", str(registry_dir)] if registry_dir else []),
                         server_args, server_env, inputs_mode, depth, inputs_file, claims_file)
    multiarch = sandbox.detect_multiarch()
    runtime = "node" if spec.ecosystem == "npm" else "python"
    policy = _scan_policy(policy_path, PENDING_ENTRY, multiarch, runtime)
    # (#220) The policy in plain words and its risky lines, for every report
    # this scan writes (an INCOMPLETE one too), and the terminal.
    checked_policy = policy_check.describe(policy_path)
    print_policy_check(checked_policy)
    package = {
        "spec": str(spec), "ecosystem": spec.ecosystem, "name": spec.name, "version": spec.version,
        "source": (f"local test registry {registry_dir}" if registry_dir else
                   "PyPI" if spec.ecosystem == "pypi" else
                   # (#190) a commit of a git repository
                   f"the git repository {scan.GITHUB_URL.format(name=spec.name)}" if spec.ecosystem == "github"
                   else "the npm registry"),
        "files": [], "entry": None,
        "hash": None,     # the package hash vs the registry's (#21)
        "install": None,  # filled in once the install has run (#16)
    }
    say(f"Scanning {spec} (from {package['source']})")

    timestamp = claim_timestamp(spec.slug)
    # Docker volume names: letters, digits, "_", ".", "-". A neutral prefix
    # (#159): the server sees the volume's name in /proc/self/mountinfo.
    volume = re.sub(r"[^A-Za-z0-9_.-]", "-", f"mcp-scan-{spec.slug}-{timestamp}")
    with tempfile.TemporaryDirectory(prefix="sandglass-download-") as tmp:
        folder = Path(tmp)
        folder.chmod(0o755)  # the install container's user must be able to read it
        try:
            # The download phase (#156): download, archive checks, hash, entry point.
            with durations.phase("download"), scan.only_scan_errors():
                prepared = scan.download(spec, folder, multiarch, registry_dir)
                package["files"] = scan.describe_files(prepared)  # each with its sha256
                if prepared.not_downloaded:  # (#282) optional, for another platform
                    package["not_downloaded"] = prepared.not_downloaded
                if spec.ecosystem == "github":
                    # (#215) A git repository is Python or npm: its runtime is known only now.
                    runtime = scan.runtime_for_prepared(prepared)
                    package["repo_type"] = prepared.repo_type_text
                    say(f"Repository type: {prepared.repo_type_text}")
                # The package hash (#21): compared with the registry's before any install.
                package["hash"] = scan.verify_hash(prepared, registry_dir)
                h = package["hash"]
                say(f"Hash of {h['file']}: {h['ours']} ({'matches' if h['match'] else 'DOES NOT MATCH'}"
                      f" {h['source']})")
                if not h["match"] and h["algorithm"] == "git commit":  # (#190)
                    raise scan.ScanError(f"commit check failed: the clone container fetched {h['ours']}, "
                                         f"not {h['published']}; not installed")
                if not h["match"]:
                    raise scan.ScanError(f"package hash mismatch: {h['file']} has {h['algorithm']} {h['ours']}, "
                                         f"but {h['source']} publishes {h['published']}; not installed")
                entry_name, server_path = scan.choose_entry(prepared, entry)
                package["entry"] = {"name": entry_name, "path": server_path}
                say(f"Entry point: {entry_name} -> {server_path}")

            policy = _scan_policy(policy_path, server_path, multiarch, runtime)
            print_policy(policy, enforced=True)
            sandbox.create_volume(volume)
            try:
                # The install, traced (#16). Judged even if it failed: a
                # failing install may still have misbehaved first.
                trace_dir = _trace_dir(spec.slug, timestamp)
                install_trace = trace_dir / scan.INSTALL_TRACE_FILENAME
                install_log = trace_dir / scan.INSTALL_LOG_FILENAME
                say("Installing inside the sandbox (offline, traced)...")
                with durations.phase("install"):
                    exit_code = scan.install(prepared, volume, install_trace, install_log)
                with durations.phase("analysis"):  # the install's trace (#156)
                    baseline = load_install_baseline(multiarch)
                    install_events, cut_short = parse_trace_file(install_trace,
                                                                 cwd=str(sandbox.CONTAINER_PACKAGE))
                    install = compare_install(install_events, policy, baseline, exit_code,
                                              scan.log_tail(install_log), cut_short)
                package["install"] = {
                    "trace_file": str(install_trace), "log_file": str(install_log),
                    "exit_code": exit_code, "baseline": baseline.name,
                    "violations": len(install["violations"]), "event_counts": install["event_counts"],
                }
                say(f"Install: exit {exit_code}, {len(install['violations'])} violation(s)")
                if exit_code != 0:  # failed or timed out: nothing to run
                    with durations.phase("analysis"):
                        report = build_report(spec.slug, timestamp, policy, new_session_record(),
                                              with_install(not_run(None), install), None, {},
                                              _baseline(policy, runtime, multiarch), package, setup, depth,
                                              policy_check=checked_policy)
                    _claims_not_compared(report, claims, policy, runtime)
                    return _write_and_print(report, durations, pdf)

                command, args = sandbox.scan_run_command(volume, server_path, runtime,
                                                         server_args, list(server_env),
                                                         samples=depth == "deep")  # (#171)
                # (#206) The proposed-inputs run: the same volume, with the sample files.
                proposed_args = (sandbox.scan_run_command(volume, server_path, runtime, server_args,
                                                          list(server_env), samples=True)[1]
                                 if proposed is not None else None)
                path_mapping = {
                    str(sandbox.CONTAINER_PACKAGE): "the installed package (a Docker volume, read-only)",
                    str(sandbox.CONTAINER_PROJECT): "not mounted: the project is never visible to a scan (#20)",
                    str(sandbox.CONTAINER_VENV): "Sandglass's dependencies, baked into the image",
                    str(sandbox.CONTAINER_PYTHON_BASE): "Python from python:3.12-slim",
                    **WORKDIR_MAPPING,
                }
                return _trace_and_report(spec.slug, timestamp, command, args, policy, runtime,
                                         multiarch, path_mapping, durations, package, install=install,
                                         setup=setup, server_env=server_env, depth=depth, pdf=pdf,
                                         checked_policy=checked_policy, proposed=proposed,
                                         proposed_args=proposed_args, claims=claims)
            finally:
                sandbox.remove_volume(volume)
        except scan.ScanError as exc:
            say_lines(f"Scan failed: {exc}")
            report = build_report(spec.slug, timestamp, policy, new_session_record(),
                                  not_run(str(exc)), None, {}, _baseline(policy, runtime, multiarch),
                                  package, setup, depth, policy_check=checked_policy)
            _claims_not_compared(report, claims, policy, runtime)
            # No analysis phase: there was no trace to read (#156).
            return _write_and_print(report, durations, pdf)


def _claims_not_compared(report: dict, claims: dict | None, policy: Policy, runtime: str) -> None:
    """(#207) A scan whose server never ran: the claims are recorded, not compared."""
    if claims is not None:
        report.setdefault("outside_input", {})["claims"] = claims_module.compare_claims(
            claims, {}, policy, runtime, [], server_ran=False)


def add_setup_arguments(parser: argparse.ArgumentParser) -> None:
    """--server-arg and --env (#144), for both `sandglass scan` and --sandbox."""
    parser.add_argument("--server-arg", action="append", default=[], metavar="ARG",
                        help="an argument for the server (repeatable, in order). Recorded in the "
                             "report as given. One starting with '-' needs --server-arg=ARG")
    parser.add_argument("--env", action="append", default=[], metavar="KEY=VALUE",
                        help="an environment variable for the server (repeatable). Fake values "
                             "only; the report records the name, never the value")
    parser.add_argument("--inputs", choices=MODES, default=DEFAULT_MODE,
                        help="how each tool's input is built (#145): minimal (required arguments, "
                             "plain values), schema (the JSON schema only), described (the schema, "
                             f"then examples in the descriptions). Default: {DEFAULT_MODE}")
    parser.add_argument("--deep", action="store_true",
                        help="deep scan (#170): a time budget of 30 s per tool (at least 120 s, "
                             "at most 600 s) instead of the quick scan's 120 s for all calls")


def add_inputs_file_argument(parser: argparse.ArgumentParser) -> None:
    """--inputs-file (#206), for `sandglass scan` and `sandglass <server>`
    only (not diff or batch)."""
    parser.add_argument("--inputs-file", type=Path, metavar="FILE.json",
                        help="tool inputs proposed outside Sandglass (by an assistant or a person): "
                             '{"version": 1, "tools": {"<tool>": [{<arg>: <value>}, ...]}}. Checked by '
                             "fixed rules and run in a separate proposed-inputs run, reported under "
                             '"Outside input"; never part of the verdict')


def loaded_inputs_file(parser: argparse.ArgumentParser, path: Path | None) -> dict | None:
    """--inputs-file's proposals, or a usage error (exit 2) before Docker starts (#206)."""
    if path is None:
        return None
    try:
        return load_proposals_file(path)
    except ProposalError as exc:
        parser.error(f"--inputs-file {path}: {exc}")


def proposed_argument(proposed: dict | None, path: Path | None) -> dict:
    """`proposed=` and `inputs_file=` for a call, only with --inputs-file
    (#206): without it, run_scan() and run_sandboxed() are called as before."""
    return {"proposed": proposed, "inputs_file": path.name} if proposed is not None else {}


def add_claims_file_argument(parser: argparse.ArgumentParser) -> None:
    """--claims-file (#207), for `sandglass scan` and `sandglass <server>`
    only (not diff or batch)."""
    parser.add_argument("--claims-file", type=Path, metavar="FILE.json",
                        help="what the package says it does, written outside Sandglass (by an assistant "
                             'or a person) from its own docs: {"source": "...", "domains": [...], '
                             '"files": [...], "programs": [...]}. Compared with what the server did and '
                             'reported under "Outside input"; never part of the verdict')


def loaded_claims_file(parser: argparse.ArgumentParser, path: Path | None) -> dict | None:
    """--claims-file's claims, or a usage error (exit 2) before Docker starts (#207)."""
    if path is None:
        return None
    try:
        return claims_module.load_claims(path)
    except claims_module.ClaimsError as exc:
        parser.error(f"--claims-file {path}: {exc}")


def claims_argument(claims: dict | None, path: Path | None) -> dict:
    """`claims=` and `claims_file=` for a call, only with --claims-file
    (#207): without it, run_scan() and run_sandboxed() are called as before."""
    return {"claims": claims, "claims_file": path.name} if claims is not None else {}


def add_pdf_argument(parser: argparse.ArgumentParser) -> None:
    """--pdf (#50), for `sandglass scan` and --sandbox (not `sandglass diff`)."""
    parser.add_argument("--pdf", action="store_true",
                        help="also write a PDF of the HTML report, with Playwright, Chrome/Chromium "
                             "or WeasyPrint if one is installed; if none works the run says so and "
                             "the exit code is still the verdict's")


def pdf_argument(pdf: bool) -> dict:
    """`pdf=` for a call, only with --pdf (#50): without it, run_scan() and
    run_sandboxed() are called exactly as before."""
    return {"pdf": True} if pdf else {}


def checked_env(parser: argparse.ArgumentParser, args: argparse.Namespace) -> dict[str, str]:
    """--env as a dict, or a usage error (exit 2) naming the problem (#144)."""
    try:
        return parse_server_env(args.env)
    except ValueError as exc:
        parser.error(str(exc))


def scan_main(argv: list[str]) -> None:
    """`sandglass scan <pypi|npm>:<package>@<exact-version> --policy <file>`
    (or github:<owner>/<repo>@<40-hex commit>, #190)."""
    parser = argparse.ArgumentParser(
        prog="sandglass scan",
        description="Download a package on the host, install it in the sandbox (offline), "
                    "run its MCP server under strace and compare with a policy. "
                    "Exit code: 0 CLEAN, 1 VIOLATIONS, 2 usage error, 3 INCOMPLETE.")
    parser.add_argument("package", help="<pypi|npm>:<package>@<exact-version>, "
                                        "e.g. pypi:mcp-server-fetch@2025.4.7, or "
                                        "github:<owner>/<repo>@<40-hex commit> (a Python or npm "
                                        "repository: pyproject.toml or package.json at its root)")
    parser.add_argument("--policy", type=Path, required=True, help="policy YAML to compare against")
    parser.add_argument("--entry", help="which console script / npm bin starts the server, "
                                        "if the package has several")
    parser.add_argument("--registry-dir", type=Path,
                        help="a local folder of test packages (e.g. test_packages/dist) "
                             "to use instead of PyPI/npm")
    add_setup_arguments(parser)
    add_inputs_file_argument(parser)
    add_claims_file_argument(parser)
    add_pdf_argument(parser)
    args = parser.parse_args(argv)
    server_env = checked_env(parser, args)
    proposed = loaded_inputs_file(parser, args.inputs_file)  # (#206) before any download
    claims = loaded_claims_file(parser, args.claims_file)  # (#207) before any download

    try:
        spec = scan.parse_spec(args.package)
    except scan.SpecError as exc:
        parser.error(str(exc))
    if not args.policy.is_file():
        parser.error(f"policy file not found: {args.policy}")
    try:
        # Before Docker or any download: a scan has no project folder (#123).
        check_scan_paths(args.policy)
    except PolicyError as exc:
        parser.error(terminal(exc))
    if args.registry_dir is not None and not args.registry_dir.is_dir():
        parser.error(f"--registry-dir is not a folder: {args.registry_dir}")
    registry_dir = args.registry_dir.resolve() if args.registry_dir else None

    try:
        report = run_scan(spec, args.policy, registry_dir, args.entry, args.server_arg, server_env,
                          args.inputs, **depth_argument("deep" if args.deep else DEFAULT_DEPTH),
                          **pdf_argument(args.pdf), **proposed_argument(proposed, args.inputs_file),
                          **claims_argument(claims, args.claims_file))
    except sandbox.SandboxError as exc:
        say(f"Sandbox error: {exc}", file=sys.stderr)
        sys.exit(EXIT_CODES["INCOMPLETE"])
    except PolicyError as exc:
        parser.error(terminal(f"policy {args.policy}: {exc}"))
    sys.exit(EXIT_CODES[report["verdict"]])


# ---------------------------------------------------------------------------
# sandglass validate-policy (#220)
# ---------------------------------------------------------------------------

def validate_policy_main(argv: list[str]) -> None:
    """`sandglass validate-policy <file>`: the check `sandglass serve`'s
    validate_policy tool makes. Exit 0 if valid (even with warnings), 2 if not."""
    parser = argparse.ArgumentParser(
        prog="sandglass validate-policy",
        description="Check a policy file as a scan would, and say in plain words what it allows "
                    "and which lines are risky. Exit code: 0 valid (even with warnings), 2 invalid.")
    parser.add_argument("policy", type=Path, help="policy YAML to check")
    args = parser.parse_args(argv)
    checked = policy_check.validate(args.policy)
    if not checked["valid"]:
        say(f"invalid: {checked['errors'][0]}")
        sys.exit(2)
    say("valid")
    say(f"sha256: {checked['sha256']}")
    print_policy_check({**checked, "sandbox_note": policy_check.CHECK_NOTE})
    sys.exit(0)


# ---------------------------------------------------------------------------
# sandglass diff (#27)
# ---------------------------------------------------------------------------

def report_path(report: dict) -> Path:
    """Where _write_and_print wrote a report (compare.write_reports' name)."""
    return REPORTS_DIR / f"{report['server']}_{report['timestamp']}.json"


def run_diff(spec_a: scan.PackageSpec, spec_b: scan.PackageSpec, policy_path: Path,
             registry_dir: Path | None = None, entry: str | None = None, server_args: list[str] = (),
             server_env: dict | None = None, inputs_mode: str = DEFAULT_MODE,
             depth: str = DEFAULT_DEPTH) -> tuple[dict, Path, Path]:
    """Scan A, then B, with the same arguments (B still runs if A is
    INCOMPLETE), diff the two reports and write the diff.
    Returns (diff, json path, md path). DiffError if the reports can't be compared."""
    reports = [run_scan(spec, policy_path, registry_dir, entry, server_args, server_env, inputs_mode,
                        **depth_argument(depth))
               for spec in (spec_a, spec_b)]
    d = diff.diff(*reports, report_path(reports[0]), report_path(reports[1]))
    return (d, *_write_diff(d))


def _write_diff(d: dict) -> tuple[Path, Path]:
    """Write the diff, print its summary; return both paths."""
    json_path, md_path = diff.write_diff(d, REPORTS_DIR, datetime.now().strftime("%Y%m%d-%H%M%S"))
    say()
    for line in diff.summary_lines(d):
        say(line)
    say(f"Diff: {json_path.relative_to(PROJECT_ROOT) if json_path.is_relative_to(PROJECT_ROOT) else json_path}")
    say(f"      {md_path.relative_to(PROJECT_ROOT) if md_path.is_relative_to(PROJECT_ROOT) else md_path}")
    return json_path, md_path


def diff_main(argv: list[str]) -> None:
    """`sandglass diff <spec-A> <spec-B> --policy <file>` or `sandglass diff --reports a.json b.json`."""
    parser = argparse.ArgumentParser(
        prog="sandglass diff",
        description="Scan two versions of one package (same policy, same depth) and list the "
                    "behaviour B added and removed, or diff two existing reports with --reports. "
                    "Exit code: 0 nothing added, 1 behaviour added, 2 usage error, "
                    "3 either scan INCOMPLETE.")
    parser.add_argument("packages", nargs="*", metavar="SPEC",
                        help="two specs of the same package: <pypi|npm>:<package>@<exact-version>")
    parser.add_argument("--reports", nargs=2, type=Path, metavar=("A.json", "B.json"),
                        help="diff two existing scan reports instead (no Docker)")
    parser.add_argument("--policy", type=Path, help="policy YAML both scans are compared against")
    parser.add_argument("--entry", help="which console script / npm bin starts the server")
    parser.add_argument("--registry-dir", type=Path,
                        help="a local folder of test packages (e.g. test_packages/dist)")
    add_setup_arguments(parser)
    parser.set_defaults(inputs=None)  # None: not given, so --reports can refuse it
    args = parser.parse_args(argv)

    if args.reports:
        scan_options = [name for name, given in (
            ("--policy", args.policy), ("--deep", args.deep), ("--entry", args.entry),
            ("--registry-dir", args.registry_dir), ("--server-arg", args.server_arg),
            ("--env", args.env), ("--inputs", args.inputs)) if given]
        if args.packages or scan_options:
            parser.error("--reports diffs two existing reports: give no specs and no scan options"
                         + (f" ({', '.join(scan_options)})" if scan_options else ""))
        try:
            reports = [diff.load_report(path) for path in args.reports]
            d = diff.diff(*reports, *args.reports)
        except diff.DiffError as exc:
            parser.error(str(exc))
        _write_diff(d)
        sys.exit(diff.exit_code(d))

    if len(args.packages) != 2:
        parser.error("give two package specs (or --reports A.json B.json)")
    server_env = checked_env(parser, args)
    try:
        spec_a, spec_b = (scan.parse_spec(text) for text in args.packages)
    except scan.SpecError as exc:
        parser.error(str(exc))
    if "github" in (spec_a.ecosystem, spec_b.ecosystem):  # (#190) v1
        parser.error("sandglass diff doesn't take github: specs yet; scan each commit with sandglass scan")
    if (spec_a.ecosystem, spec_a.name) != (spec_b.ecosystem, spec_b.name):
        parser.error(f"both specs must be the same package: {spec_a} and {spec_b}")
    if not args.policy:
        parser.error("the following arguments are required: --policy")
    if not args.policy.is_file():
        parser.error(f"policy file not found: {args.policy}")
    try:
        check_scan_paths(args.policy)  # as `sandglass scan`, before Docker (#123)
    except PolicyError as exc:
        parser.error(terminal(exc))
    if args.registry_dir is not None and not args.registry_dir.is_dir():
        parser.error(f"--registry-dir is not a folder: {args.registry_dir}")
    registry_dir = args.registry_dir.resolve() if args.registry_dir else None

    try:
        d, _, _ = run_diff(spec_a, spec_b, args.policy, registry_dir, args.entry, args.server_arg,
                           server_env, args.inputs or DEFAULT_MODE, "deep" if args.deep else DEFAULT_DEPTH)
    except sandbox.SandboxError as exc:
        say(f"Sandbox error: {exc}", file=sys.stderr)
        sys.exit(EXIT_CODES["INCOMPLETE"])
    except PolicyError as exc:
        parser.error(terminal(f"policy {args.policy}: {exc}"))
    except diff.DiffError as exc:
        parser.error(str(exc))
    sys.exit(diff.exit_code(d))


def main() -> None:
    if sys.argv[1:2] == ["scan"]:
        scan_main(sys.argv[2:])  # sandglass scan <pypi|npm>:<package>@<version> ...
        return
    if sys.argv[1:2] == ["diff"]:
        diff_main(sys.argv[2:])  # sandglass diff <spec-A> <spec-B> ... (#27)
        return
    if sys.argv[1:2] == ["validate-policy"]:
        validate_policy_main(sys.argv[2:])  # sandglass validate-policy <file> (#220)
        return
    if sys.argv[1:2] == ["policy-score"]:
        from sandglass import policy_score  # imported here: policy_score imports this module
        policy_score.policy_score_main(sys.argv[2:])  # sandglass policy-score <policy> <report> (#273)
        return
    if sys.argv[1:2] == ["serve"]:
        from sandglass import serve  # imported here: serve imports this module
        serve.serve_main(sys.argv[2:])  # sandglass serve: an MCP server over stdio (#53)
        return
    if sys.argv[1:2] == ["batch"]:
        from sandglass import batch  # imported here: batch imports this module
        batch.batch_main(sys.argv[2:])  # sandglass batch <list> ...: one dataset file (#205)
        return
    parser = argparse.ArgumentParser(description="Exercise an MCP server's tools over stdio. "
                                                 "(To scan a published package: sandglass scan -h; "
                                                 "to compare two versions: sandglass diff -h; "
                                                 "to check a policy: sandglass validate-policy -h; "
                                                 "to compare one with a finished run: sandglass policy-score -h; "
                                                 "to run Sandglass as an MCP server: sandglass serve -h; "
                                                 "to scan a list into a dataset: sandglass batch -h) "
                                                 "With --sandbox, exit code: 0 CLEAN, 1 VIOLATIONS, "
                                                 "2 usage error, 3 INCOMPLETE.")
    # (#189) Before the required `server`: `sandglass --version` works alone.
    parser.add_argument("--version", action="version", version=f"sandglass {__version__}")
    parser.add_argument("server", type=Path, help="path to the server (.py, or .js for Node.js)")
    parser.add_argument("--policy", type=Path, help="policy YAML to load (required with --sandbox)")
    parser.add_argument("--sandbox", action="store_true",
                        help="run in Docker under strace and write a report")
    add_setup_arguments(parser)
    add_inputs_file_argument(parser)
    add_claims_file_argument(parser)
    add_pdf_argument(parser)
    args = parser.parse_args()
    server_env = checked_env(parser, args)
    if (args.server_arg or server_env) and not args.sandbox:
        parser.error("--server-arg and --env need --sandbox")
    if args.deep and not args.sandbox:
        parser.error("--deep needs --sandbox")
    if args.pdf and not args.sandbox:
        parser.error("--pdf needs --sandbox")
    if args.inputs_file and not args.sandbox:
        parser.error("--inputs-file needs --sandbox")
    proposed = loaded_inputs_file(parser, args.inputs_file)  # (#206) before Docker
    if args.claims_file and not args.sandbox:
        parser.error("--claims-file needs --sandbox")
    claims = loaded_claims_file(parser, args.claims_file)  # (#207) before Docker

    # The server path is a normal CLI argument, so it's relative to the CWD.
    # (Paths INSIDE the policy file are relative to the project root instead.)
    server_script = args.server.resolve()
    if not server_script.is_file():
        parser.error(f"server script not found: {server_script}")

    if args.sandbox:
        if not is_checkout():
            # (#51) Fixture mode mounts the project, which an installed wheel doesn't have.
            parser.error("fixture mode needs a repository checkout; use `sandglass scan`")
        if not args.policy:
            parser.error("--sandbox needs --policy (the report compares against it)")
        if not server_script.is_relative_to(PROJECT_ROOT):
            parser.error("--sandbox only mounts the project, so the server must be inside it")
        try:
            report = run_sandboxed(server_script, args.policy, args.server_arg, server_env, args.inputs,
                                   **depth_argument("deep" if args.deep else DEFAULT_DEPTH),
                                   **pdf_argument(args.pdf), **proposed_argument(proposed, args.inputs_file),
                                   **claims_argument(claims, args.claims_file))
        except sandbox.SandboxError as exc:
            # No sandbox -> nothing observed -> never "clean".
            say(f"Sandbox error: {exc}", file=sys.stderr)
            sys.exit(EXIT_CODES["INCOMPLETE"])
        sys.exit(EXIT_CODES[report["verdict"]])

    if args.policy:
        try:
            policy = load_policy(args.policy, server_script=server_script)
        except (PolicyError, OSError) as exc:
            # A broken or missing policy is a usage error (exit 2), not a traceback.
            parser.error(terminal(f"policy {args.policy}: {exc}"))
        print_policy(policy, enforced=False)
    run_host(server_script, args.inputs)


if __name__ == "__main__":
    main()
