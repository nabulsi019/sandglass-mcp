"""The MCP half of scripts/acceptance.sh (#195): talk to the INSTALLED
`sandglass serve` over stdio, as an agent would.

    <venv>/bin/python -I acceptance_mcp.py doctor <sandglass> <registry-dir> <version>
    <venv>/bin/python -I acceptance_mcp.py scan   <sandglass> <registry-dir> <spec> <policy> <cli-exit-code>
    <venv>/bin/python -I acceptance_mcp.py validate <sandglass> <registry-dir> <policy>

`<sandglass>` is the wheel's `sandglass` command; `sandglass serve` starts in
the current folder (acceptance.sh's empty work folder), so its reports land
there. Only the `mcp` SDK is imported (installed with the wheel), never the
checkout's code.

doctor: Docker running, the image present, the version equal to the wheel's,
and `checkout: false` (proves the wheel is what runs).
scan: start_scan, poll scan_status until done, scan_result; the verdict and
exit code must equal what `sandglass scan` gave for the same spec and policy.
validate (#255): validate_policy on a released template: valid, a sha256,
and no warnings.
Prints what it got; exits 1 with the reasons if anything differs.
"""

import asyncio
import os
import re
import sys
import time

POLL_SECONDS = 2
SCAN_TIMEOUT_SECONDS = 900  # as check_fixtures.py's check_serve
EXIT_CODES = {"CLEAN": 0, "VIOLATIONS": 1, "INCOMPLETE": 3}  # docs/usage.md#exit-codes


def doctor_failures(doctor: dict, version: str) -> list[str]:
    """What's wrong with doctor's answer, if anything."""
    failures = []
    if doctor.get("docker_running") is not True:
        failures.append("doctor: Docker is not running")
    if doctor.get("image_present") is not True:
        failures.append(f"doctor: no image {doctor.get('image')}")
    if doctor.get("version") != version:
        failures.append(f"doctor: version {doctor.get('version')!r}, expected {version!r}")
    if doctor.get("checkout") is not False:
        failures.append("doctor: checkout is not false, so the wheel is not what runs")
    return failures


def validate_failures(checked: dict) -> list[str]:
    """(#255) What's wrong with validate_policy's answer for a released
    template, if anything: it must be valid, with a sha256 and no warnings."""
    failures = []
    if checked.get("valid") is not True:
        failures.append(f"validate_policy: not valid: {checked.get('errors')}")
    if not re.fullmatch(r"[0-9a-f]{64}", str(checked.get("sha256"))):
        failures.append(f"validate_policy: no sha256, got {checked.get('sha256')!r}")
    if checked.get("warnings"):
        failures.append(f"validate_policy: warnings for a template: {checked.get('warnings')}")
    return failures


async def run_scan(call, spec: str, policy: str, cli_exit: int) -> list[str]:
    """start_scan, scan_status until done or failed, scan_result, through
    `call(tool, arguments) -> CallToolResult`. Compared with the CLI's exit code.
    The policy goes through validate_policy first (#220), and start_scan gets
    the sha256 it returned, as the /sandglass-scan skill does."""
    validated = (await call("validate_policy", {"policy": policy})).structured_content
    if not validated.get("valid"):
        return [f"validate_policy refused {policy}: {validated.get('errors')}"]
    started = await call("start_scan", {"spec": spec, "policy": policy,
                                        "policy_sha256": validated["sha256"]})
    if started.is_error:
        return [f"start_scan failed: {started.content}"]
    scan_id = started.structured_content["scan_id"]
    status, end = {}, time.monotonic() + SCAN_TIMEOUT_SECONDS
    while time.monotonic() < end:
        status = (await call("scan_status", {"scan_id": scan_id})).structured_content
        if status["state"] in ("done", "failed"):
            break
        await asyncio.sleep(POLL_SECONDS)
    print(f"scan_status: {status}")
    if status.get("state") != "done":
        return [f"the scan through sandglass serve is {status.get('state')!r}, not done"]
    result = await call("scan_result", {"scan_id": scan_id})
    if result.is_error:
        return [f"scan_result failed: {result.content}"]
    r = result.structured_content
    print(f"sandglass serve {spec}: {r['verdict']}, exit code {r['exit_code']}, report {r['reports']['json']}")
    failures = []
    if r["exit_code"] != cli_exit:
        failures.append(f"through MCP: exit code {r['exit_code']}, the CLI gave {cli_exit}")
    if EXIT_CODES.get(r["verdict"]) != cli_exit:
        failures.append(f"through MCP: verdict {r['verdict']}, the CLI's exit code {cli_exit} is another verdict")
    return failures


async def session(sandglass: str, registry: str, command: str, args: list[str]) -> list[str]:
    from mcp import Client, StdioServerParameters  # the SDK the wheel installed

    params = StdioServerParameters(command=sandglass, args=["serve", "--registry-dir", registry],
                                   cwd=os.getcwd(), env=dict(os.environ))
    async with Client(params) as c:
        if command == "doctor":
            doctor = (await c.call_tool("doctor")).structured_content
            print(f"doctor: {doctor}")
            return doctor_failures(doctor, args[0])
        if command == "validate":
            checked = (await c.call_tool("validate_policy", {"policy": args[0]})).structured_content
            print(f"validate_policy: {checked}")
            return validate_failures(checked)
        spec, policy, cli_exit = args
        return await run_scan(c.call_tool, spec, policy, int(cli_exit))


def main(argv: list[str]) -> int:
    if not ((len(argv) == 4 and argv[0] in ("doctor", "validate")) or (len(argv) == 6 and argv[0] == "scan")):
        print("\n".join(__doc__.strip().splitlines()[3:6]), file=sys.stderr)
        return 2
    command, sandglass, registry, *args = argv
    failures = asyncio.run(session(sandglass, registry, command, args))
    for failure in failures:
        print(f"FAIL: {failure}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
