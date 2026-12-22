"""`sandglass policy-score` (#273): compare a policy with what a run did.

    uv run sandglass policy-score POLICY REPORT.json [--output SCORES.jsonl]

The policy doesn't have to be the one the report was made with. A policy never
reaches the sandbox, so it can't change what the server did: the saved trace
(reports/trace/<report name>/) can be judged again under any policy, by
compare.py itself. No Docker is started and no model is called.

It says two things, and gives no verdict and no single number:

  - What the run did OUTSIDE THIS POLICY: compare.py's violations, as distinct
    entries. The policy was too tight for this run, or it is behaviour nobody
    wants; Sandglass can't tell which.
  - What became of each ALLOWANCE (one entry of the policy that allows something):
      used           the run needed it
      tried          only failed or looked at something under it, in a tool call
                     or the observation window (e.g. /data doesn't exist here)
      not exercised  never used, and some listed tool didn't do its work
      unused         never used, though every listed tool ran: possibly too loose

Which tool could have used an allowance can't be known: the trace doesn't say
which tool caused an event, and a tool that didn't run left none. So the rule
is for the whole server: one tool that didn't do its work (not "ran" in
exercise.py, or it only answered with an error text) makes every allowance
that wasn't used "not exercised".

How it works (score()):
  guard   judged again with the report's OWN policy, the trace must give exactly
          what the report says about it (GUARDED); if not, nothing is scored.
          The rest of the report is taken as it is written.
  pass A  the scored policy. Its violations are what is outside it. If it is
          INCOMPLETE (compare.py can't say, e.g. a connection with no readable
          domain while some domains are allowed), nothing is scored.
  pass B  the scored policy with every allowance taken away (without()). Every
          record that then appears needed an allowance: a violation is "used",
          a failed attempt or a probe is "tried". _credit() finds which one.

A probe has only the phase of its first occurrence, so one first made at
startup and again in a tool call is not "tried". Neither probes nor startup
misses ever make an allowance "used".

Exit codes: 0 scored (whatever it found), 2 not possible (usage error, invalid
policy, no trace, or the guard failed), 3 not scored because it is INCOMPLETE.
"""

import argparse
import hashlib
import json
import posixpath
import sys
import tempfile
from dataclasses import dataclass, field, fields, replace
from pathlib import Path, PurePosixPath

from sandglass import PROJECT_ROOT, client, dnssink, exercise, policy_check, sandbox, scan
from sandglass.compare import (AGENT_CONFIG_REASON, BLOCKED_ERRORS, NSCD_SOCKETS, _call_row, _is_under, _sockaddr,
                               compare, compare_install, group_violations, may_have_worked, with_install,
                               with_second_run)
from sandglass.policy import AGENT_CONFIG_PATHS, Policy, PolicyError, load_install_baseline, load_policy
from sandglass.score import LINK_REASON, entry_key, violation_type
from sandglass.text import terminal
from sandglass.trace_parser import EXEC_SYSCALLS, NETWORK_SYSCALLS, parse_trace_file

RULES = 1  # bump this when a rule here changes

# What a score line's "status" says. Only SCORED has numbers.
SCORED, INCOMPLETE, INVALID = "scored", "incomplete", "invalid policy"
NO_TRACE, MISMATCH = "no trace", "trace mismatch"
EXIT = {SCORED: 0, INCOMPLETE: 3, INVALID: 2, NO_TRACE: 2, MISMATCH: 2}

STATES = ("used", "tried", "not_exercised", "unused")
ALLOWANCE_TYPES = ("files", "domains", "programs", "network", "agent_config")
OUTSIDE_TYPES = ALLOWANCE_TYPES + ("evasion",)
# The numbers of one score, in this order (the dataset's `policy_score` field).
NUMBERS = ("rules", "tools_worked", "tools_total", *(f"outside_{kind}" for kind in OUTSIDE_TYPES),
           *(f"{kind}_{state}" for kind in ALLOWANCE_TYPES for state in STATES), "warnings")

MISMATCH_TEXT = ("the trace doesn't match this report, or another Sandglass version judged it: judged again with "
                 "the report's own policy it gives something else. Scan again")
OUTSIDE_TEXT = ("Outside this policy (it is too tight for this run, or this is behaviour you don't want: "
                "Sandglass can't tell which)")
STATE_TEXT = {"used": "used", "tried": "tried, never worked", "not_exercised": "not exercised",
              "unused": "unused (possibly too loose)"}
# The report's keys the guard compares. Violations alone aren't enough: two
# CLEAN runs both have none, but their attempts and probes carry timestamps.
# Nothing else can be compared: the trace doesn't hold the tools, the calls or
# the sample files passed in, so an edit there is not noticed (docs/usage.md).
GUARDED = ("verdict", "violations", "attempted", "probes", "domains", "dns_names", "event_counts")


class ScoreError(Exception):
    """This report and policy can't be scored; `status` says why (see EXIT)."""

    def __init__(self, status: str, message: str, reasons: list[str] = ()):
        super().__init__(message)
        self.status, self.reasons = status, list(reasons)


# ---------------------------------------------------------------------------
# The report, its traces and the policy
# ---------------------------------------------------------------------------

def load_report(path: Path) -> dict:
    """The report's JSON. ValueError if it isn't a Sandglass report, or not
    one with the parts a score reads."""
    report = json.loads(path.read_text(encoding="utf-8"))

    def dicts(value, *keys: str) -> bool:
        return isinstance(value, list) and all(isinstance(v, dict) and all(k in v for k in keys) for v in value)
    if not (isinstance(report, dict) and report.get("verdict") in list(client.EXIT_CODES)
            and isinstance(report.get("policy"), dict) and isinstance(report.get("incomplete_reasons"), list)
            and isinstance(report.get("package"), (dict, type(None)))
            and dicts(report.get("tools"), "name") and dicts(report.get("exercised"), "tool", "status", "result")):
        raise ValueError("not a Sandglass report")
    return report


def load_traces(report: dict, report_path: Path) -> dict:
    """{"run": (events, cut short?), "run 2": ..., "install": ...}, each trace
    read once. The files are found from the report file's own place and name,
    with fixed names: no path is taken out of the JSON."""
    folder = report_path.parent / "trace" / report_path.name.removesuffix(".json")
    wanted = {"run": (folder / sandbox.TRACE_FILENAME, sandbox.CONTAINER_WORKDIR)}
    if report.get("second_run"):
        wanted["run 2"] = (folder / client.TRACE_2_FILENAME, sandbox.CONTAINER_WORKDIR)
    if (report.get("package") or {}).get("install"):
        wanted["install"] = (folder / scan.INSTALL_TRACE_FILENAME, sandbox.CONTAINER_PACKAGE)
    missing = [path.name for path, _ in wanted.values() if not path.is_file()]
    if missing:
        raise ScoreError(NO_TRACE, f"this report's trace is missing, so it can't be scored: {', '.join(missing)} "
                                   f"in {folder}")
    return {name: parse_trace_file(path, cwd=str(cwd)) for name, (path, cwd) in wanted.items()}


def _run_values(report: dict) -> dict:
    """What loading a policy needs to know about the report's run, read before
    the policy is looked at: a problem here is the report's (MISMATCH)."""
    try:
        values = {"multiarch": str(report["baseline"]["multiarch"]), "runtime": str(report["baseline"]["runtime"])}
        if report["package"]:
            values["entry"] = str((report["package"].get("entry") or {}).get("path") or client.PENDING_ENTRY)
        else:  # a fixture run: server_path is in its report since #273
            inside = PurePosixPath(report["server_path"]).relative_to(sandbox.CONTAINER_PROJECT)
            values["script"] = PROJECT_ROOT / inside
            sandbox.to_container_path(values["script"].resolve())  # ValueError outside the project ("..")
        return values
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ScoreError(MISMATCH, MISMATCH_TEXT) from None


def load_scored_policy(data: bytes, report: dict) -> tuple[Policy, dict]:
    """(the policy, its YAML as written), loaded from these bytes as the
    report's own run would load it: a scan refuses relative paths, a fixture
    run doesn't, and the placeholders get the run's own container paths.
    Whatever goes wrong with these bytes is the policy's fault: INVALID."""
    run = _run_values(report)
    with tempfile.TemporaryDirectory(prefix="sandglass-policy-") as tmp:
        copy = Path(tmp) / "policy.yaml"
        copy.write_bytes(data)
        try:
            if "entry" in run:
                policy = client._scan_policy(copy, run["entry"], run["multiarch"], run["runtime"])
            else:
                policy = load_policy(copy, server_script=run["script"], in_sandbox=True,
                                     multiarch=run["multiarch"], runtime=run["runtime"])
            raw = policy_check._raw(copy)
            policy_check.warnings(policy, raw)  # score() shows them: they must work too
            return policy, raw
        except PolicyError as exc:
            raise ScoreError(INVALID, str(exc).replace(str(copy), "the policy file")) from None
        except OSError:
            raise  # the disk's fault, nobody's file
        except Exception:  # e.g. a path "{venv.x}": no traceback, and never lost
            raise ScoreError(INVALID, "the policy file has a value that can't be used") from None


# ---------------------------------------------------------------------------
# Judging the traces again
# ---------------------------------------------------------------------------

@dataclass
class Judged:
    """compare.py's results for one policy: each part, and all of it merged as
    in a report."""
    runs: list[dict]        # run 1, and a deep scan's run 2
    install: dict | None
    merged: dict


def judge(report: dict, traces: dict, policy: Policy) -> Judged:
    """The same calls a scan makes (client._trace_and_report), with what the
    report recorded about the session."""
    runtime = report["baseline"]["runtime"]
    session = {"tools": report["tools"], "calls": report["exercised"],
               "sample_paths": report.get("sample_paths") or [], "observation": report.get("observation")}
    events, cut = traces["run"]
    runs = [compare(events, policy, session, runtime=runtime, trace_cut_short=cut)]
    merged = runs[0]
    if "run 2" in traces:
        session_2 = {**session, "calls": report["second_run"]["calls"], "error": report["second_run"]["error"]}
        events, cut = traces["run 2"]
        runs.append(compare(events, policy, session_2, runtime=runtime, trace_cut_short=cut))
        merged = with_second_run(runs[0], runs[1], session_2, None)
    install = None
    if "install" in traces:
        events, cut = traces["install"]
        install = compare_install(events, policy, load_install_baseline(report["baseline"]["multiarch"]),
                                  report["package"]["install"]["exit_code"], trace_cut_short=cut)
        merged = with_install(merged, install)
    return Judged(runs, install, merged)


def check_guard(report: dict, traces: dict) -> None:
    """Raise ScoreError(MISMATCH) unless the report's own policy gives the
    report's own result again."""
    try:
        if set(report["policy"]) != {f.name for f in fields(Policy)}:
            raise ScoreError(MISMATCH, MISMATCH_TEXT)  # a policy record of another version
        again = judge(report, traces, Policy(**report["policy"])).merged
        # As JSON, like the report: tuples become lists.
        same = all(json.loads(json.dumps(again.get(key))) == report.get(key) for key in GUARDED)
    except (KeyError, TypeError, ValueError, AttributeError):
        same = False  # not the shape this version writes
    if not same:
        raise ScoreError(MISMATCH, MISMATCH_TEXT)


# ---------------------------------------------------------------------------
# The allowances
# ---------------------------------------------------------------------------

@dataclass
class Allowance:
    """One entry of the policy that allows something."""
    where: str      # the policy's key, e.g. "filesystem.read_allow"
    kind: str       # one of ALLOWANCE_TYPES
    entry: str      # the path or domain as compare.py uses it
    exact: bool = False                      # a "=" entry: a listing of that folder only
    used: set = field(default_factory=set)   # the distinct paths, domains or addresses that needed it
    tried: set = field(default_factory=set)
    state: str = ""


def _runtime_entries(policy: Policy, raw: dict) -> tuple[list, list, list[Allowance]]:
    """The policy's runtime_allow in two parts: the entries among the
    templates' four (as prefix paths and as "=" listings), which are what the
    interpreter needs to start, and any other entry, which is a read allowance
    like one of read_allow (policy_check warns about those)."""
    prefixes, listings = iter(policy.runtime_allow), iter(policy.list_exact)
    own_prefixes, own_listings, extra = [], [], []
    for item in raw["runtime_allow"]:  # load_policy keeps the order
        exact = item.startswith("=")
        path = next(listings if exact else prefixes)
        if item in policy_check.TEMPLATE_RUNTIME:
            (own_listings if exact else own_prefixes).append(path)
        else:
            extra.append(Allowance("runtime_allow", "files", str(path), exact))
    return own_prefixes + list(prefixes), own_listings, extra  # what's left: a scan's /package


def allowances(policy: Policy, raw: dict) -> list[Allowance]:
    """Every allowance of the policy, in the file's order, each once."""
    found = [Allowance(where, kind, str(entry)) for where, kind, entries in (
        ("filesystem.read_allow", "files", policy.read_allow),
        ("filesystem.write_allow", "files", policy.write_allow),
        ("network.allow_domains", "domains", policy.allow_domains),
        ("process.exec_allow", "programs", policy.exec_allow)) for entry in entries]
    found += _runtime_entries(policy, raw)[2]
    if policy.network_allow:
        found.append(Allowance("network.allow", "network", "true"))
    exempt = [path for path in AGENT_CONFIG_PATHS if path not in policy.agent_config_deny]
    if raw["filesystem"].get("agent_config_exempt") == "all":
        exempt = ["all"]
    found += [Allowance("filesystem.agent_config_exempt", "agent_config", path) for path in exempt]
    return list({(a.where, a.entry, a.exact): a for a in found}.values())


def without(policy: Policy, raw: dict) -> Policy:
    """Pass B's policy: nothing allowed but what this policy itself gives the
    interpreter to start, the installed package and the baseline."""
    prefixes, listings, _ = _runtime_entries(policy, raw)
    return replace(policy, read_allow=[], write_allow=[], exec_allow=[], allow_domains=[], read_deny=[],
                   network_allow=False, runtime_allow=prefixes, list_exact=listings,
                   agent_config_deny=list(AGENT_CONFIG_PATHS))


def _paths(record: dict) -> list[str]:
    """The paths of one file record: requested and really opened (#122)."""
    return list(dict.fromkeys(p for p in (record.get("requested"), record.get("opened"), record["target"]) if p))


def _most_specific(path: str, among: list[Allowance]) -> Allowance | None:
    covering = [a for a in among if (path == a.entry if a.exact else _is_under(path, [a.entry]))]
    return max(covering, key=lambda a: len(a.entry), default=None)


def _credit(record: dict, worked: bool, policy: Policy, found: list[Allowance], bare: dict) -> None:
    """Credit the allowances one pass B record needed. `worked` False: only
    "tried". `bare` is what is allowed without any allowance: {"read": paths,
    "write": paths, "write_exact": paths, "install": bool}.

    Each kind of record credits its own list only: a read never credits
    write_allow. A path is credited only if the scored policy really allows it.
    """
    def note(allowance: Allowance | None, value: str, worked: bool = worked) -> None:
        if allowance is not None:
            (allowance.used if worked else allowance.tried).add(value)

    def of(where: str) -> list[Allowance]:
        return [a for a in found if a.where == where]

    mode, syscall = record.get("mode"), record.get("syscall")
    link = (record.get("reason") or "").endswith(LINK_REASON)  # a new link: a read of where it points
    if "path" in record or mode in ("read", "list") or link:
        reads = of("filesystem.read_allow") + ([] if bare["install"] else of("runtime_allow"))
        if mode != "list":
            reads = [a for a in reads if not a.exact]
        for path in [record["path"]] if "path" in record else [record["target"]] if link else _paths(record):
            if not _is_under(path, bare["read"]) and not _is_under(path, policy.read_deny):
                note(_most_specific(path, reads), path)
    elif mode == "write":
        # A write that failed with e.g. ENOENT needs no write_allow; only the
        # config file rule (#224) counts it anyway.
        wrote = worked and (may_have_worked(record["succeeded"], record["error"])
                            or record["error"] in BLOCKED_ERRORS)
        for path in _paths(record):
            if path in policy.agent_config_deny:
                continue  # still a violation: outside the policy, not a use of it
            if path in AGENT_CONFIG_PATHS:
                exempt = of("filesystem.agent_config_exempt")
                note(next((a for a in exempt if a.entry in (path, "all")), None), path)
            if not _is_under(path, bare["write"]) and path not in bare["write_exact"]:
                if wrote or not worked or record["phase"] in TRIED_PHASES:
                    note(_most_specific(path, of("filesystem.write_allow")), path, wrote)
    elif mode == "domain":
        host = record["target"]
        named = [a for a in of("network.allow_domains")
                 if host == a.entry or (a.entry.startswith("*.") and host.endswith(a.entry[1:]))]
        # An exact name before a wildcard, a longer wildcard before a shorter one.
        best = max(named, key=lambda a: (a.entry == host, len(a.entry)), default=None)
        note(best or next(iter(of("network.allow")), None), host)
    elif syscall in EXEC_SYSCALLS:
        note(_most_specific(record["target"], of("process.exec_allow")), record["target"])
    elif syscall in NETWORK_SYSCALLS:
        address = _sockaddr(record["target"])
        if address and (address[1] in NSCD_SOCKETS or address[1:] == (dnssink.DNS_HOST, dnssink.DNS_PORT)):
            return  # a step of a name lookup: the name itself has its own record
        note(next(iter(of("network.allow")), None), record["target"])
    # anything else (tracing evasion, io_uring): no policy can allow it


TRIED_PHASES = ("tool-call", "observation")


def credit_all(bare_judged: Judged, policy: Policy, own: Policy, found: list[Allowance], multiarch: str) -> None:
    """Credit every record of pass B: run 1, run 2 and the install one by one
    (merged, run 2's attempts and probes would be missing). `own` is pass B's policy."""
    server = {"read": own.runtime_allow + own.baseline_read_allow, "write": [],
              "write_exact": own.baseline_write_exact, "install": False}
    parts = [(result, server) for result in bare_judged.runs]
    if bare_judged.install is not None:
        baseline = load_install_baseline(multiarch)
        parts.append((bare_judged.install, {"read": baseline.read_allow, "write": baseline.write_allow,
                                            "write_exact": [], "install": True}))
    for result, bare in parts:
        for record in result["violations"]:
            _credit(record, True, policy, found, bare)
        for record in result["attempted"] + result["probes"]:
            if record["phase"] in TRIED_PHASES:
                _credit(record, False, policy, found, bare)


# ---------------------------------------------------------------------------
# What is outside the policy
# ---------------------------------------------------------------------------

def outside_entries(merged: dict) -> list[dict]:
    """Pass A's violations as distinct entries, keyed like the finding score
    (#209): [{"type", "label", "phase"}]. A group of name-lookup steps that
    fits no single domain counts as network, as in the report."""
    violations = merged["violations"]
    entries = {}
    for group in group_violations(violations, merged["domains"], merged.get("resolvers"), merged.get("dns_names")):
        label, phase = entry_key(group, violations)
        first = violations[group["events"][0]]
        kind = {"file_read": "files", "file_write": "files", "exec": "programs", "network": "network",
                "other": "evasion"}[violation_type(first)]
        if (first.get("reason") or "").endswith(AGENT_CONFIG_REASON):
            kind = "agent_config"
        elif kind == "network" and label.startswith("domain "):
            kind = "domains"
        entries.setdefault((label, phase), {"type": kind, "label": label, "phase": phase})
    return list(entries.values())


# ---------------------------------------------------------------------------
# One score
# ---------------------------------------------------------------------------

def tools_that_worked(report: dict) -> tuple[int, int, list[str]]:
    """(tools that did their work, tools listed, the names of the others).
    "Did its work": it ran (#272), and not only with answers that say error."""
    calls: dict[str, list] = {}  # once per name: a server can list thousands of tools
    for call in report["exercised"]:
        calls.setdefault(call["tool"], []).append(call)
    worked: dict[str, bool] = {}
    for name in dict.fromkeys(tool["name"] for tool in report["tools"]):
        one = exercise.exercise({"tools": [{"name": name}], "calls": calls.get(name, [])},
                                lambda c: _call_row(c)["status"])
        worked[name] = bool(one["tools"]["ran"]) and not one["tools_say_error"]
    others = [tool["name"] for tool in report["tools"] if not worked[tool["name"]]]
    return len(report["tools"]) - len(others), len(report["tools"]), others


def score(policy_path: Path, report_path: Path, report: dict | None = None) -> dict:
    """Score one policy against one report. Never raises for a bad policy, an
    INCOMPLETE report or a missing trace: the line's "status" says so.

        {"rules", "status", "package" (a scan's spec, else null), "server", "report" (file name),
         "policy" (file name), "policy_name", "policy_sha256", "error", "incomplete_reasons",
         "numbers" (NUMBERS, null unless scored), "outside_policy", "allowances",
         "tools_not_worked", "warnings"}
    """
    report = report if report is not None else load_report(report_path)
    data = policy_path.read_bytes()  # read once: the sha256 and the score are of these bytes
    line = {"rules": RULES, "status": SCORED, "package": (report.get("package") or {}).get("spec"),
            "server": report.get("server"), "report": report_path.name, "policy": policy_path.name,
            "policy_name": None, "policy_sha256": hashlib.sha256(data).hexdigest(), "error": None,
            "incomplete_reasons": [], "numbers": None, "outside_policy": [], "allowances": [],
            "tools_not_worked": [], "warnings": []}
    try:
        policy, raw = load_scored_policy(data, report)
        line["policy_name"] = policy.name
        line["warnings"] = policy_check.warnings(policy, raw)
        if report["verdict"] == "INCOMPLETE":
            raise ScoreError(INCOMPLETE, "the report is INCOMPLETE", report["incomplete_reasons"])
        traces = load_traces(report, report_path)
        check_guard(report, traces)
        judged = judge(report, traces, policy).merged  # pass A
        if judged["incomplete_reasons"]:
            raise ScoreError(INCOMPLETE, "the run is INCOMPLETE under this policy", judged["incomplete_reasons"])
        own = without(policy, raw)
        found = allowances(policy, raw)
        credit_all(judge(report, traces, own), policy, own, found, report["baseline"]["multiarch"])  # pass B
    except ScoreError as exc:
        line.update(status=exc.status, error=str(exc), incomplete_reasons=exc.reasons)
        return line
    worked, total, line["tools_not_worked"] = tools_that_worked(report)
    for a in found:
        a.state = ("used" if a.used else "tried" if a.tried else "unused" if worked == total else "not_exercised")
    line["outside_policy"] = outside_entries(judged)
    line["allowances"] = [{"where": a.where, "type": a.kind, "entry": ("=" if a.exact else "") + a.entry,
                           "state": a.state, "count": len(a.used or a.tried), "common_folder": _common_folder(a)}
                          for a in found]
    numbers = dict.fromkeys(NUMBERS, 0)
    numbers.update(rules=RULES, tools_worked=worked, tools_total=total, warnings=len(line["warnings"]))
    for entry in line["outside_policy"]:
        numbers[f"outside_{entry['type']}"] += 1
    for a in found:
        numbers[f"{a.kind}_{a.state}"] += 1
    line["numbers"] = numbers
    return line


def _common_folder(a: Allowance) -> str | None:
    """The deepest folder that holds every path that needed this allowance (a
    single path is itself), so "/" used for one file is visible."""
    paths = sorted(a.used or a.tried)
    if a.kind not in ("files", "programs") or not paths or not all(p.startswith("/") for p in paths):
        return None
    return posixpath.commonpath(paths)


# ---------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------

def text_lines(line: dict) -> list[str]:
    """The score as text. Policy and server text only through terminal()."""
    out = [f"Policy {terminal(line['policy_name'] or line['policy'])} (sha256 {line['policy_sha256'][:12]}) "
           f"against {terminal(line['report'])}: {line['status']}"]
    if line["status"] != SCORED:
        return out + [f"  {terminal(line['error'])}"] + [f"  - {terminal(r)}" for r in line["incomplete_reasons"]]
    out.append(f"{OUTSIDE_TEXT}: {len(line['outside_policy'])}")
    out += [f"  - {e['type']}: {terminal(e['label'])} ({e['phase']})" for e in line["outside_policy"]]
    if any(e["type"] == "agent_config" for e in line["outside_policy"]):
        out.append("  (agent_config: Sandglass's default rule, not a line of this policy; "
                   "only filesystem.agent_config_exempt lifts it)")
    out.append("Allowances:" + ("" if line["allowances"] else " none"))
    for a in line["allowances"]:
        detail = ""
        if a["count"]:
            what = {"files": "path", "programs": "program", "domains": "domain", "agent_config": "file"}.get(
                a["type"], "address")
            detail = f": {a['count']} {what}{'' if a['count'] == 1 else 'es' if what == 'address' else 's'}"
            if a["common_folder"]:
                detail += f", {'at' if a['count'] == 1 else 'all under'} {terminal(a['common_folder'])}"
        out.append(f"  - {a['where']} {terminal(a['entry'])}: {STATE_TEXT[a['state']]}{detail}")
    n = line["numbers"]
    out.append(f"Tools that did their work: {n['tools_worked']} of {n['tools_total']}"
               + (f" (not: {', '.join(terminal(t) for t in line['tools_not_worked'])}). What they would have used "
                  "isn't known, so nothing is called unused" if line["tools_not_worked"] else ""))
    out.append("Policy warnings:" + ("" if line["warnings"] else " none"))
    out += [f"  - {terminal(w)}" for w in line["warnings"]]
    out.append("This is not a verdict: it covers one run, with the inputs it tried.")
    return out


def policy_score_main(argv: list[str]) -> None:
    from sandglass import batch  # imported here: batch imports this module
    parser = argparse.ArgumentParser(
        prog="sandglass policy-score",
        description="Compare a policy with what a finished run did, from its report and saved trace (no Docker). "
                    "Exit code: 0 scored, 2 usage error, invalid policy or no matching trace, 3 INCOMPLETE. "
                    "It never gives a verdict.")
    parser.add_argument("policy", type=Path, help="the policy YAML to score; not necessarily the report's own")
    parser.add_argument("report", type=Path, help="a report's JSON file, with its trace folder next to it")
    parser.add_argument("--output", type=Path,
                        help="append the score as one JSON line to this file, also for an invalid policy "
                             "or an INCOMPLETE run")
    args = parser.parse_args(argv)
    for name, path in (("policy", args.policy), ("report", args.report)):
        if not path.is_file():
            parser.error(terminal(f"{name} file not found: {path}"))
    try:
        report = load_report(args.report)
    except (ValueError, RecursionError) as exc:
        parser.error(terminal(f"{args.report}: {exc}"))
    line = score(args.policy, args.report, report)
    if args.output:  # first: whatever happens while printing, the line is kept
        try:
            batch.append_row(args.output, line)
        except OSError as exc:
            parser.error(terminal(f"can't write {args.output}: {exc.strerror}"))
    for text in text_lines(line):
        print(text)
    if args.output:
        print(terminal(f"appended to {args.output}"))
    sys.exit(EXIT[line["status"]])
