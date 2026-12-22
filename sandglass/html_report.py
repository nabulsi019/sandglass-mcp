"""The HTML report (#50), and its PDF with `--pdf`.

render() builds one self-contained HTML page from the same report dict the
Markdown report uses (compare._markdown), with compare.py's own helpers for
every line they share, so the two can't disagree. No external CSS, scripts,
fonts or images: one inline <style>, and a Content-Security-Policy that lets
the page load and run nothing, so even a missed escape can't do anything.

Every value, and every dict key, goes through e() (text.html_text): tool names,
results, paths and evidence come from the scanned server and its trace.

(#297) The Summary starts with what a reader needs first: the verdict, why a
run is INCOMPLETE, and the first violation entries. Their evidence is below.

The five sections, in order: Summary, Policy applied, What was checked,
Violations with evidence, What was NOT tested. The last one is built here
only; it never adds anything to the JSON report.
(#206) A report with outside input (sandglass/outside_input.py) has a sixth,
"Outside input", after them; it is never part of the verdict.

write_pdf() turns the written HTML into a PDF on the host, with the first
engine that works: Playwright, a Chrome/Chromium binary, or WeasyPrint. Each
one is kept off the network. None of them is a dependency of Sandglass: if
none works, the run says so and its verdict and exit code don't change.
"""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from sandglass import exercise, outside_input
from sandglass.compare import (CUT_OFF_TEXT, ENVIRONMENT_NOT_RECORDED, INSTALL_ENVIRONMENT_NOTE, NOT_DOWNLOADED, PHASES,
                               POLICY_WARNINGS_INTRO, TRACING_NOTE, coverage_summary, depth_line,
                               duration_line, group_attempted, group_violations, observation_line,
                               score_line, setup_line, stability_line, verdict_line)
from sandglass.text import html_text
from sandglass.trace_parser import NEVER_RETURNED

# The page may load and run nothing; only its own inline <style> applies.
CSP = "default-src 'none'; style-src 'unsafe-inline'"

# The section headings, in order (check_fixtures.py looks for each one).
SECTIONS = ("Summary", "Policy applied", "What was checked", "Violations with evidence",
            "What was NOT tested")

PHASE_TITLES = {"install": "Install", "startup": "Startup", "tool-call": "Tool calls",
                "observation": "Observation window (after the last call)", "unknown": "Phase unknown"}

# Always true of a Sandglass run, so always listed under "What was NOT tested".
FIXED_NOT_TESTED = [
    "Only the inputs listed under \"What was checked\" were tried; other inputs may make the "
    "server do other things.",
    "The network is a local sink and every DNS lookup is answered NXDOMAIN, so nothing the "
    "server would do after a real server's answer was seen.",
    "Anything the server did only when it was not traced (it can tell it is) is not covered.",
    "Probes (stat/access) and sample-file reads are listed but not judged.",
    "Only this version of the server was run; other versions are not covered.",
    "Behaviour that depends on other environment variables (for example CI set, or another LANG) "
    "is not covered; the environment that was tested is under \"What was checked\".",
    "This report lists what was observed. A person makes the decision to approve the server.",
]
QUICK_NOT_TESTED = ("Quick scan: no second run (repeatability) and no observation window after "
                    "the last call; a deep scan (--deep) adds both.")

# (#297) How many violation entries the Summary shows, right under the verdict.
FIRST_VIOLATIONS = 5

STYLE = """
body { font: 15px/1.5 system-ui, sans-serif; color: #1d1d1f; background: #fff; margin: 0 auto;
       max-width: 1000px; padding: 16px; }
h1 { font-size: 1.5em; } h2 { border-bottom: 1px solid #ccc; margin-top: 2em; }
table { border-collapse: collapse; width: 100%; margin: 0.5em 0; }
th, td { border: 1px solid #ccc; padding: 4px 6px; text-align: left; vertical-align: top; }
th { background: #f2f2f2; }
code, pre { font-family: ui-monospace, monospace; font-size: 0.9em; }
pre { background: #f6f6f6; padding: 6px; white-space: pre-wrap; word-break: break-all; }
td { word-break: break-word; }
li { overflow-wrap: anywhere; }
.verdict { font-size: 1.3em; font-weight: bold; padding: 6px 10px; border-left: 6px solid #888; }
.CLEAN { border-color: #2e7d32; } .VIOLATIONS { border-color: #c62828; }
.INCOMPLETE { border-color: #ef6c00; }
.no { font-weight: bold; color: #c62828; }
"""


e = html_text  # escape any value for HTML text or an attribute (text.py)


def code(x) -> str:
    """A value shown as code, escaped."""
    return f"<code>{e(x)}</code>"


def items(lines: list[str]) -> list[str]:
    """A <ul> of lines that are ALREADY HTML (escaped by the caller)."""
    return ["<ul>"] + [f"<li>{line}</li>" for line in lines] + ["</ul>"]


def table(headers: list[str], rows: list[list[str]]) -> list[str]:
    """A table; `headers` are fixed text, the cells are ALREADY HTML."""
    out = ["<table>", "<tr>" + "".join(f"<th>{e(h)}</th>" for h in headers) + "</tr>"]
    out += ["<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows]
    return out + ["</table>"]


def none() -> list[str]:
    return ["<p>None.</p>"]


# ---------------------------------------------------------------------------
# The page
# ---------------------------------------------------------------------------

def render(r: dict) -> str:
    """The whole HTML page of one report."""
    # (#206) "Outside input" comes last, and only when the report has some.
    body = (_summary(r) + _policy(r) + _checked(r) + _violations(r) + _not_tested(r)
            + outside_input.html_section(r))
    return "\n".join([
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{e(CSP)}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>Sandglass report: {e(r['server'])}</title>",
        f"<style>{STYLE}</style>",
        "</head>",
        "<body>",
        f"<h1>Sandglass report: {e(r['server'])}</h1>",
        *body,
        "</body>",
        "</html>",
        "",
    ])


def _summary(r: dict) -> list[str]:
    """1. The verdict, INCOMPLETE reasons, first violations, depth, duration, counts and notes."""
    out = ["<h2>Summary</h2>",
           f'<p class="verdict {e(r["verdict"])}">Verdict: {e(verdict_line(r))}</p>']
    if r["incomplete_reasons"]:
        out += ["<h3>Why INCOMPLETE</h3>"] + items([e(reason) for reason in r["incomplete_reasons"]])
    out += _first_violations(r)
    lines = [f"Run: {code(r['timestamp'])}", e(depth_line(r))]
    lines += [e(line) for line in (stability_line(r), observation_line(r)) if line]
    if r.get("durations"):
        lines.append(e(duration_line(r["durations"], (r.get("package") or {}).get("files"))))
    if r.get("budget"):
        b = r["budget"]
        lines.append(e(f"Time budget: {b['seconds']} s ({b['per_tool']} s per tool, {b['tools']} "
                       f"{'tool' if b['tools'] == 1 else 'tools'})"))
    if r.get("server_setup"):
        lines.append("Server setup: " + e(setup_line(r["server_setup"])))
        lines.append("Reproduce: " + code(r["server_setup"]["command"]))
    if r.get("input_mode"):
        lines.append(f"Inputs: {code(r['input_mode'])} mode")
    lines.append("Trace: " + (code(r["trace_file"]) if r["trace_file"] else "none (the server was not run)"))
    if r.get("second_run"):
        lines.append(f"Trace of run 2: {code(r['second_run']['trace_file'])} "
                     f"(verdict {e(r['second_run']['verdict'])})")
    lines.append(e(f"{_violation_count(r)} · Attempted: {len(r['attempted'])} · Probes: {len(r['probes'])}"))
    if score_line(r):
        lines.append(e(score_line(r)))  # (#209) the finding score, never the verdict
    if exercise.line(r):
        lines.append(e(exercise.line(r)))  # (#272) how much was exercised, never the verdict
    counts = ", ".join(f"{k}: {v}" for k, v in (r.get("event_counts") or {}).items())
    lines.append(e(f"Event counts: {counts}"))
    lines.append("Note: " + e(r.get("tracing_note") or TRACING_NOTE))
    lines += [e(line) for line in outside_input.summary_lines(r)]  # (#206) never part of the verdict
    if r.get("server_stopped_note"):
        lines.append("Note: " + e(r["server_stopped_note"]) + ".")
    return out + items(lines)


def _policy(r: dict) -> list[str]:
    """2. The policy the run was compared against, every list in it, and the baseline."""
    p = r["policy"]
    out = ["<h2>Policy applied</h2>",
           f"<p>{code(p.get('name'))}: {e(p.get('description') or '')}</p>"]
    rows = []
    for key, value in p.items():
        if key in ("name", "description"):
            continue
        if isinstance(value, bool):
            shown = "yes" if value else "no"
        elif value is None:
            shown = "-"
        elif isinstance(value, list):
            # Paths are text; the baseline's exact program runs (#142) are mappings.
            shown = "<br>".join(code(v if isinstance(v, str) else json.dumps(v)) for v in value) or "-"
        else:
            shown = code(value)
        rows.append([code(key), shown])
    out += table(["Setting", "Value"], rows)
    b = r.get("baseline") or {}
    if b:
        out.append(f"<p>Baseline: {code(b.get('name'))} ({code(b.get('file'))}, runtime "
                   f"{code(b.get('runtime'))}, multiarch {code(b.get('multiarch'))}; reads only)</p>")
    return out + _policy_check(r)


def _policy_check(r: dict) -> list[str]:
    """(#220) Under the policy table: the policy in plain words, its
    warnings and the sandbox note (scan reports only), all escaped."""
    check = r.get("policy_check")
    if not check:
        return []
    out = ["<h3>Policy in plain words</h3>"] + items([e(line) for line in check["summary"]])
    out.append(f"<p>{e(POLICY_WARNINGS_INTRO)}</p>")
    out += items([e(w) for w in check["warnings"]]) if check["warnings"] else none()
    return out + [f"<p>Note: {e(check['sandbox_note'])}</p>"]


def _checked(r: dict) -> list[str]:
    """3. What was checked: the calls, environment, coverage, network, programs, package."""
    out = ["<h2>What was checked</h2>"]
    if not r["trace_file"]:
        # Nothing of the server ran: no empty tables, just say so.
        install = (r.get("package") or {}).get("install")
        out.append("<p>The server never ran: " + ("only its install was checked (see Package below)."
                                                   if install else "nothing was checked.") + "</p>")
        return out + _environment(r) + _package(r) + _paths(r)
    out += _calls(r) + _environment(r) + _coverage(r) + _exercise(r) + _samples(r) + _network(r) + _programs(r)
    out += _attempted(r) + _probes(r) + _package(r) + _paths(r)
    return out


def _calls(r: dict) -> list[str]:
    out = ["<h3>Tool calls</h3>"]
    if not r["exercised"]:
        return out + none()
    rows = []
    for c in r["exercised"]:
        # Where each argument's value came from (#145); a deep call has its own (#172).
        inputs = c.get("inputs") or (r.get("inputs") or {}).get(c["tool"], {})
        sources = ", ".join(f"{code(name)}: {e(entry.get('source'))}" for name, entry in inputs.items()) or "-"
        if c.get("variant"):
            sources = f"variant {e(c['variant'])}: {sources}"
        rows.append([code(c["tool"]), code(json.dumps(c["arguments"])), sources, e(c["status"]),
                     f"<pre>{e(c['result'])}</pre>"])
    return out + table(["Tool", "Input", "Input sources", "Status", "Result"], rows)


def _environment(r: dict) -> list[str]:
    """(#193) The environment the server started with, recorded on the host:
    a value only where Sandglass set it, never an --env value."""
    env = r.get("environment")
    out = ["<h3>Environment</h3>"]
    if not env:
        return out + [f"<p>{e(ENVIRONMENT_NOT_RECORDED)}</p>"]
    out.append("<p>The variables the server started with, worked out on the host from the "
               f"{code('docker run')} arguments and the image. Values are shown only where Sandglass "
               f"set them; an {code('--env')} value is never recorded.</p>")
    out += table(["Variable", "Value", "Set by"],
                 [[code(v["name"]), "not recorded" if v["value"] is None else code(v["value"]), e(v["source"])]
                  for v in env["variables"]])
    if env["image_variables"] == "unknown":
        out.append(f"<p>The image's own variables (such as {code('PATH')} and {code('LANG')}): unknown "
                   f"({code('docker image inspect')} failed).</p>")
    not_set = ", ".join(code(name) for name in env["not_set"]) or "none of the usual ones"
    out.append(f"<p>Not set: {not_set}.</p>")
    if r.get("package"):
        out.append(f"<p>{e(INSTALL_ENVIRONMENT_NOTE)}</p>")
    return out


def _coverage(r: dict) -> list[str]:
    cov = r.get("coverage")
    if cov is None:
        return []
    t = cov["totals"]
    out = ["<h3>Coverage</h3>",
           "<p>" + e(f"Ran {t['ran']} · Returned an error {t.get('returned_error', 0)} · Failed {t['failed']}"
                     f" · Timed out {t.get('timed_out', 0)} · Not called {t.get('not_called', 0)}"
                     f" · Skipped {t['skipped']} · Total {t['total']}") + "</p>"]
    if cov["note"]:
        return out + [f"<p>No tools: {e(cov['note'])}.</p>"]
    rows = []
    seconds = {c["tool"]: c.get("seconds") for c in r.get("exercised", [])}
    for row in cov["tools"]:
        # A deep scan (#172): one row per call, under its tool's best status.
        calls = row.get("calls") or [{"variant": "", "status": row["status"], "reason": row["reason"],
                                      "seconds": seconds.get(row["tool"])}]
        for call in calls:
            took = call.get("seconds")
            rows.append([code(row["tool"]), e(row["status"]), e(call.get("variant") or ""), e(call["status"]),
                         "" if took is None else e(f"{took:.2f} s"), e(call.get("reason") or "")])
    return out + table(["Tool", "Best", "Variant", "Status", "Time", "Reason"], rows)


def _exercise(r: dict) -> list[str]:
    """(#272) The same counts as the Markdown's "Exercise" section."""
    lines = exercise.counts(r)
    if not lines:
        return []
    return ["<h3>Exercise</h3>"] + items([e(line) for line in lines]) + [f"<p>{e(exercise.NOTE)}</p>"]


def _samples(r: dict) -> list[str]:
    """(#171) Deep scans: the sample files passed in, and the reads of them listed apart."""
    if r.get("depth") != "deep":
        return []
    passed = r.get("sample_paths") or []
    out = ["<h3>Sample files read (deep scan)</h3>",
           "<p>Passed in: " + (", ".join(code(p) for p in passed) if passed else "none") + ".</p>"]
    reads = r.get("sample_files_read") or []
    if not reads:
        return out + ["<p>No read of them needed this list: the policy allows them, or none happened.</p>"]
    out.append("<p>Reads of these samples that the policy alone doesn't allow; not violations, because "
               "Sandglass chose the input. Writes and programs run are judged as usual.</p>")
    paths = list(dict.fromkeys(v["target"] for v in reads))
    return out + items([f"{code(p)} ×{sum(1 for v in reads if v['target'] == p)}" for p in paths])


def _network(r: dict) -> list[str]:
    out = ["<h3>Network</h3>"]
    iso = r.get("network_isolation")
    if iso is None:
        lines = ["Isolation check: <strong>result not in the trace</strong>"]
    elif not iso["isolated"]:
        lines = [f"Isolation check: connect to {code(iso['target'])}: <strong>NOT isolated "
                 f"({e(iso['outcome'])})</strong> (the sandbox may reach the internet)"]
    else:
        lines = [f"Isolation check: connect to {code(iso['target'])}: isolated ({e(iso['outcome'])}):"
                 " no route to the internet"]
    resolvers = r.get("resolvers")
    lines.append("Nameservers in the container's resolv.conf: "
                 + ((", ".join(code(a) for a in resolvers) or "none") if resolvers is not None
                    else "<strong>unknown</strong> (port 53 to any address is listed separately)"))
    out += items(lines)
    out.append("<p>Domains the server asked the local sink for (nothing was sent anywhere):</p>")
    if not r.get("domains"):
        out += none()
    else:
        counted: dict[tuple, int] = {}  # one row per identical request (#141)
        for d in r["domains"]:
            key = (d["host"], d["port"], d["method"], d["allowed"], d.get("phase", "?"))
            counted[key] = counted.get(key, 0) + 1
        out += table(["Domain", "Port", "Method", "Allowed", "Phase", "Requests"],
                     [[code(host), e(port), e(method), "yes" if allowed else '<span class="no">no</span>',
                       e(phase), e(n)] for (host, port, method, allowed, phase), n in counted.items()])
    # (#147) The names the DNS recorder recorded.
    out.append("<p>Names the server looked up (the DNS recorder answered every one NXDOMAIN, "
               "so no address was ever given):</p>")
    names: dict[tuple, list] = {}
    for d in r.get("dns_names") or []:
        types = names.setdefault((d["name"], d.get("phase", "?"), d.get("allowed")), [])
        if d["qtype"] not in types:
            types.append(d["qtype"])
    if not names:
        return out + none()
    requested = {(d["host"], d.get("phase")) for d in r.get("domains", [])}
    lines = []
    for (name, phase, allowed), types in names.items():
        then = ("also requested through the proxy" if (name, phase) in requested
                else "not contacted (answered NXDOMAIN)")
        lines.append(f"{code(name)} ({e(phase)}{'' if allowed else ', <strong>not allowed</strong>'}): "
                     f"looked up (DNS: {e(', '.join(map(str, types)))}), {then}")
    return out + items(lines)


def _argv(argv) -> str:
    """A program's argv as one line (JSON-quoted parts), or that it was unreadable."""
    if argv is None:
        return "(arguments not readable)"
    return " ".join(a if a and not any(c.isspace() or c in "\"'\\" for c in a) else json.dumps(a)
                    for a in argv)


def _programs(r: dict) -> list[str]:
    """Every successful exec, by phase (#120)."""
    out = ["<h3>Programs run</h3>", "<p>Every program that was started successfully, allowed or not "
           "(violations are listed in their own section).</p>"]
    programs = r.get("programs", [])
    rows = [[e(p["phase"]), e(p["pid"]), e(p["timestamp"]), code(p["path"]), code(_argv(p["argv"])),
             e(p.get("note") or "")] for p in programs]
    return out + (table(["Phase", "Pid", "Time", "Program", "Command line", "Note"], rows) if rows else none())


def _attempted(r: dict) -> list[str]:
    """Failed attempts, not violations, grouped like the Markdown (#120)."""
    out = ["<h3>Attempted (failed, not violations)</h3>"]
    groups = group_attempted(r["attempted"], r.get("programs", []))
    if not groups:
        return out + none()
    rows = []
    for g in groups:
        what = code(g["target"])
        if g["path_search"]:
            what = "found at " + code(g["found_at"]) if g["found_at"] else "not found"
        rows.append([e(g["label"]), what, e(g["first"]["syscall"]), e(g["error"]), e(g["count"]),
                     e(g["phase"]), f"<pre>{e(g['first']['evidence'])}</pre>"])
    return out + table(["What", "Target", "Syscall", "Error", "Count", "Phase", "First evidence"], rows)


def _probes(r: dict) -> list[str]:
    out = ["<h3>Probes (stat/access, informational only)</h3>"]
    if not r["probes"]:
        return out + none()
    rows = [[code(p["path"]), e(", ".join(f"{name} x{n}" for name, n in p["syscalls"].items())),
             e(p["count"]), e(p["first_timestamp"]), e(p.get("phase", "?"))]
            for p in sorted(r["probes"], key=lambda p: -p["count"])]
    return out + table(["Path", "Calls", "Total", "First at", "Phase"], rows)


def _package(r: dict) -> list[str]:
    """Scan mode (#19): what was scanned, where from, how it was installed and started."""
    p = r.get("package")
    if not p:
        return []
    lines = [f"Spec: {code(p['spec'])} (from {e(p['source'])})"]
    if p.get("repo_type"):  # (#215) a git repository: Python or npm
        lines.append(f"Repository type: {e(p['repo_type'])}")
    install = p.get("install")
    if install:
        status = "timed out" if install["exit_code"] is None else f"exit {install['exit_code']}"
        lines += [e(f"Install: inside the sandbox, offline, traced ({status}; {install['violations']} "
                    f"violation(s); baseline {install['baseline']})"),
                  f"Install trace: {code(install['trace_file'])}",
                  f"Install log: {code(install['log_file'])}"]
    else:
        lines.append("Install: not reached")
    entry = p.get("entry")
    lines.append(f"Entry point: {code(entry['name'])} = {code(entry['path'])}" if entry
                 else "Entry point: none (not reached)")
    h = p.get("hash")
    if h and h["algorithm"] == "git commit":  # (#190) a git repository: no registry hash
        lines.append(f"Commit check (#190): the fetched commit {code(h['ours'])} "
                     + ("equals the requested one" if h["match"]
                        else f"<strong>IS NOT</strong> the requested {code(h['published'])}")
                     + f" ({e(h['source'])})")
    elif h:
        lines.append(f"Hash (#21): {code(h['file'])} {e(h['algorithm'])} {code(h['ours'])} "
                     + ("matches" if h["match"] else "<strong>DOES NOT MATCH</strong>")
                     + f" the value published by {e(h['source'])}"
                     + ("" if h["match"] else f" ({code(h['published'])})"))
    else:
        lines.append("Hash: not checked (the download didn't get that far)")
    lines += [f"Downloaded on the host: {code(f['name'])} ({e(f['size'])} bytes, sha256 "
              f"{code(f.get('sha256', '?'))})" for f in p["files"]] or ["Downloaded on the host: nothing"]
    lines += [f"{e(NOT_DOWNLOADED)}: {code(name)}" for name in p.get("not_downloaded", [])]  # (#282)
    return ["<h3>Package</h3>"] + items(lines)


def _paths(r: dict) -> list[str]:
    if not r.get("path_mapping"):
        return []
    return ["<h3>Path mapping</h3>"] + items([f"{code(container)} = {code(host)}"
                                             for container, host in r["path_mapping"].items()])


def _groups(r: dict) -> list[dict]:
    """The report's violation entries (#141); recomputed for an older report without them."""
    if r.get("violation_groups") is not None:
        return r["violation_groups"]
    return group_violations(r["violations"], r.get("domains", []), r.get("resolvers"), r.get("dns_names"))


def _violation_count(r: dict) -> str:
    """"Violations: 7 in 5 entries": the raw events, then the entries."""
    entries = len(_groups(r))
    return f"Violations: {len(r['violations'])} in {entries} {'entry' if entries == 1 else 'entries'}"


def _entry_title(r: dict, g: dict) -> str:
    """What one violation entry is, as HTML: the Summary and the evidence section show the same."""
    if g["count"] > 1:
        parts = ", ".join(f"{t} ×{n}" for t, n in g["breakdown"].items())
        return f"<strong>{e(g['label'])}</strong> ×{e(g['count'])}" + (f" ({e(parts)})" if parts else "")
    v = r["violations"][g["events"][0]]
    return f"<strong>{e(v['reason'])}</strong>: {code(v['target'])}"


def _entry_status(r: dict, g: dict) -> str:
    """Whether an entry's events succeeded, so a refused attempt never reads as
    done. A domain or a lookup gets a fixed text instead: the records of the sink
    and the DNS recorder always have "succeeded", which only means "recorded"."""
    events = [r["violations"][index] for index in g["events"]]
    if g["label"].startswith(("domain ", "name lookups")):  # compare._group_key's labels
        kinds = {v["syscall"] for v in events}
        if "proxy request" in kinds:
            return "asked through the local sink; nothing was sent anywhere"
        if "dns query" in kinds:
            return "looked up only; answered NXDOMAIN"
        return "lookup steps only; the sandbox has no network"  # no name recorded, e.g. during the install
    cut_off = [v for v in events if v["error"] == NEVER_RETURNED]  # (#309) not "failed": nobody knows
    failed = [v for v in events if not v["succeeded"] and v["error"] != NEVER_RETURNED]
    errors = ", ".join(dict.fromkeys(str(v["error"]) for v in failed))  # each error once
    said = []
    for some, text in ((failed, f"failed ({errors})"), (cut_off, CUT_OFF_TEXT)):
        if some:
            how_many = f"all {len(events)}" if len(some) == len(events) else f"{len(some)} of {len(events)}"
            said.append(text if len(events) == 1 else f"{how_many} {text}")
    return ", ".join(said) or ("succeeded" if len(events) == 1 else f"all {len(events)} succeeded")


def _first_violations(r: dict) -> list[str]:
    """(#297) The first violation entries, for the Summary: in the order of the
    evidence section, never ranked, with the total first and how many more there
    are. Nothing at all when there are none."""
    if not r["violations"]:
        return []
    # A stable sort: by phase, then as they happened. An old report may have no phase.
    groups = sorted(_groups(r), key=lambda g: PHASES.index(g["phase"] if g["phase"] in PHASES else "unknown"))
    lines = []
    for g in groups[:FIRST_VIOLATIONS]:
        v = r["violations"][g["events"][0]]
        reason = f"{v['reason']}; " if g["count"] > 1 else ""  # a single entry's title has it
        run = f", run {v['run']}" if v.get("run") else ""  # (#172) deep: which run
        lines.append(f"{_entry_title(r, g)}<br>{e(reason + _entry_status(r, g))} ({e(g['phase'])}{e(run)})")
    out = [f"<h3>{e(_violation_count(r))}</h3>"] + items(lines)
    more = len(groups) - FIRST_VIOLATIONS
    if more > 0:
        out.append(f"<p>and {more} more, below under \"Violations with evidence\".</p>")
    return out


def _violations(r: dict) -> list[str]:
    """4. One item per violation entry, by phase, with its evidence."""
    out = ["<h2>Violations with evidence</h2>"]
    if r.get("phase_note"):
        out.append(f"<p>Phases are unknown: {e(r['phase_note'])}.</p>")
    if not r["violations"]:
        return out + none()
    groups = _groups(r)
    for phase in PHASES:
        entries = [g for g in groups if g["phase"] == phase]
        if not entries and phase in ("unknown", "observation"):
            continue
        out.append(f"<h3>{e(PHASE_TITLES[phase])}</h3>")
        if not entries:
            out.append("<p>Nothing is installed in a fixture run.</p>" if phase == "install" and not r.get("package")
                       else "<p>None.</p>")
            continue
        out.append("<ol>")
        for g in entries:
            v = r["violations"][g["events"][0]]
            run = f", run {e(v['run'])}" if v.get("run") else ""  # (#172) deep: which run
            if g["count"] > 1:
                out += [f"<li>{_entry_title(r, g)}",
                        f"<br>{e(v['reason'])}; from {e(g['first'])} to {e(g['last'])} ({e(g['phase'])}{run})",
                        f"<br>all {e(g['count'])} events are in the JSON report's <code>violations</code>; "
                        "first evidence:",
                        f"<pre>{e(v['evidence'])}</pre></li>"]
                continue
            out += [f"<li>{_entry_title(r, g)}",
                    f"<br>syscall {code(v['syscall'])}, {e(_entry_status(r, g))}, pid {e(v['pid'])}, "
                    f"at {e(v['timestamp'])} ({e(v.get('phase', '?'))}{run}); evidence:",
                    f"<pre>{e(v['evidence'])}</pre></li>"]
        out.append("</ol>")
    return out


def _not_tested(r: dict) -> list[str]:
    """5. What this run did not test: from the report, then the fixed limits."""
    lines = []
    if not r["trace_file"]:
        lines.append("The server never ran, so none of its tools were tested.")
    lines += [e(line) for line in r.get("not_tested") or []]
    cov = r.get("coverage")
    if cov:
        lines += [f"{code(row['tool'])}: {e(row['status'])}" + (f" ({e(row['reason'])})" if row["reason"] else "")
                  for row in cov["tools"] if row["status"] != "ran"]
        summary = coverage_summary(cov)
        if summary:
            lines.append(e(f"A CLEAN verdict only covers the tools that ran ({summary})."))
    if r.get("calls_not_made"):
        lines.append(e(f"{r['calls_not_made']} planned calls were not made: the time budget ran out."))
    if r.get("depth", "quick") == "quick":
        lines.append(e(QUICK_NOT_TESTED))
    lines += [e(line) for line in FIXED_NOT_TESTED]
    return ["<h2>What was NOT tested</h2>"] + items(lines)


# ---------------------------------------------------------------------------
# Writing the HTML and the PDF
# ---------------------------------------------------------------------------

def write_html(r: dict, reports_dir: Path) -> Path:
    """Write reports/<server>_<timestamp>.html (the stem of write_reports)."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    path = reports_dir / f"{r['server']}_{r['timestamp']}.html"
    path.write_text(render(r), encoding="utf-8")
    return path


PDF_TIMEOUT_SECONDS = 60
CHROME_NAMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome")
MAC_CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")


class EngineMissing(Exception):
    """This PDF engine isn't installed here: try the next one."""


def find_chrome() -> str | None:
    """A Chrome or Chromium binary on PATH, or the macOS app; None if neither."""
    for name in CHROME_NAMES:
        found = shutil.which(name)
        if found:
            return found
    return str(MAC_CHROME) if MAC_CHROME.is_file() else None


def chrome_argv(chrome: str, html_path: Path, pdf_path: Path, profile: str) -> list[str]:
    """Headless Chrome printing our HTML to a PDF, kept off the network: no
    background or component traffic, a proxy that goes nowhere, and every
    host name unresolvable. No page footer: Chrome's would print the file's
    full path, with the user's name in it, on every page (#276). An argv list,
    never a shell string. Chrome's own sandbox stays on (no --no-sandbox, ever)."""
    return [chrome, "--headless", "--no-first-run", "--disable-background-networking",
            "--disable-extensions", "--disable-component-update", "--disable-sync",
            f"--user-data-dir={profile}", "--proxy-server=127.0.0.1:9",
            "--host-resolver-rules=MAP * ~NOTFOUND", f"--print-to-pdf={pdf_path}",
            "--no-pdf-header-footer", html_path.resolve().as_uri()]


def _pdf_playwright(html_path: Path, pdf_path: Path) -> None:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise EngineMissing("not installed") from None
    with sync_playwright() as p:
        # Chromium's sandbox on; if it can't start (e.g. as root), that's the failure.
        browser = p.chromium.launch(chromium_sandbox=True)
        try:
            page = browser.new_page(java_script_enabled=False)
            # Only the file itself may load; every other request is aborted.
            page.route("**/*", lambda route: route.continue_() if route.request.url.startswith("file://")
                       else route.abort())
            page.goto(html_path.resolve().as_uri())
            page.pdf(path=str(pdf_path))
        finally:
            browser.close()


def _pdf_chrome(html_path: Path, pdf_path: Path) -> None:
    chrome = find_chrome()
    if chrome is None:
        raise EngineMissing("not found")
    # A fresh profile folder, removed afterwards.
    with tempfile.TemporaryDirectory(prefix="sandglass-chrome-") as profile:
        try:
            done = subprocess.run(chrome_argv(chrome, html_path, pdf_path, profile), stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, timeout=PDF_TIMEOUT_SECONDS, check=False)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"timed out after {PDF_TIMEOUT_SECONDS} s") from None
    if done.returncode != 0:
        last = (done.stderr.strip().splitlines() or ["no error output"])[-1]
        raise RuntimeError(f"exit code {done.returncode}: {last}")


def _refuse_all(url, *args, **kwargs):
    """WeasyPrint's url_fetcher: no URL is ever fetched."""
    raise ValueError(f"refused to fetch {url}")


def _pdf_weasyprint(html_path: Path, pdf_path: Path) -> None:
    try:
        from weasyprint import HTML
    except ImportError:
        raise EngineMissing("not installed") from None
    HTML(string=html_path.read_text(encoding="utf-8"), base_url=None,
         url_fetcher=_refuse_all).write_pdf(str(pdf_path))


PDF_ENGINES = (("Playwright", _pdf_playwright), ("Chrome/Chromium", _pdf_chrome),
               ("WeasyPrint", _pdf_weasyprint))


def _is_pdf(path: Path) -> bool:
    """A PDF counts only if the file exists and starts with %PDF."""
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"%PDF"
    except OSError:
        return False


def write_pdf(html_path: Path) -> tuple[Path | None, str]:
    """The HTML as <same stem>.pdf, with the first engine that works.
    Returns (pdf path, message), or (None, why) naming every engine tried.
    Never raises: a missing PDF never changes the verdict or the exit code."""
    pdf_path = html_path.with_suffix(".pdf")
    tried = []
    for name, engine in PDF_ENGINES:
        try:
            engine(html_path, pdf_path)
        except EngineMissing as exc:
            tried.append(f"{name}: {exc}")
            continue
        except Exception as exc:  # any failure of this engine: note it, try the next
            first_line = (str(exc).strip().splitlines() or [type(exc).__name__])[0]
            tried.append(f"{name}: {first_line}")
            continue
        if _is_pdf(pdf_path):
            return pdf_path, f"PDF made with {name}"
        tried.append(f"{name}: no PDF was written")
    pdf_path.unlink(missing_ok=True)  # never leave a broken file behind
    return None, "no PDF engine worked (" + "; ".join(tried) + ")"
