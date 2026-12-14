"""Outside input (#206): what reached a scan from outside Sandglass, and how
the report shows it.

Some input doesn't come from Sandglass's own fixed rules: tool inputs that
an outside assistant (or a person) proposed (#206, `--inputs-file`), and
later the claims a package makes about itself (#207). The report keeps all
of it under one key, `report["outside_input"]`, with one entry per kind,
and one Markdown section, "## Outside input", with one "###" subsection per
kind. None of it is ever part of the verdict: the normal scan alone decides
CLEAN / VIOLATIONS / INCOMPLETE and the exit code.

SUBSECTIONS below is the one list of kinds: each has its report key, its
heading, and its Markdown, HTML and terminal renderers. A new kind adds one
entry (and its three functions); markdown_section(), html_section() and
terminal_lines() pick it up.

Every value here may be the server's text (a tool name) or the outside
assistant's (a tool name it proposed): Markdown goes through diff.code(),
HTML through html.escape, the terminal through diff.terminal().
"""

import html
import json

from sandglass.diff import code, terminal

HEADING = "Outside input"

# ---------------------------------------------------------------------------
# Proposed inputs (#206)
# ---------------------------------------------------------------------------

PROPOSED_HEADING = "Proposed inputs"
PROPOSED_NOTE = ("Proposed outside Sandglass, checked by fixed rules, and sent as ordinary inputs in a "
                 "separate proposed-inputs run (a fresh sandbox, the same policy). The verdict judges only "
                 "what the server did in the normal scan: behaviour seen with proposed inputs is not part "
                 "of the verdict.")

# The run's status, and the one fixed summary line for each (the report's
# summary, the terminal and serve's scan_result show it).
COMPLETED = "completed"
NOT_COMPLETED = "not completed"
NONE_ACCEPTED = "no proposal accepted"
_LINE_START = "Proposed inputs (outside input, not part of the verdict): "
_SEE = f'; see "{HEADING}".'
SUMMARY_LINES = {
    "outside": _LINE_START + "behaviour outside the policy was seen" + _SEE,
    "inside": _LINE_START + "nothing outside the policy was seen" + _SEE,
    NOT_COMPLETED: _LINE_START + "the proposed-inputs run did not complete" + _SEE,
    NONE_ACCEPTED: _LINE_START + "no proposal was accepted, so none was sent" + _SEE,
}


def proposed_summary_line(status: str, verdict: str | None) -> str:
    """The fixed summary line for a proposed-inputs run."""
    if status != COMPLETED:
        return SUMMARY_LINES[status]
    return SUMMARY_LINES["outside" if verdict == "VIOLATIONS" else "inside"]


def _proposed_markdown(p: dict) -> list[str]:
    run = p["run"]
    lines = [PROPOSED_NOTE, "", f"- sha256 of the proposals: `{p['sha256']}`",
             f"- Run: {run['status']}" + (f" (its own verdict, not the scan's: {run['verdict']})"
                                          if run["status"] != NONE_ACCEPTED else ""),
             f"- Trace: `{run['trace_file']}`"]
    if p.get("seconds") is not None:  # its own time, not in the report's Duration line
        lines.append(f"- Time: {p['seconds']:.1f} s (not counted in the scan's run or analysis time)")
    lines += [f"  - not completed: {reason}" for reason in run["incomplete_reasons"]]
    accepted = ", ".join(f"{code(tool)} ×{n}" for tool, n in p["accepted"].items()) or "none"
    lines += [f"- Accepted: {accepted}"]
    if p["refused"]:
        lines += ["", "Refused (never sent; their values are not shown):", "",
                  "| Tool | Proposal | Reason |", "|---|---|---|"]
        lines += [f"| {_cell(r['tool'])} | {r['index']} | {r['reason']} |" for r in p["refused"]]
    else:
        lines += ["- Refused: none"]
    lines += ["", "Behaviour seen with proposed inputs (not part of the verdict):", ""]
    lines += [f"- VIOLATION {v['syscall']} {code(v['target'])} ({v.get('phase')})"
              for v in run["violations"]] or ["None outside the policy."]
    if run["exercised"]:
        lines += ["", "| Tool | Variant | Input | Status |", "|---|---|---|---|"]
        lines += [f"| {_cell(c['tool'])} | {c.get('variant', '')} | {_cell(_json(c['arguments']))} | {c['status']} |"
                  for c in run["exercised"]]
    if run["sample_paths"]:
        lines += ["", "Sample files passed in: " + ", ".join(code(path) for path in run["sample_paths"]) + "."]
    reads = list(dict.fromkeys(v["target"] for v in run["sample_files_read"]))
    if reads:
        lines += ["Reads of them listed apart (not violations): " + ", ".join(code(path) for path in reads) + "."]
    lines += ["", "Coverage of this run: " + (run["coverage_summary"] or "every called tool ran") + "."]
    lines += ["Reached by a proposed input (ran here, not in the normal scan): "
              + (", ".join(code(tool) for tool in p["reached"]) or "none") + "."]
    return lines


def _proposed_html(p: dict) -> list[str]:
    run = p["run"]
    e = _e
    out = [f"<p>{e(PROPOSED_NOTE)}</p>", "<ul>",
           f"<li>sha256 of the proposals: <code>{e(p['sha256'])}</code></li>",
           f"<li>Run: {e(run['status'])}" + (f" (its own verdict, not the scan's: {e(run['verdict'])})"
                                             if run["status"] != NONE_ACCEPTED else "") + "</li>",
           f"<li>Trace: <code>{e(run['trace_file'])}</code></li>"]
    if p.get("seconds") is not None:
        out.append(f"<li>Time: {e(format(p['seconds'], '.1f'))} s (not counted in the scan's run or analysis "
                   "time)</li>")
    out += [f"<li>not completed: {e(reason)}</li>" for reason in run["incomplete_reasons"]]
    accepted = ", ".join(f"<code>{e(tool)}</code> ×{e(n)}" for tool, n in p["accepted"].items()) or "none"
    out += [f"<li>Accepted: {accepted}</li>", "</ul>"]
    if p["refused"]:
        out += ["<p>Refused (never sent; their values are not shown):</p>", "<table>",
                "<tr><th>Tool</th><th>Proposal</th><th>Reason</th></tr>"]
        out += [f"<tr><td><code>{e(r['tool'])}</code></td><td>{e(r['index'])}</td><td>{e(r['reason'])}</td></tr>"
                for r in p["refused"]]
        out += ["</table>"]
    else:
        out += ["<p>Refused: none</p>"]
    out += ["<p>Behaviour seen with proposed inputs (not part of the verdict):</p>"]
    if run["violations"]:
        out += ["<ul>"] + [f"<li>VIOLATION {e(v['syscall'])} <code>{e(v['target'])}</code> ({e(v.get('phase'))})</li>"
                           for v in run["violations"]] + ["</ul>"]
    else:
        out += ["<p>None outside the policy.</p>"]
    if run["exercised"]:
        out += ["<table>", "<tr><th>Tool</th><th>Variant</th><th>Input</th><th>Status</th></tr>"]
        out += [f"<tr><td><code>{e(c['tool'])}</code></td><td>{e(c.get('variant', ''))}</td>"
                f"<td><code>{e(_json(c['arguments']))}</code></td><td>{e(c['status'])}</td></tr>"
                for c in run["exercised"]]
        out += ["</table>"]
    if run["sample_paths"]:
        out += ["<p>Sample files passed in: " + ", ".join(f"<code>{e(path)}</code>" for path in run["sample_paths"])
                + ".</p>"]
    reads = list(dict.fromkeys(v["target"] for v in run["sample_files_read"]))
    if reads:
        out += ["<p>Reads of them listed apart (not violations): "
                + ", ".join(f"<code>{e(path)}</code>" for path in reads) + ".</p>"]
    out += [f"<p>Coverage of this run: {e(run['coverage_summary'] or 'every called tool ran')}.</p>",
            "<p>Reached by a proposed input (ran here, not in the normal scan): "
            + (", ".join(f"<code>{e(tool)}</code>" for tool in p["reached"]) or "none") + ".</p>"]
    return out


def _proposed_terminal(p: dict) -> list[str]:
    lines = [p["summary_line"]]
    if p["refused"]:
        lines.append(f"  {len(p['refused'])} proposal(s) refused, never sent")
    lines += [f"  (proposed) VIOLATION {terminal(v['syscall'])} {terminal(v['target'])} at {terminal(v['timestamp'])}"
              for v in p["run"]["violations"]]
    return lines


# ---------------------------------------------------------------------------
# Claims (#207): what the package says it does, next to what was seen
# ---------------------------------------------------------------------------

# The record is built by sandglass/claims.py (not imported here: it imports
# compare.py, which imports this module). Every claimed and seen value is
# outside or server text, shown only through `show` (code() or <code>+escape).
CLAIMS_HEADING = "Claims"
CLAIMS_KINDS = (("domains", "Domains"), ("files", "Files"), ("programs", "Programs"))
CLAIMS_INSTALL_NOTE = ("The install phase is not compared: only the server's own run "
                       "(startup, tool calls, observation).")
MAX_CLAIM_ROWS = 200  # rows per list in Markdown and HTML; the JSON has them all


def _claim_lines(c: dict, show, plain) -> list[tuple[str, str]]:
    """The claims section as (level, text) pairs: level "p" for a line of
    its own, "h" for a kind's heading, "li" for a list row. `show(value)`
    renders outside or server text, `plain(text)` Sandglass's own."""
    out = [("p", plain(c["note"])),
           ("li", plain("Source (as written outside Sandglass): ") + show(c["source"])),
           ("li", plain("sha256 of the claims: ") + show(c["sha256"])),
           ("li", plain(CLAIMS_INSTALL_NOTE))]
    out += [("li", plain("Not compared: ") + (show(n["claim"]) + ": " if n.get("claim") else "")
             + plain(n["reason"])) for n in c["not_compared"]]
    for key, title in CLAIMS_KINDS:
        if key not in c:
            continue  # the server never ran: nothing compared
        kind = c[key]

        def where(row: dict) -> str:
            return plain(f" ({', '.join(map(str, row['phases']))}" + (", run 2" if row.get("run") == 2 else "") + ")")
        lists = [
            ("Claimed and seen", [show(r["claim"]) + ": seen " + ", ".join(show(v) for v in r["seen"]) + where(r)
                                  for r in kind["claimed_and_seen"]], 0),
            ("Seen but not claimed", [(plain(r["mode"] + " ") if r.get("mode") else "") + show(r["value"])
                                      + (plain(" (opened ") + show(r["opened"]) + plain(")") if r.get("opened") else "")
                                      + where(r) for r in kind["seen_not_claimed"]],
             kind.get("seen_not_claimed_cut", 0)),
            ("Claimed but not seen", [show(claim) for claim in kind["claimed_but_not_seen"]], 0),
        ]
        out.append(("h", plain(title)))
        for name, rows, cut in lists:
            out.append(("p", plain(f"{name}:")))
            out += [("li", row) for row in rows[:MAX_CLAIM_ROWS]] or [("li", plain("none"))]
            more = max(0, len(rows) - MAX_CLAIM_ROWS)
            if more:
                out.append(("li", plain(f"... and {more} more (all in the JSON)")))
            if cut:
                out.append(("li", plain(f"... and {cut} more, counted only (the JSON keeps the first "
                                        f"{len(rows)})")))
    return out


def _claims_markdown(c: dict) -> list[str]:
    lines = []
    for level, text in _claim_lines(c, code, str):
        if level == "li":
            lines.append(f"- {text}")
        else:
            lines += ["", f"#### {text}" if level == "h" else text, ""]
    # One blank line between blocks (the subsection heading already ends with one).
    return [line for i, line in enumerate(lines) if line or (i > 0 and lines[i - 1])]


def _claims_html(c: dict) -> list[str]:
    out, in_list = [], False
    for level, text in _claim_lines(c, lambda v: f"<code>{_e(v)}</code>", _e):
        if level == "li" and not in_list:
            out.append("<ul>")
        elif level != "li" and in_list:
            out.append("</ul>")
        in_list = level == "li"
        out.append(f"<li>{text}</li>" if level == "li" else f"<h4>{text}</h4>" if level == "h" else f"<p>{text}</p>")
    return out + (["</ul>"] if in_list else [])


def _claims_terminal(c: dict) -> list[str]:
    return [c["summary_line"], f"  source (outside text): {terminal(c['source'])}"]


# ---------------------------------------------------------------------------
# The section: one place that renders every kind
# ---------------------------------------------------------------------------

# (report key, "###" heading, Markdown, HTML, terminal).
SUBSECTIONS = [
    ("proposed_inputs", PROPOSED_HEADING, _proposed_markdown, _proposed_html, _proposed_terminal),
    ("claims", CLAIMS_HEADING, _claims_markdown, _claims_html, _claims_terminal),  # (#207)
]


def _present(r: dict):
    """(key, heading, renderers...) of each kind this report has."""
    outside = r.get("outside_input") or {}
    return [(entry, outside[entry[0]]) for entry in SUBSECTIONS if outside.get(entry[0])]


def summary_lines(r: dict) -> list[str]:
    """Each kind's fixed summary line, for the top of the report."""
    return [record["summary_line"] for _, record in _present(r) if record.get("summary_line")]


def markdown_section(r: dict) -> list[str]:
    """"## Outside input" with a "###" per kind; nothing if there is none."""
    present = _present(r)
    if not present:
        return []
    lines = ["", f"## {HEADING}"]
    for (_, heading, markdown, _, _), record in present:
        lines += ["", f"### {heading}", ""] + markdown(record)
    return lines


def html_section(r: dict) -> list[str]:
    """The same section in the HTML report."""
    present = _present(r)
    if not present:
        return []
    out = [f"<h2>{_e(HEADING)}</h2>"]
    for (_, heading, _, page, _), record in present:
        out += [f"<h3>{_e(heading)}</h3>"] + page(record)
    return out


def terminal_lines(r: dict) -> list[str]:
    """The lines printed after the terminal summary."""
    lines = []
    for (_, _, _, _, term), record in _present(r):
        lines += term(record)
    return lines


def _e(x) -> str:
    return html.escape(str(x), quote=True)


def _json(value) -> str:
    return json.dumps(value)


def _cell(text) -> str:
    """Server or assistant text as a code span inside a Markdown table cell."""
    return code(text).replace("|", "\\|")
