"""The finding score (#209): a number anyone can work out again from a report.

It counts the report's violation ENTRIES, each weighted by its type:

    value = sum(WEIGHTS[type of the entry] for every entry)

Higher means more behaviour outside the policy was observed. 0 means only
"nothing outside the policy was observed in what ran", never that the
server is fine: the score covers only the tools that ran, and it is stored
next to that coverage (tools_ran, tools_total), never mixed into it.

Rules (one place, so they're easy to explain):
  - It reads only the report's JSON keys (verdict, violations,
    violation_groups, coverage) and never changes the report.
  - It never decides anything: the verdict and the exit code are never
    read back from it.
  - An INCOMPLETE report gets no value (None), even with violations: its
    evidence is missing or untrusted, so it isn't comparable. The
    INCOMPLETE reasons are the information.
  - An entry is keyed like the deep scan's run comparison (#172): its label
    (a domain, a lookup group, an address) or, for a file, program or
    evasion event, "mode target" ("read /etc/passwd"), plus the phase. Ten
    reads of one file are one entry; lookup retries don't change the score.
  - Each entry is typed by its first event (violation_type).

No model is called anywhere here. Changing a weight or a rule is a new
FORMULA number (and a new dataset schema in batch.py), made on purpose.
"""

from sandglass.trace_parser import EXEC_SYSCALLS, NETWORK_SYSCALLS

NAME = "finding score"
FORMULA = 1  # bump this when WEIGHTS or the counting rule change

# The violation types, in this order everywhere (the dataset's
# violations_by_type, the score's entries).
VIOLATION_TYPES = ("file_read", "file_write", "exec", "network", "other")

# Points per entry of each type (formula 1):
#   network 3: a request to a host the policy doesn't list is the only kind
#              of behaviour aimed off the machine.
#   other 4:   tracing-evasion attempts (#84) attack the evidence itself.
WEIGHTS = {"file_read": 2, "file_write": 2, "exec": 2, "network": 3, "other": 4}

# compare.py's reason for a new symlink or hard link that points outside the
# allowed reads (#122): recorded with the link's mode "write", but nothing was
# written; it counts as a READ of where the link points. Defined here once;
# compare.py and batch.py import it.
LINK_REASON = "linked to a path outside allowed reads"


def violation_type(record: dict) -> str:
    """Which VIOLATION_TYPES bucket one violation record goes in, from its
    real fields `mode` and `syscall`."""
    mode, syscall = record.get("mode"), record.get("syscall")
    if mode in ("read", "list") or (record.get("reason") or "").endswith(LINK_REASON):
        return "file_read"
    if mode == "write":
        return "file_write"
    if syscall in EXEC_SYSCALLS:
        return "exec"
    if mode == "domain" or syscall in NETWORK_SYSCALLS:
        return "network"
    return "other"  # e.g. an evasion attempt (#84)


def entry_key(group: dict, violations: list[dict]) -> tuple[str, str | None]:
    """(label, phase) of one violation group (#141), the key #172 compares
    runs by. Files, programs and evasions have no label of their own: they
    are named by what was done to what ("read /home/sandglass/.aws/credentials"),
    so the same read twice is one key."""
    first = violations[group["events"][0]]
    label = group["label"] or f"{first['mode'] or first['syscall']} {first['target']}"
    return label, group["phase"]


def finding_score(report: dict) -> dict:
    """The report's finding score:

        {"name": "finding score", "formula": 1, "value": 6 (None if INCOMPLETE),
         "entries": {"file_read": 2, "file_write": 1, "exec": 0, "network": 0, "other": 0},
         "tools_ran": 1, "tools_total": 1}

    `entries` counts the distinct entries of each type (shown even when the
    value is None). Only reads `report`.
    """
    violations = report.get("violations", [])
    entries = dict.fromkeys(VIOLATION_TYPES, 0)
    seen = set()
    for group in report.get("violation_groups", []):
        key = entry_key(group, violations)
        if key in seen:
            continue  # the same read again: one entry
        seen.add(key)
        entries[violation_type(violations[group["events"][0]])] += 1
    totals = (report.get("coverage") or {}).get("totals") or {}
    value = None
    if report["verdict"] != "INCOMPLETE":
        value = sum(WEIGHTS[kind] * count for kind, count in entries.items())
    return {"name": NAME, "formula": FORMULA, "value": value, "entries": entries,
            "tools_ran": totals.get("ran", 0), "tools_total": totals.get("total", 0)}
