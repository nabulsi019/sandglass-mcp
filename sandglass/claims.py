"""Claims vs behaviour (#207): what a package says it does, next to what
Sandglass saw it do.

There is no model in Sandglass. An assistant (or a person) outside
Sandglass reads the package's own README or tool descriptions and copies
out the literal domains, files and programs they name into a small JSON
file (`--claims-file`, or `sandglass serve`'s `claims` object):

    {"source": "README.md of npm:x@1.0.0, read by an assistant",
     "domains": ["api.example.com", "*.example.net"],
     "files": ["~/.postmark.json", "/tmp/work"],
     "programs": ["sendmail"]}

parse_claims() checks it by fixed rules. Anything unusual is REFUSED, never
escaped: the error names the field and the index, never the value.
compare_claims() then puts the claims next to what the server's run did
(startup, tool calls, observation; never the install). The result goes in
report["outside_input"]["claims"] only: claims never change the verdict or
the exit code, and they are untrusted text (the package wrote them).
"""

import hashlib
import json
import os
import re
from pathlib import PurePosixPath

from sandglass import netsink, sandbox
from sandglass.compare import DNS_UNREADABLE, UNIDENTIFIED_TARGET, _is_under
from sandglass.inputs import SAMPLE_DIRS

MAX_CLAIMS_BYTES = 64 * 1024  # the file, or serve's inline object as JSON
MAX_ENTRIES = 100             # per list: domains, files, programs
MAX_FILES_SEEN = 1000         # files seen but not claimed, kept in the report (the rest counted)
KINDS = ("domains", "files", "programs")

CLAIMS_NOTE = ("Written outside Sandglass from the package's own docs: untrusted text. "
               "Not used for the verdict or exit code.")
NOT_RUN = "the server was not run"
FAILED = "the claims comparison failed (a Sandglass error; the verdict is not affected)"
RUNTIME_FILE = ("a runtime or container-baseline path: reads there are part of starting the "
                "interpreter, so they are not compared")

# What each value may be. Only these characters, nothing else.
SOURCE_RE = re.compile(r"^[A-Za-z0-9 .,:;@/()_+#'-]{1,200}$")
DOMAIN_RE = re.compile(r"^(\*\.)?([a-z0-9-]{1,63}\.)+[a-z0-9-]{1,63}$")
FILE_RE = re.compile(r"^[A-Za-z0-9._@+/ -]{1,255}$")
PROGRAM_RE = re.compile(r"^[A-Za-z0-9._+/-]{1,255}$")


class ClaimsError(ValueError):
    """The claims file (or serve's inline object) is not valid: a usage error."""


# ---------------------------------------------------------------------------
# Reading and checking the claims
# ---------------------------------------------------------------------------

def _domain(value: str, where: str) -> str:
    domain = value.lower().removesuffix(".")
    if len(domain) > 253 or not DOMAIN_RE.fullmatch(domain):
        raise ClaimsError(f"{where} is not a domain name (letters, digits, '-', dots; '*.' only in front)")
    return domain


def _file(value: str, where: str) -> str:
    if value.startswith("~/"):
        # The sandbox's HOME is the decoy, so ~/ means the decoy home.
        value = f"{sandbox.CONTAINER_HOME}/{value[2:]}"
    if not FILE_RE.fullmatch(value) or not value.startswith("/"):
        raise ClaimsError(f"{where} is not an absolute or ~/ path of plain characters")
    if ".." in value.split("/"):
        raise ClaimsError(f"{where} has a '..' segment")
    return value.rstrip("/") or "/"


def _program(value: str, where: str) -> str:
    if not PROGRAM_RE.fullmatch(value) or ("/" in value and not value.startswith("/")):
        raise ClaimsError(f"{where} is not a program name or an absolute path of plain characters")
    if ".." in value.split("/"):
        raise ClaimsError(f"{where} has a '..' segment")
    return value


CHECKS = {"domains": _domain, "files": _file, "programs": _program}


def parse_claims(obj) -> dict:
    """Check the claims' shape and every value; return {"source", "sha256",
    "domains", "files", "programs"}, each list without duplicates.

    Only the keys "source" (required) and the three lists are accepted, at
    most MAX_ENTRIES strings each. The sha256 is of the canonical JSON
    (sorted keys, no spaces), so a file and serve's object with the same
    content get the same hash. ClaimsError never quotes a value."""
    if not isinstance(obj, dict):
        raise ClaimsError("the claims must be a JSON object")
    unknown = set(obj) - {"source", *KINDS}
    if unknown:
        raise ClaimsError(f"unknown key(s): {len(unknown)}; only source, domains, files and programs")
    source = obj.get("source")
    if not isinstance(source, str) or not SOURCE_RE.fullmatch(source):
        raise ClaimsError("source is missing or not 1-200 plain characters (letters, digits, spaces, .,:;@/()_+#'-)")
    claims = {"source": source}
    for kind in KINDS:
        values = obj.get(kind, [])
        if not isinstance(values, list):
            raise ClaimsError(f"{kind} must be a list")
        if len(values) > MAX_ENTRIES:
            raise ClaimsError(f"{kind} has more than {MAX_ENTRIES} entries")
        checked = []
        for index, value in enumerate(values):
            where = f"{kind}[{index}]"
            if not isinstance(value, str):
                raise ClaimsError(f"{where} is not a string")
            checked.append(CHECKS[kind](value, where))
        claims[kind] = list(dict.fromkeys(checked))  # duplicates dropped, order kept
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    claims["sha256"] = hashlib.sha256(canonical).hexdigest()
    return claims


def load_claims(path) -> dict:
    """parse_claims() of a JSON file. The size is checked before reading.
    ClaimsError for a missing, too large, non-UTF-8 or invalid JSON file."""
    too_large = f"the file is larger than {MAX_CLAIMS_BYTES // 1024} KiB"
    try:
        if os.stat(path).st_size > MAX_CLAIMS_BYTES:
            raise ClaimsError(too_large)
        with open(path, "rb") as f:
            data = f.read(MAX_CLAIMS_BYTES + 1)
    except OSError as exc:
        raise ClaimsError(f"can't read the file ({type(exc).__name__})") from None
    if len(data) > MAX_CLAIMS_BYTES:  # it grew after the size check
        raise ClaimsError(too_large)
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ClaimsError("the file is not valid UTF-8 JSON") from None
    return parse_claims(obj)


# ---------------------------------------------------------------------------
# What the server's run did
# ---------------------------------------------------------------------------

def _server_run(phase) -> bool:
    """Only the server's own run is compared, never the install."""
    return phase != "install"


def _add(seen: dict, key, phase, run: int, **extra) -> None:
    """One seen item, keyed by `key`: every phase it was seen in, and
    "run": 2 only while it was seen in run 2 alone."""
    item = seen.setdefault(key, {**extra, "phases": [], "runs": set()})
    if phase not in item["phases"]:
        item["phases"].append(phase)
    item["runs"].add(run)


def _runs(result: dict, result_2: dict | None) -> list[tuple[int, dict]]:
    return [(1, result)] + ([(2, result_2)] if result_2 is not None else [])


def seen_domains(result: dict) -> dict:
    """Domains the server asked the sink for, and names it looked up, one
    item per name. The deep merge (with_second_run) already holds run 2's
    own, marked "run": 2. Unreadable or unidentified ones are left out."""
    seen: dict = {}
    for d in result.get("domains", []):
        if d["host"] not in (netsink.INVALID, UNIDENTIFIED_TARGET) and _server_run(d.get("phase")):
            _add(seen, d["host"].lower().removesuffix("."), d.get("phase"), d.get("run", 1))
    for d in result.get("dns_names", []):
        if d["name"] != DNS_UNREADABLE and _server_run(d.get("phase")):
            _add(seen, d["name"].lower().removesuffix("."), d.get("phase"), d.get("run", 1))
    return seen


def seen_programs(result: dict, result_2: dict | None, runtime: str) -> dict:
    """Programs the server ran: those with no note (the launcher, sink,
    relay, DNS recorder and baseline runs have one), minus the launcher
    handing over to node (as compare() treats it). Run 2's from its own
    result: the merged "programs" key holds run 1's only."""
    seen: dict = {}
    for run, r in _runs(result, result_2):
        programs = [p for p in r.get("programs", []) if _server_run(p.get("phase"))]
        launcher_pid = programs[0]["pid"] if programs else None  # the first exec is the launcher
        handover_skipped = False
        for p in programs:
            if p.get("note"):
                continue
            if (runtime == "node" and not handover_skipped and p["pid"] == launcher_pid
                    and p["path"] == str(sandbox.CONTAINER_NODE)):
                handover_skipped = True
                continue
            argv0 = (p.get("argv") or [None])[0]
            _add(seen, p["path"], p.get("phase"), run, argv0=argv0)
    return seen


def _sample_covered(path: str, sample_paths: list[str]) -> bool:
    """(#171) A sample file Sandglass passed in, or a file under a passed sample folder."""
    return path in sample_paths or _is_under(path, [p for p in sample_paths if p in SAMPLE_DIRS])


def seen_files(result: dict, result_2: dict | None, policy, sample_paths: list[str]) -> dict:
    """Files the server read or wrote, from compare()'s files_seen, one
    item per (mode, path, opened). Left out: reads where every path is under
    the runtime or the container baseline (starting the interpreter), writes
    of the baseline's exact files (e.g. /dev/null), and reads of the sample
    files Sandglass passed in."""
    runtime_reads = list(policy.runtime_allow) + list(policy.baseline_read_allow)
    seen: dict = {}
    for run, r in _runs(result, result_2):
        for mode, target, opened, phase in r.get("files_seen", []):
            if not _server_run(phase):
                continue
            paths = [p for p in dict.fromkeys((target, opened)) if p]
            if mode == "read" and (all(_is_under(p, runtime_reads) for p in paths)
                                   or all(_sample_covered(p, sample_paths) for p in paths)):
                continue
            if mode == "write" and all(p in policy.baseline_write_exact for p in paths):
                continue
            extra = {"opened": opened} if opened and opened != target else {}
            _add(seen, (mode, target, opened if extra else None), phase, run, mode=mode, value=target, **extra)
    return seen


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

def domain_matches(claim: str, name: str) -> bool:
    """Exact, or "*.x": any name ending in ".x" (never x itself)."""
    if claim.startswith("*."):
        return name.endswith(claim[1:])
    return name == claim


def file_matches(claim: str, path: str) -> bool:
    """The claimed path itself or anything under it (/tmp/work never matches /tmp/workshop)."""
    return _is_under(path, [claim])


def program_matches(claim: str, path: str, argv0: str | None) -> bool:
    """A path claim: that exact path. A bare name: the basename of the
    program's path or of its argv[0]."""
    if "/" in claim:
        return path == claim
    return claim in (PurePosixPath(path).name, PurePosixPath(argv0 or "").name)


def _phases(item: dict) -> dict:
    """An item's phases, plus "run": 2 when only run 2 showed it."""
    return {"phases": item["phases"], **({"run": 2} if item["runs"] == {2} else {})}


def _compare_kind(claimed: list[str], seen: dict, matches, show) -> dict:
    """The three lists for one kind. `matches(claim, item)` says whether a
    claim covers a seen item; `show(item)` is the item's value(s) for the report."""
    claimed_and_seen, matched = [], set()
    for claim in claimed:
        hits = [key for key, item in seen.items() if matches(claim, item, key)]
        if hits:
            matched.update(hits)
            values = list(dict.fromkeys(v for key in hits for v in show(seen[key], key)))
            phases = list(dict.fromkeys(p for key in hits for p in seen[key]["phases"]))
            claimed_and_seen.append({"claim": claim, "seen": values, "phases": phases})
    found = {row["claim"] for row in claimed_and_seen}
    not_seen = [claim for claim in claimed if claim not in found]
    seen_not_claimed = []
    for key, item in seen.items():
        if key not in matched:
            row = {"value": item.get("value", key)}
            row.update({k: item[k] for k in ("mode", "opened") if k in item})  # files only
            seen_not_claimed.append({**row, **_phases(item)})
    return {"claimed_and_seen": claimed_and_seen, "seen_not_claimed": seen_not_claimed,
            "claimed_but_not_seen": not_seen}


def compare_claims(claims: dict, result: dict, policy, runtime: str, sample_paths: list[str],
                   result_2: dict | None = None, server_ran: bool = True,
                   reason: str = NOT_RUN) -> dict:
    """report["outside_input"]["claims"]: the claims, the note, and per kind
    the three lists (claimed and seen, seen but not claimed, claimed but not
    seen). `result` is the final compare() result (with the second run and
    the install merged in); `result_2` deep run 2's own, for its programs
    and files. Without a run (`server_ran` False) nothing is compared, and
    `reason` (NOT_RUN or FAILED) says why."""
    record = {
        "source": claims["source"], "sha256": claims["sha256"], "note": CLAIMS_NOTE,
        "claimed": {kind: claims[kind] for kind in KINDS},
        "not_compared": [],
    }
    if not server_ran:
        record["not_compared"].append({"kind": None, "claim": None, "reason": reason})
        record["summary_line"] = summary_line(record)
        return record

    # A claimed file under the runtime or baseline: its reads are left out above.
    runtime_reads = list(policy.runtime_allow) + list(policy.baseline_read_allow)
    files = []
    for claim in claims["files"]:
        if _is_under(claim, runtime_reads):
            record["not_compared"].append({"kind": "files", "claim": claim, "reason": RUNTIME_FILE})
        else:
            files.append(claim)

    record["domains"] = _compare_kind(
        claims["domains"], seen_domains(result),
        lambda claim, item, name: domain_matches(claim, name),
        lambda item, name: [name])
    record["files"] = _compare_kind(
        files, seen_files(result, result_2, policy, sample_paths),
        lambda claim, item, key: any(file_matches(claim, p) for p in (key[1], key[2]) if p),
        lambda item, key: [p for p in (key[1], key[2]) if p])
    record["programs"] = _compare_kind(
        claims["programs"], seen_programs(result, result_2, runtime),
        lambda claim, item, path: program_matches(claim, path, item["argv0"]),
        lambda item, path: [path])
    # Every claim is kept; only the files seen but not claimed are capped.
    rows = record["files"]["seen_not_claimed"]
    record["files"]["seen_not_claimed_cut"] = max(0, len(rows) - MAX_FILES_SEEN)
    record["files"]["seen_not_claimed"] = rows[:MAX_FILES_SEEN]
    record["summary_line"] = summary_line(record)
    return record


# ---------------------------------------------------------------------------
# The summary line (Sandglass's own text: counts only)
# ---------------------------------------------------------------------------

LINE_START = "Claims (outside input, not used for the verdict): "


def counts(record: dict) -> tuple[int, int, int]:
    """(claimed and seen, seen but not claimed, claimed but not seen), over all kinds."""
    lists = [record[kind] for kind in KINDS if kind in record]
    return (sum(len(k["claimed_and_seen"]) for k in lists),
            sum(len(k["seen_not_claimed"]) + k.get("seen_not_claimed_cut", 0) for k in lists),
            sum(len(k["claimed_but_not_seen"]) for k in lists))


def summary_line(record: dict) -> str:
    if not any(kind in record for kind in KINDS):
        reasons = [n["reason"] for n in record["not_compared"] if n.get("kind") is None]
        return LINE_START + "not compared (" + (reasons[0] if reasons else NOT_RUN) + ")."
    both, unclaimed, unseen = counts(record)
    return (LINE_START + f"{both} claimed and seen, {unclaimed} seen but not claimed, "
            f"{unseen} claimed but not seen.")
