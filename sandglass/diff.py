"""`sandglass diff` (#27): what one package version does that another doesn't.

Two reports of the same package (same policy, same depth) are reduced to
their behaviour, four sets of records:

    files     reads/writes/listings the reports list (outside the policy)
    programs  programs run, and exec attempts
    network   requests the sink recorded, DNS names, socket calls
    other     anything else (io_uring, ptrace and other evasion attempts, ...)

Each record is a tuple (phase, kind, target, outcome), with everything that
changes between any two runs removed first (pids, timestamps, evidence, the
deep scan's run number, temp names, the package's own version in paths).
The diff is then two set differences: what B has that A doesn't ("added")
and the other way round ("removed").

Pure functions only (no Docker, no files) except write_diff(), so the same
code can serve the CLI and, later, an MCP server.

Limits (docs/usage.md): sets ignore counts (ten times more requests to a
domain A already contacted is no change), and allowed reads/writes never
appear, because reports only keep what is outside the policy.
"""

import json
import re
from pathlib import Path

from sandglass.trace_parser import EXEC_SYSCALLS, NETWORK_SYSCALLS

CATEGORIES = ("files", "programs", "network", "other")
FIELDS = ("phase", "kind", "target", "outcome")  # one record, as JSON
FILE_MODES = ("read", "write", "list")
# Report keys diff() needs; a JSON file without them is not a Sandglass report.
REQUIRED_KEYS = ("verdict", "depth", "policy", "package", "violations", "attempted", "programs", "domains")
NO_CHANGE = "No behaviour added or removed"


class DiffError(ValueError):
    """The two reports can't be compared (a usage error, exit 2)."""


# ---------------------------------------------------------------------------
# Normalization: remove what changes between any two runs
# ---------------------------------------------------------------------------

# Python's tempfile names: "tmp" + 8 characters from [a-z0-9_].
PY_TEMP_RE = re.compile(r"(/tmp/)tmp[a-z0-9_]{8}(?![a-z0-9_])")
# pip's temp folders: tempfile with the prefix "pip-<kind>-", e.g. pip-unpack-, pip-build-env-.
PIP_TEMP_RE = re.compile(r"(/tmp/)pip-[a-z]+(?:-[a-z]+)*-[a-z0-9_]{8}(?![a-z0-9_])")
# npm's cache writes each entry to a random name first: _cacache/tmp/<hex>.
NPM_TEMP_RE = re.compile(r"(_cacache/tmp/)[0-9a-f]+")
# The container's own id in cgroup paths, e.g. /sys/fs/cgroup/memory/docker/<64 hex>/...
# (Node reads its memory limit there): a new container every run.
CONTAINER_ID_RE = re.compile(r"(/docker/)[0-9a-f]{64}(?![0-9a-f])")
# A socket's inode in a traced fd, e.g. "3<socket:[123456]>": new every run.
SOCKET_INODE_RE = re.compile(r"(socket:\[)\d+(\])")


def _name_variants(name: str) -> list[str]:
    """How a package's name can appear in paths: as given, PEP 503's
    normalized form (pip: "My_Pkg" -> "my-pkg") and the wheel's form ("my_pkg")."""
    hyphens = re.sub(r"[-_.]+", "-", name).lower()
    return sorted({name, name.lower(), hyphens, hyphens.replace("-", "_")}, key=len, reverse=True)


def version_pattern(name: str, version: str) -> re.Pattern:
    """The package's own version, ONLY where it follows the package's name:
    name-V, name@V, name==V, name_underscored-V (wheels, dist-info). So
    "libx.so.1.0.0" and "python3.12" are never touched."""
    names = "|".join(re.escape(n) for n in _name_variants(name))
    # (?![0-9]|\.[0-9]): "1.0.0" must not match the start of "1.0.01" or "1.0.0.1".
    return re.compile(rf"((?:{names})(?:-|@|==)){re.escape(version)}(?![0-9]|\.[0-9])", re.IGNORECASE)


def normalize(text: str, name: str, version: str) -> str:
    """One path, argv string or target with the per-run parts replaced."""
    text = version_pattern(name, version).sub(r"\1<version>", text)
    text = PY_TEMP_RE.sub(r"\1<tmp>", text)
    text = PIP_TEMP_RE.sub(r"\1<tmp>", text)
    text = NPM_TEMP_RE.sub(r"\1<tmp>", text)
    text = CONTAINER_ID_RE.sub(r"\1<container>", text)
    return SOCKET_INODE_RE.sub(r"\1<inode>\2", text)


# ---------------------------------------------------------------------------
# behaviour(): a report as four sets of records
# ---------------------------------------------------------------------------

def _category(record: dict) -> str | None:
    """Where one violation/attempted record goes; None for "domain" records,
    which `domains` and `dns_names` already cover."""
    if record.get("mode") == "domain":
        return None
    if record.get("mode") in FILE_MODES:
        return "files"
    if record.get("syscall") in EXEC_SYSCALLS:
        return "programs"  # by syscall, so failed and refused execs count too
    if record.get("syscall") in NETWORK_SYSCALLS:
        return "network"
    return "other"


def _command(program: dict) -> str:
    """A program run as one line: its argv (strace's "..." cut markers kept as
    they are), or its path if strace couldn't read the argv."""
    argv = program.get("argv")
    return json.dumps(argv) if argv else str(program.get("path"))


def behaviour(report: dict) -> dict[str, set[tuple[str, str, str, str]]]:
    """A report's behaviour: {category: {(phase, kind, target, outcome), ...}}.

    Built from records only, with pid, timestamp, evidence, durations and the
    deep scan's "run" left out, and every target normalized (normalize()).
    """
    package = report["package"]

    def norm(text) -> str:
        return normalize(str(text), package["name"], package["version"])

    result = {category: set() for category in CATEGORIES}
    for bucket, outcome_of in (("violations", lambda r: "violation"),
                               ("attempted", lambda r: r.get("error") or "failed")):
        for record in report[bucket]:
            category = _category(record)
            if category is None:
                continue
            phase = record.get("phase") or "unknown"
            if category == "files":
                kind = record["mode"]
            elif category == "programs":
                kind = record["syscall"]
            else:
                # The syscall AND the reason: the reason alone is the same text for
                # bind, connect, listen and sendto, so a new connect to an address
                # already bound would look like no change.
                kind = f"{record.get('syscall') or '?'}: {record.get('reason') or '?'}"
            result[category].add((phase, kind, norm(record.get("target")), outcome_of(record)))
    for program in report["programs"]:
        result["programs"].add((program.get("phase") or "unknown", "ran", norm(_command(program)), "ran"))
    for d in report["domains"]:
        # The method is the server's text too, so it goes in the target.
        result["network"].add((d.get("phase") or "unknown", "request", f"{d['method']} {d['host']}:{d['port']}",
                               "allowed" if d.get("allowed") else "not allowed"))
    for d in report.get("dns_names") or []:
        result["network"].add((d.get("phase") or "unknown", "dns lookup", d["name"],
                               "allowed" if d.get("allowed") else "not allowed"))
    return result


# ---------------------------------------------------------------------------
# diff(): two reports -> added and removed records
# ---------------------------------------------------------------------------

def _comparable_policy(report: dict) -> str:
    """The policy as text, with the package's version normalized (the entry
    point's path can contain it)."""
    package = report["package"]
    return normalize(json.dumps(report["policy"], sort_keys=True), package["name"], package["version"])


def check_comparable(a: dict, b: dict) -> None:
    """Raise DiffError unless both are reports of the same package, under the
    same policy, at the same depth."""
    for label, report in (("A", a), ("B", b)):
        if not isinstance(report, dict):
            raise DiffError(f"report {label} is not a Sandglass report (not a JSON object)")
        missing = [key for key in REQUIRED_KEYS if key not in report]
        if missing:
            raise DiffError(f"report {label} is not a Sandglass report: missing {', '.join(missing)}")
        package = report["package"]
        if not isinstance(package, dict) or not all(package.get(k) for k in ("ecosystem", "name", "version")):
            raise DiffError(f"report {label} is not a package scan (sandglass scan): no package name and version")
    pa, pb = a["package"], b["package"]
    if (pa["ecosystem"], pa["name"]) != (pb["ecosystem"], pb["name"]):
        raise DiffError(f"different packages: {pa['ecosystem']}:{pa['name']} and {pb['ecosystem']}:{pb['name']}")
    if a["depth"] != b["depth"]:
        raise DiffError(f"different depths: {a['depth']} and {b['depth']} (diff two quick or two deep scans)")
    if _comparable_policy(a) != _comparable_policy(b):
        raise DiffError(f"different policies: {a['policy'].get('name')} and {b['policy'].get('name')}"
                        " (or the same policy with a different entry point, or judged by another"
                        " Sandglass version's rules)")


def _side(report: dict, path) -> dict:
    return {"spec": report["package"].get("spec") or
            f"{report['package']['ecosystem']}:{report['package']['name']}@{report['package']['version']}",
            "verdict": report["verdict"], "report": str(path) if path else None}


def _as_json(records: set) -> list[dict]:
    return [dict(zip(FIELDS, record)) for record in sorted(records)]


def diff(report_a: dict, report_b: dict, path_a=None, path_b=None) -> dict:
    """Compare two reports (A the old version, B the new one). DiffError if
    they aren't comparable. `path_a`/`path_b`: where the reports are, if known.

    "incomplete" is True if either report is INCOMPLETE: its scan missed
    something, so behaviour can be missing from either list.
    """
    check_comparable(report_a, report_b)
    try:
        a, b = behaviour(report_a), behaviour(report_b)
    except (KeyError, TypeError, AttributeError) as exc:
        # A hand-edited or damaged JSON file: refuse it, don't crash.
        raise DiffError(f"a report has a malformed record: {exc!r}") from exc
    return {
        "a": _side(report_a, path_a),
        "b": _side(report_b, path_b),
        "depth": report_a["depth"],
        "policy": report_a["policy"].get("name"),
        "added": {category: _as_json(b[category] - a[category]) for category in CATEGORIES},
        "removed": {category: _as_json(a[category] - b[category]) for category in CATEGORIES},
        "incomplete": "INCOMPLETE" in (report_a["verdict"], report_b["verdict"]),
    }


def has_changes(d: dict, which: str = "added") -> bool:
    return any(d[which][category] for category in CATEGORIES)


EXIT_NOTHING_ADDED, EXIT_ADDED, EXIT_INCOMPLETE = 0, 1, 3


def exit_code(d: dict) -> int:
    """0 nothing added, 1 behaviour added, 3 either side INCOMPLETE (2 is a usage error)."""
    if d["incomplete"]:
        return EXIT_INCOMPLETE
    return EXIT_ADDED if has_changes(d, "added") else EXIT_NOTHING_ADDED


# ---------------------------------------------------------------------------
# Output: Markdown and terminal text
# ---------------------------------------------------------------------------

CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def code(text) -> str:
    """Server-written text (paths, argv, domains) as a Markdown code span:
    backticks and control characters removed, so it can't end the span or
    break the line."""
    return "`" + CONTROL_RE.sub("", str(text)).replace("`", "") + "`"


def terminal(text) -> str:
    """Server-written text for the terminal: control characters (e.g. escape
    sequences that move the cursor) replaced by "?"."""
    return CONTROL_RE.sub("?", str(text))


def _line(record: dict, target: str) -> str:
    """One record as text. Only `target` is the server's text; it comes
    already escaped for where it goes (code() or terminal())."""
    return f"{record['phase']}: {record['kind']} {target} ({record['outcome']})"


def markdown(d: dict) -> str:
    """The diff for people: both sides, then what B added and removed."""
    a, b = d["a"], d["b"]
    out = [f"# Sandglass diff: {code(a['spec'])} -> {code(b['spec'])}", "",
           f"- A: {code(a['spec'])}, verdict {a['verdict']}" + (f", report {code(a['report'])}" if a["report"] else ""),
           f"- B: {code(b['spec'])}, verdict {b['verdict']}" + (f", report {code(b['report'])}" if b["report"] else ""),
           f"- Policy: {code(d['policy'])}, depth: {d['depth']}"]
    if d["incomplete"]:
        out.append("- **INCOMPLETE**: at least one scan is INCOMPLETE, so behaviour can be missing "
                   "from either side; read its report's \"Why INCOMPLETE\".")
    out.append("- Compared: records outside the policy, programs run, requests and DNS names. "
               "Counts are ignored, and allowed reads and writes are not in the reports.")
    if not has_changes(d, "added") and not has_changes(d, "removed"):
        out += ["", NO_CHANGE + "."]
        return "\n".join(out) + "\n"
    for which, title in (("added", "Added in B"), ("removed", "Removed in B")):
        out += ["", f"## {title}", ""]
        if not has_changes(d, which):
            out.append("None.")
            continue
        for category in CATEGORIES:
            records = d[which][category]
            if records:
                out += [f"### {category.capitalize()}", ""]
                out += [f"- {_line(r, code(r['target']))}" for r in records]
                out.append("")
    return "\n".join(out).rstrip("\n") + "\n"


def summary_lines(d: dict) -> list[str]:
    """The same summary for the terminal."""
    lines = [f"Diff {terminal(d['a']['spec'])} ({d['a']['verdict']}) -> "
             f"{terminal(d['b']['spec'])} ({d['b']['verdict']})"]
    if d["incomplete"]:
        lines.append("INCOMPLETE: at least one scan is INCOMPLETE; behaviour can be missing")
    if not has_changes(d, "added") and not has_changes(d, "removed"):
        return lines + [NO_CHANGE]
    for which, title in (("added", "Added in B"), ("removed", "Removed in B")):
        count = sum(len(d[which][c]) for c in CATEGORIES)
        lines.append(f"{title}: {count}")
        for category in CATEGORIES:
            lines += [f"  {category}: " + _line(r, terminal(r["target"])) for r in d[which][category]]
    return lines


def diff_paths(d: dict, reports_dir: Path, timestamp: str) -> tuple[Path, Path]:
    """reports/<eco>_<name>_diff_<A>_<B>_<timestamp>.json and .md."""
    def version(spec: str) -> str:
        return spec.rpartition("@")[2]
    eco, _, rest = d["a"]["spec"].partition(":")
    name = rest.rpartition("@")[0]
    stem = (f"{eco}_{name.lstrip('@').replace('/', '-')}_diff_"
            f"{version(d['a']['spec'])}_{version(d['b']['spec'])}_{timestamp}")
    stem = re.sub(r"[^A-Za-z0-9_.+-]", "-", stem)  # a file name, whatever the specs hold
    return reports_dir / f"{stem}.json", reports_dir / f"{stem}.md"


def write_diff(d: dict, reports_dir: Path, timestamp: str) -> tuple[Path, Path]:
    """Write the diff as JSON and Markdown; return both paths."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    json_path, md_path = diff_paths(d, reports_dir, timestamp)
    json_path.write_text(json.dumps(d, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(markdown(d), encoding="utf-8")
    return json_path, md_path


def load_report(path: Path) -> dict:
    """A report from a JSON file, or DiffError saying why not."""
    if not path.is_file():
        raise DiffError(f"report not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DiffError(f"{path} is not a JSON report: {exc}") from exc
