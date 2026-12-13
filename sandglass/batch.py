"""`sandglass batch` (#205): scan a list of packages, one row per scan in one dataset file.

    uv run sandglass batch LIST [--policy P] [--deep] [--dataset PATH]
                                [--registry-dir DIR] [--inputs MODE] [--retry-incomplete]
    uv run sandglass batch export DATASET.jsonl [--output OUT.csv]

The list file has one scan per line, up to 3 columns separated by spaces:

    SPEC [POLICY|-] [quick|deep]

e.g. `npm:sandglass-test-notes@1.0.0 policies/templates/no_network.v1.yaml deep`.
Blank lines and `#` comments are skipped. A missing policy (or `-`) means
--policy; a missing depth means quick; --deep makes every row deep. One
server under two policies is two lines.

Every row is checked before any Docker call (exit 2 with the line number).
Then the scans run one after another through client.run_scan(), exactly as
`sandglass scan` runs them, and every report (CLEAN, VIOLATIONS or
INCOMPLETE) becomes one JSON line appended to the dataset (JSON Lines:
one JSON object per line). The verdict is the report's, never changed here.

Resume: a row whose key (spec, policy sha256, depth, inputs) already has a
row in the dataset is skipped, so running the same command again carries on
where it stopped. An edited policy has a new sha256, so it is scanned again.
With --retry-incomplete, a row whose LATEST dataset row is INCOMPLETE is
scanned again and a new row appended (the analysis uses the latest row per key).

Exit codes: 0 every list row has a dataset row (not "all CLEAN"), 2 usage
error, 3 a sandbox error stopped the batch (or a row has no dataset row),
130 stopped with Ctrl-C.

No model is called anywhere here: the dataset holds only what the reports say.
"""

import argparse
import csv
import hashlib
import json
import os
import platform
import sys
from dataclasses import dataclass
from pathlib import Path

from sandglass import __version__, client, sandbox, scan
from sandglass.compare import COVERAGE_KEYS, COVERAGE_STATUSES, PHASES
from sandglass.inputs import DEFAULT_MODE, MODES
from sandglass.policy import PolicyError, check_scan_paths
from sandglass.trace_parser import EXEC_SYSCALLS, NETWORK_SYSCALLS

# The dataset's row format. #209 adds a score and makes it 2; rows of both
# versions can be read, so no file has to be migrated.
SCHEMA = 1
READABLE_SCHEMAS = (1, 2)

# Every row's fields, in this order (docs/usage.md explains each one).
ROW_FIELDS = (
    "schema", "package", "ecosystem", "name", "version",
    "policy", "policy_name", "policy_sha256", "depth", "inputs",
    "verdict", "incomplete_reasons",
    "violations_total", "violation_entries", "violations_by_type", "violations_by_phase",
    "domains", "domains_not_allowed", "dns_names", "programs", "install_programs",
    "coverage", "stability", "observation_events", "durations", "environment",
    "sandglass_version", "scanned_at", "report", "score",
)
# violations_by_type always has these keys, 0 when there are none.
VIOLATION_TYPES = ("file_read", "file_write", "exec", "network", "other")
# Fixed sub-keys of the other dict fields, for the CSV columns.
# "calls" (every call of every tool) is in deep reports only: empty for quick.
COVERAGE_FIELDS = tuple(COVERAGE_KEYS.get(s, s.replace(" ", "_")) for s in COVERAGE_STATUSES) + ("total", "calls")
DURATION_FIELDS = ("total",) + client.Durations.PHASES
ENVIRONMENT_FIELDS = ("host_os", "host_arch", "multiarch", "runtime", "variables")
DICT_FIELDS = {
    "violations_by_type": VIOLATION_TYPES,
    "violations_by_phase": PHASES,
    "coverage": COVERAGE_FIELDS,
    "durations": DURATION_FIELDS,
    "environment": ENVIRONMENT_FIELDS,
}
# The CSV's columns: a dict field becomes one column per sub-key ("coverage.ran").
CSV_COLUMNS = tuple(f"{field}.{key}" if field in DICT_FIELDS else field
                    for field in ROW_FIELDS for key in DICT_FIELDS.get(field, (None,)))
# A spreadsheet runs a cell that starts with one of these as a formula. Server-
# chosen text (program paths, DNS names) reaches the CSV, so such a cell gets a
# leading ' and is shown as plain text.
FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r", "\n")

# compare.py's reason for a new symlink or hard link that points outside the
# allowed reads (#122): recorded with the link's mode "write", but nothing was
# written; it counts as a READ of where the link points.
LINK_REASON = "linked to a path outside allowed reads"

# Any multiarch triplet will do to check that a policy loads; the real one is
# asked from the image when the scan runs.
CHECK_MULTIARCH = "x86_64-linux-gnu"
INTERRUPTED_EXIT = 130  # the shell's code for Ctrl-C


class BatchError(ValueError):
    """A bad list file, policy or dataset (a usage error, exit 2)."""


class BatchStopped(Exception):
    """The batch stopped before its last row: `written` rows were written."""

    def __init__(self, message: str, written: int, exit_code: int):
        super().__init__(message)
        self.written = written
        self.exit_code = exit_code


@dataclass(frozen=True)
class BatchRow:
    """One line of the list file, checked."""
    line: int
    spec: scan.PackageSpec
    policy: Path
    depth: str


# ---------------------------------------------------------------------------
# The list file
# ---------------------------------------------------------------------------

def parse_list(path: Path, default_policy: Path | None = None) -> list[BatchRow]:
    """The list file's rows, or BatchError("list.txt line 4: ...") for the
    first bad line. Nothing here starts Docker."""
    rows = []
    for number, text in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        columns = text.split("#", 1)[0].split()  # a "#" starts a comment
        if not columns:
            continue  # a blank or comment line

        def bad(message: str) -> BatchError:
            return BatchError(f"{path.name} line {number}: {message}")

        if len(columns) > 3:
            raise bad(f"expected SPEC [POLICY|-] [quick|deep], got {len(columns)} columns")
        try:
            spec = scan.parse_spec(columns[0])
        except scan.SpecError as exc:
            raise bad(str(exc)) from None
        policy = columns[1] if len(columns) > 1 else "-"
        if policy == "-":
            if default_policy is None:
                raise bad("no policy: give one on the line or with --policy")
            policy = default_policy
        policy = Path(policy)
        if not policy.is_file():
            raise bad(f"policy file not found: {policy}")
        try:
            check_scan_paths(policy)  # as `sandglass scan` does (#123)
        except PolicyError as exc:
            raise bad(str(exc)) from None
        depth = columns[2] if len(columns) > 2 else client.DEFAULT_DEPTH
        if depth not in client.DEPTHS:
            raise bad(f"depth must be quick or deep, got {depth!r}")
        rows.append(BatchRow(number, spec, policy, depth))
    return rows


def check_policies(rows: list[BatchRow]) -> None:
    """Load every distinct policy (per runtime) the way a scan will, before
    any Docker call: a broken policy is a usage error now, not after an hour."""
    for policy, runtime in dict.fromkeys((r.policy, "node" if r.spec.ecosystem == "npm" else "python")
                                         for r in rows):
        try:
            client._scan_policy(policy, client.PENDING_ENTRY, CHECK_MULTIARCH, runtime)
        except PolicyError as exc:
            raise BatchError(f"policy {policy}: {exc}") from None


def policy_sha256(path: Path) -> str:
    """The sha256 of the policy file's bytes: an edited policy is a new key."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def row_key(spec: str, sha256: str, depth: str, inputs: str) -> tuple:
    """What makes two scans the same scan, for resuming."""
    return (spec, sha256, depth, inputs)


# ---------------------------------------------------------------------------
# The dataset file
# ---------------------------------------------------------------------------

def read_dataset(path: Path, trim: bool = False) -> list[dict]:
    """Every row of a dataset file, in order ([] if there is none).

    Every complete row ends with a newline (append_row writes both at once).
    A last line without one was cut off by an interrupted write: it is
    ignored with a note, and with `trim` cut from the file too, so the next
    row starts on a line of its own. Any other bad line is a BatchError.
    """
    if not path.exists():
        return []
    data = path.read_bytes()
    if data and not data.endswith(b"\n"):
        keep = data.rfind(b"\n") + 1  # 0 if no line was complete
        print(f"note: {path}: the last line was cut off by an interrupted write; "
              + ("removed it" if trim else "ignored it"), file=sys.stderr)
        if trim:
            with open(path, "r+b") as f:
                f.truncate(keep)
        data = data[:keep]
    rows = []
    for number, line in enumerate(data.decode("utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise BatchError(f"{path} line {number}: not a JSON row ({exc})") from None
        if not isinstance(row, dict) or row.get("schema") not in READABLE_SCHEMAS:
            raise BatchError(f"{path} line {number}: not a dataset row of schema "
                             f"{' or '.join(map(str, READABLE_SCHEMAS))}")
        rows.append(row)
    return rows


def load_done(path: Path) -> dict[tuple, dict]:
    """The LATEST row of every key in the dataset (a later row of the same
    key, e.g. a retried INCOMPLETE, replaces an earlier one)."""
    return {row_key(r["package"], r["policy_sha256"], r["depth"], r["inputs"]): r
            for r in read_dataset(path, trim=True)}


def append_row(path: Path, row: dict) -> None:
    """Append one row as one JSON line, and make sure it's on disk before
    the next scan starts (flush, then fsync)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")
        f.flush()
        os.fsync(f.fileno())


# ---------------------------------------------------------------------------
# A report -> a dataset row
# ---------------------------------------------------------------------------

def host_info() -> dict:
    """The machine the batch runs on, e.g. {"os": "Darwin", "arch": "arm64"}."""
    return {"os": platform.system(), "arch": platform.machine()}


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


def _programs(report: dict, install: bool) -> list[str]:
    """The paths of the programs run in (or outside) the install phase,
    without the ones the report explains (a baseline or Sandglass's helpers)."""
    return sorted({p["path"] for p in report.get("programs", [])
                   if p.get("note") is None and (p.get("phase") == "install") == install})


def row_from_report(report: dict, spec: str, policy_path: Path, policy_sha: str, host: dict) -> dict:
    """One dataset row (ROW_FIELDS, in order) from one scan report.

    Only reads the report: the verdict and every count are the report's own.
    Keys an older report lacks (environment, stability, observation) are null.
    """
    package = report.get("package") or {}
    violations = report.get("violations", [])
    by_type = dict.fromkeys(VIOLATION_TYPES, 0)
    by_phase = dict.fromkeys(PHASES, 0)
    for v in violations:
        by_type[violation_type(v)] += 1
        by_phase[v.get("phase") if v.get("phase") in by_phase else "unknown"] += 1
    domains = report.get("domains", [])
    baseline = report.get("baseline") or {}
    env = report.get("environment")
    stability = report.get("stability")
    observation = report.get("observation")
    row = {
        "schema": SCHEMA,
        "package": spec,
        "ecosystem": package.get("ecosystem"),
        "name": package.get("name"),
        "version": package.get("version"),
        "policy": str(policy_path),
        "policy_name": (report.get("policy") or {}).get("name"),
        "policy_sha256": policy_sha,
        "depth": report.get("depth"),
        "inputs": report.get("input_mode"),
        "verdict": report["verdict"],
        "incomplete_reasons": report.get("incomplete_reasons", []),
        "violations_total": len(violations),
        "violation_entries": len(report.get("violation_groups", [])),  # as the report lists them
        "violations_by_type": by_type,
        "violations_by_phase": by_phase,
        "domains": sorted({d["host"] for d in domains}),
        "domains_not_allowed": sorted({d["host"] for d in domains if not d.get("allowed")}),
        "dns_names": sorted({d["name"] for d in report.get("dns_names", [])}),
        "programs": _programs(report, install=False),
        "install_programs": _programs(report, install=True),
        "coverage": (report.get("coverage") or {}).get("totals"),
        "stability": stability.get("status") if stability else None,  # deep only: stable / unstable
        "observation_events": observation.get("events") if observation else None,  # deep only
        "durations": report.get("durations"),
        "environment": {
            "host_os": host.get("os"), "host_arch": host.get("arch"),
            "multiarch": baseline.get("multiarch"), "runtime": baseline.get("runtime"),
            # Names only: values are never in the dataset (#193).
            "variables": [v["name"] for v in env["variables"]] if env else None,
        },
        "sandglass_version": __version__,
        "scanned_at": report.get("timestamp"),
        "report": str(client.report_path(report)),
        "score": None,  # reserved for #209
    }
    return {field: row[field] for field in ROW_FIELDS}


# ---------------------------------------------------------------------------
# Running the batch
# ---------------------------------------------------------------------------

def run_batch(rows: list[BatchRow], dataset: Path, registry_dir: Path | None = None,
              inputs_mode: str = DEFAULT_MODE, retry_incomplete: bool = False) -> tuple[int, int]:
    """Scan the rows in order, one at a time; append one dataset row per
    report. Returns (rows written, rows skipped because the dataset has them).

    Raises BatchStopped if a sandbox error, a policy error or Ctrl-C stops
    the batch; the rows written so far stay in the dataset.
    """
    done = load_done(dataset)
    host = host_info()
    written = skipped = 0
    try:
        for row in rows:
            sha = policy_sha256(row.policy)
            key = row_key(str(row.spec), sha, row.depth, inputs_mode)
            latest = done.get(key)
            if latest is not None and not (retry_incomplete and latest["verdict"] == "INCOMPLETE"):
                print(f"skip {row.spec} ({row.policy.name}, {row.depth}): already in the dataset, "
                      f"{latest['verdict']}")
                skipped += 1
                continue
            print(f"\n===== batch: {row.spec} ({row.policy.name}, {row.depth}) =====")
            try:
                report = client.run_scan(row.spec, row.policy, registry_dir, inputs_mode=inputs_mode,
                                         **client.depth_argument(row.depth))
            except sandbox.SandboxError as exc:
                raise BatchStopped(f"Sandbox error: {exc}", written, client.EXIT_CODES["INCOMPLETE"]) from None
            except PolicyError as exc:
                raise BatchStopped(f"policy {row.policy}: {exc}", written, 2) from None
            new = row_from_report(report, str(row.spec), row.policy, sha, host)
            append_row(dataset, new)
            done[key] = new
            written += 1
    except KeyboardInterrupt:
        # Ctrl-C during a scan or between two: the rows written so far stay.
        raise BatchStopped("interrupted", written, INTERRUPTED_EXIT) from None
    return written, skipped


# ---------------------------------------------------------------------------
# CSV export
# ---------------------------------------------------------------------------

def _cell(value) -> str:
    """One CSV cell: null empty, a list joined with ";", a formula start escaped."""
    if value is None:
        return ""
    if isinstance(value, list):
        value = ";".join(str(item) for item in value)
    text = str(value)
    return "'" + text if text.startswith(FORMULA_STARTS) else text


def write_csv(rows: list[dict], out: Path) -> None:
    """The rows as CSV, CSV_COLUMNS in order (a dict field one column per key)."""
    with open(out, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(CSV_COLUMNS)
        for row in rows:
            cells = []
            for field in ROW_FIELDS:
                if field in DICT_FIELDS:
                    values = row.get(field) or {}
                    cells += [_cell(values.get(key)) for key in DICT_FIELDS[field]]
                else:
                    cells.append(_cell(row.get(field)))
            writer.writerow(cells)


# ---------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------

def export_main(argv: list[str]) -> None:
    """`sandglass batch export DATASET.jsonl [--output OUT.csv]` (no Docker)."""
    parser = argparse.ArgumentParser(prog="sandglass batch export",
                                     description="Write a dataset file's rows as CSV (every row, in order).")
    parser.add_argument("dataset", type=Path, help="the dataset file (JSON Lines)")
    parser.add_argument("--output", type=Path, help="the CSV file (default: the dataset's name with .csv)")
    args = parser.parse_args(argv)
    if not args.dataset.is_file():
        parser.error(f"dataset not found: {args.dataset}")
    try:
        rows = read_dataset(args.dataset)  # read only: export never changes the dataset
    except BatchError as exc:
        parser.error(str(exc))
    out = args.output or args.dataset.with_suffix(".csv")
    write_csv(rows, out)
    print(f"{len(rows)} rows -> {out}")


def batch_main(argv: list[str]) -> None:
    """`sandglass batch LIST ...` or `sandglass batch export ...`."""
    if argv[:1] == ["export"]:
        export_main(argv[1:])
        return
    parser = argparse.ArgumentParser(
        prog="sandglass batch",
        description="Scan every package in a list file, one after another, and append one row per "
                    "scan to a dataset file (JSON Lines). Running it again skips rows already in "
                    "the dataset. Exit code: 0 every row has a dataset row, 2 usage error, "
                    "3 sandbox error, 130 Ctrl-C. Export: sandglass batch export DATASET.jsonl")
    parser.add_argument("list", type=Path, help="the list file: SPEC [POLICY|-] [quick|deep] per line")
    parser.add_argument("--policy", type=Path, help="the policy for rows that name none (or '-')")
    parser.add_argument("--deep", action="store_true", help="make every row a deep scan")
    parser.add_argument("--dataset", type=Path, default=client.REPORTS_DIR / "dataset.jsonl",
                        help="the dataset file (default: reports/dataset.jsonl)")
    parser.add_argument("--registry-dir", type=Path,
                        help="a local folder of test packages (e.g. test_packages/dist)")
    parser.add_argument("--inputs", choices=MODES, default=DEFAULT_MODE,
                        help=f"how each tool's input is built, for every row (default: {DEFAULT_MODE})")
    parser.add_argument("--retry-incomplete", action="store_true",
                        help="scan again the rows whose latest dataset row is INCOMPLETE")
    args = parser.parse_args(argv)
    if not args.list.is_file():
        parser.error(f"list file not found: {args.list}")
    if args.policy is not None and not args.policy.is_file():
        parser.error(f"policy file not found: {args.policy}")
    if args.registry_dir is not None and not args.registry_dir.is_dir():
        parser.error(f"--registry-dir is not a folder: {args.registry_dir}")
    registry_dir = args.registry_dir.resolve() if args.registry_dir else None

    # Everything is checked before the first scan: the list, the policies, the dataset.
    try:
        rows = parse_list(args.list, args.policy)
        if args.deep:
            rows = [BatchRow(r.line, r.spec, r.policy, "deep") for r in rows]
        check_policies(rows)
        load_done(args.dataset)
    except BatchError as exc:
        parser.error(str(exc))

    try:
        written, skipped = run_batch(rows, args.dataset, registry_dir, args.inputs, args.retry_incomplete)
    except BatchStopped as exc:
        if exc.exit_code == INTERRUPTED_EXIT:
            print(f"\nstopped: {exc.written} rows written; run the same command to resume", file=sys.stderr)
        else:
            print(f"{exc}\nstopped: {exc.written} rows written; run the same command to resume",
                  file=sys.stderr)
        sys.exit(exc.exit_code)
    done = load_done(args.dataset)
    missing = [r for r in rows if row_key(str(r.spec), policy_sha256(r.policy), r.depth, args.inputs) not in done]
    print(f"\nbatch: {written} rows written, {skipped} skipped, dataset {args.dataset}")
    sys.exit(client.EXIT_CODES["INCOMPLETE"] if missing else 0)
