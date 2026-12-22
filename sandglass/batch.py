"""`sandglass batch` (#205): scan a list of packages, one row per scan in one dataset file.

    uv run sandglass batch LIST [--policy P] [--deep] [--dataset PATH]
                                [--registry-dir DIR] [--inputs MODE] [--retry-incomplete]
    uv run sandglass batch export DATASET.jsonl [--output OUT.csv]

The list file has one scan per line, up to 4 columns separated by spaces:

    SPEC [POLICY|-] [quick|deep] [INPUTS.json]

e.g. `npm:sandglass-test-notes@1.0.0 policies/templates/no_network.v1.yaml deep`.
Blank lines and `#` comments are skipped. A missing policy (or `-`) means
--policy; a missing depth means quick; --deep makes every row deep. One
server under two policies is two lines.

INPUTS.json (#275) is a file of tool inputs proposed outside Sandglass, as for
`sandglass scan --inputs-file`: the scan runs as without it and alone decides
the verdict, then a separate run makes the proposed calls. That run's numbers
are the row's `proposed` field, and the proposals' sha256 is part of the key.
Quick rows only. The file is read once, before the first scan.

Every row is checked before any Docker call (exit 2 with the line number).
Then the scans run one after another through client.run_scan(), exactly as
`sandglass scan` runs them, and every report (CLEAN, VIOLATIONS or
INCOMPLETE) becomes one JSON line appended to the dataset (JSON Lines:
one JSON object per line). The verdict is the report's, never changed here.

Resume: a row whose key (KEY_FIELDS: spec, policy sha256, depth, inputs,
Sandglass version, sandbox image, proposals) already has a row in the dataset is
skipped, so running the same command again carries on where it stopped. An
edited policy has a new sha256, so it is scanned again; so is everything
after a new Sandglass version or a rebuilt image (#264).
With --retry-incomplete, a row whose LATEST dataset row is INCOMPLETE, or
whose proposed-inputs run did not complete, is scanned again and a new row appended (the analysis uses the latest row per
key); the new row's `retries` says how many rows of its key came before it.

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

from sandglass import __version__, client, exercise, outside_input, policy_score, sandbox, scan, score
from sandglass.compare import COVERAGE_KEYS, COVERAGE_STATUSES, PHASES, _call_row
from sandglass.inputs import DEFAULT_MODE, MODES, ProposalError, load_proposals_file
from sandglass.policy import PolicyError, check_scan_paths
from sandglass.text import terminal
# violation_type, VIOLATION_TYPES and LINK_REASON moved to score.py (#209);
# imported here so batch.violation_type and the others keep working.
from sandglass.score import LINK_REASON, VIOLATION_TYPES, entry_key, violation_type  # noqa: F401

# The dataset's row format. #209 made it 2: `score` is filled in and
# `score_formula` is a new field (and CSV column). #264 made it 3: which image
# ran the scan (`image_digest`, `image_kind`) and `retries`; #272 added
# `exercise`, #273 `policy_score`, and #275 the proposals and the entries. Rows of every
# version can be read, so no file has to be migrated: a schema-1 row keeps
# score null, and a row before schema 3 has no image recorded.
# A new score formula means a new schema too.
# Schema 3 is open until v0.9.0 is tagged: #272, #273 and #275 append their
# fields at the end, and never rename or move one. After the tag, any change is 4.
# A schema-3 row without one of those fields reads as "not recorded".
SCHEMA = 3
READABLE_SCHEMAS = (1, 2, 3)

# Every row's fields, in this order (docs/usage.md explains each one).
ROW_FIELDS = (
    "schema", "package", "ecosystem", "name", "version",
    "policy", "policy_name", "policy_sha256", "depth", "inputs",
    "verdict", "incomplete_reasons",
    "violations_total", "violation_entries", "violations_by_type", "violations_by_phase",
    "domains", "domains_not_allowed", "dns_names", "programs", "install_programs",
    "coverage", "stability", "observation_events", "durations", "environment",
    "sandglass_version", "scanned_at", "report", "score", "score_formula",
    "image_digest", "image_kind", "retries", "exercise", "policy_score",
    "entries", "entries_total", "proposed_sha256", "proposed",
)
# (#264) What makes two scans the same scan, for resuming. The version and the
# image are the "build" that made the row (build_label). proposed_sha256 (#275)
# is null without proposals, and missing (so null too) in an older row.
KEY_FIELDS = ("package", "policy_sha256", "depth", "inputs", "sandglass_version", "image_digest",
              "proposed_sha256")
# (#275) `entries` holds server-chosen text (paths, domains), so it has limits;
# `entries_total` says how many there were.
MAX_ENTRIES = 200
MAX_ENTRY_CHARS = 300
# The `proposed` field: what the separate proposed-inputs run did, never the
# scan. NOT_RUN: the server never ran, so the proposals didn't either.
NOT_RUN = "not run"
PROPOSED_FIELDS = ("status", "accepted", "refused", "tools_total", *exercise.ROW_NUMBERS, "entries", "entries_total")
UNRECORDED = "unrecorded"  # a build's missing part (rows before schema 3 have no image)
# violations_by_type always has VIOLATION_TYPES as keys, 0 when there are none.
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
    "exercise": exercise.ROW_NUMBERS,
    "policy_score": policy_score.NUMBERS,
    "proposed": PROPOSED_FIELDS,
}
# The CSV's columns: a dict field becomes one column per sub-key ("coverage.ran").
CSV_COLUMNS = tuple(f"{field}.{key}" if field in DICT_FIELDS else field
                    for field in ROW_FIELDS for key in DICT_FIELDS.get(field, (None,)))
# A spreadsheet runs a cell that starts with one of these as a formula. Server-
# chosen text (program paths, DNS names) reaches the CSV, so such a cell gets a
# leading ' and is shown as plain text.
FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r", "\n")

# Any multiarch triplet will do to check that a policy loads; the real one is
# asked from the image when the scan runs.
CHECK_MULTIARCH = "x86_64-linux-gnu"
INTERRUPTED_EXIT = 130  # the shell's code for Ctrl-C


class BatchError(ValueError):
    """A bad list file, policy or dataset (a usage error, exit 2)."""


class BatchStopped(Exception):
    """The batch stopped before its last row: `written` rows were written.
    `hint` says what running it again does."""

    def __init__(self, message: str, written: int, exit_code: int, hint: str = "run the same command to resume"):
        super().__init__(message)
        self.written = written
        self.exit_code = exit_code
        self.hint = hint


@dataclass(frozen=True)
class BatchRow:
    """One line of the list file, checked."""
    line: int
    spec: scan.PackageSpec
    policy: Path
    depth: str
    proposed: dict | None = None    # (#275) load_proposals_file()'s answer: read once, scanned as read
    inputs_file: str | None = None  # its file name, for the report's reproduce command


# ---------------------------------------------------------------------------
# The list file
# ---------------------------------------------------------------------------

DEEP_PROPOSED = "a row with an inputs file must be quick: proposed inputs are not run in deep scans"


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

        if len(columns) > 4:
            raise bad(f"expected SPEC [POLICY|-] [quick|deep] [INPUTS.json], got {len(columns)} columns")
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
            raise bad(terminal(exc)) from None
        depth = columns[2] if len(columns) > 2 else client.DEFAULT_DEPTH
        if depth not in client.DEPTHS:
            raise bad(f"depth must be quick or deep, got {depth!r}")
        proposed = inputs_file = None
        if len(columns) > 3:  # (#275)
            if depth == "deep":
                raise bad(DEEP_PROPOSED)
            try:
                proposed = load_proposals_file(columns[3])
            except ProposalError as exc:
                raise bad(terminal(f"inputs file {columns[3]}: {exc}")) from None
            inputs_file = Path(columns[3]).name
        rows.append(BatchRow(number, spec, policy, depth, proposed, inputs_file))
    return rows


def check_policies(rows: list[BatchRow]) -> None:
    """Load every distinct policy (per runtime) the way a scan will, before
    any Docker call: a broken policy is a usage error now, not after an hour."""
    for policy, runtime in dict.fromkeys((r.policy, "node" if r.spec.ecosystem == "npm" else "python")
                                         for r in rows):
        try:
            client._scan_policy(policy, client.PENDING_ENTRY, CHECK_MULTIARCH, runtime)
        except PolicyError as exc:
            raise BatchError(terminal(f"policy {policy}: {exc}")) from None


def policy_sha256(path: Path) -> str:
    """The sha256 of the policy file's bytes: an edited policy is a new key."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def key_of(row: dict) -> tuple:
    """A dataset row's key (KEY_FIELDS). A row before schema 3 has no image,
    so its key never equals a new scan's."""
    return tuple(row.get(field) for field in KEY_FIELDS)


def build_label(row: dict) -> str:
    """(#264) The build that made a row: "<Sandglass version>@<image digest>",
    "unrecorded" for a part the row doesn't have."""
    return f"{row.get('sandglass_version') or UNRECORDED}@{row.get('image_digest') or UNRECORDED}"


def count_builds(rows: list[dict]) -> dict[str, int]:
    """Build label -> how many of the rows it made, in the rows' order."""
    counts = {}
    for row in rows:
        counts[build_label(row)] = counts.get(build_label(row), 0) + 1
    return counts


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
        if row["schema"] >= 3 and not (sandbox.DIGEST_RE.fullmatch(str(row.get("image_digest")))
                                       and type(row.get("retries")) is int):
            # Without them the row would pass for one of an unrecorded build.
            raise BatchError(f"{path} line {number}: a schema-{row['schema']} row needs an image_digest "
                             "(sha256:...) and a retries count")
        rows.append(row)
    return rows


def latest_per_key(rows: list[dict]) -> dict[tuple, dict]:
    """The LATEST row of every key (a later row of the same key, e.g. a
    retried INCOMPLETE, replaces an earlier one)."""
    return {key_of(row): row for row in rows}


def load_done(path: Path) -> dict[tuple, dict]:
    """The latest row of every key in the dataset file."""
    return latest_per_key(read_dataset(path, trim=True))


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


def _programs(report: dict, install: bool) -> list[str]:
    """The paths of the programs run in (or outside) the install phase,
    without the ones the report explains (a baseline or Sandglass's helpers)."""
    return sorted({p["path"] for p in report.get("programs", [])
                   if p.get("note") is None and (p.get("phase") == "install") == install})


def row_from_report(report: dict, spec: str, policy_path: Path, policy_sha: str, host: dict,
                    image: dict, retries: int = 0, scored: dict | None = None,
                    proposed_sha: str | None = None) -> dict:
    """One dataset row (ROW_FIELDS, in order) from one scan report.

    `image` is sandbox.image_identity()'s answer, `retries` how many rows the
    key already has, `scored` own_policy_score()'s numbers (#273),
    `proposed_sha` the proposals' sha256 (#275; None without an inputs file).
    The rest only reads the report: the verdict and every count are the
    report's own.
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
        # (#209) The finding score, worked out again from the report (so an
        # older report without a "score" key gets one too); null if INCOMPLETE.
        "score": score.finding_score(report)["value"],
        "score_formula": score.FORMULA,
        "image_digest": image["digest"],
        "image_kind": image["kind"],
        "retries": retries,
        # (#272) How many tools and calls ran, needed setup, rejected the input...
        "exercise": exercise.row_numbers(report),
        "policy_score": scored,  # (#273) null if it couldn't be scored, e.g. INCOMPLETE
        **report_entries(violations, report.get("violation_groups", [])),  # (#275)
        "proposed_sha256": proposed_sha,
        "proposed": proposed_numbers(report) if proposed_sha else None,
    }
    return {field: row[field] for field in ROW_FIELDS}


def report_entries(violations: list[dict], groups: list[dict]) -> dict:
    """(#275) What a run did outside the policy, as distinct "phase: label"
    texts, the entries the finding score counts (score.entry_key):
    {"entries": [...], "entries_total": n}. At most MAX_ENTRIES are kept, each
    at most MAX_ENTRY_CHARS characters ("..." at the end of a shortened one)."""
    keys = dict.fromkeys(entry_key(group, violations) for group in groups)
    texts = [f"{phase}: {label}" for label, phase in keys]
    short = [t if len(t) <= MAX_ENTRY_CHARS else t[:MAX_ENTRY_CHARS - 3] + "..." for t in texts]
    return {"entries": list(dict.fromkeys(short))[:MAX_ENTRIES], "entries_total": len(texts)}


def proposed_numbers(report: dict) -> dict:
    """(#275) The row's `proposed` field (PROPOSED_FIELDS), from the report's
    proposed-inputs run alone. Its tools are classed by #272's own rules."""
    record = (report.get("outside_input") or {}).get("proposed_inputs")
    if record is None:  # the server never ran
        return {**dict.fromkeys(PROPOSED_FIELDS), "status": NOT_RUN}
    run = record["run"]
    session = {"tools": [{"name": row["tool"]} for row in run["coverage"]["tools"]], "calls": run["exercised"]}
    numbers = exercise.row_numbers({"exercise": exercise.exercise(session, lambda c: _call_row(c)["status"])})
    return {"status": run["status"], "accepted": sum(record["accepted"].values()), "refused": len(record["refused"]),
            "tools_total": len(session["tools"]), **numbers,
            **report_entries(run["violations"], run["violation_groups"])}


def retry(row: dict) -> bool:
    """Does --retry-incomplete scan this row again? An INCOMPLETE scan, or
    (#275) a proposed-inputs run that did not complete."""
    return (row["verdict"] == "INCOMPLETE"
            or (row.get("proposed") or {}).get("status") == outside_input.NOT_COMPLETED)


def own_policy_score(policy: Path, sha: str, report: dict) -> dict | None:
    """(#273) The numbers of the row's own policy against its own report
    (policy_score.NUMBERS), or None. Never stops the batch: the scan is done
    and its row is written either way."""
    if report["verdict"] == "INCOMPLETE":
        return None  # never scored; no note, the row says INCOMPLETE
    try:
        line = policy_score.score(policy, client.report_path(report))
        problem = line["error"] or (None if line["policy_sha256"] == sha else "the policy file changed during the scan")
    except Exception as exc:  # e.g. the report file is gone
        problem = type(exc).__name__
    if problem:
        print(f"note: no policy score for this row: {terminal(problem)}", file=sys.stderr)
        return None
    return line["numbers"]


# ---------------------------------------------------------------------------
# Running the batch
# ---------------------------------------------------------------------------

def run_batch(rows: list[BatchRow], dataset: Path, registry_dir: Path | None = None,
              inputs_mode: str = DEFAULT_MODE, retry_incomplete: bool = False) -> tuple[int, int]:
    """Scan the rows in order, one at a time; append one dataset row per
    report. Returns (rows written, rows skipped because the dataset has them).

    Raises BatchStopped if a sandbox error, a policy error, a changed image
    or Ctrl-C stops the batch; the rows written so far stay in the dataset.

    (#264) The image is part of every key, so Docker is asked for it before
    the first row, even if every row turns out to be skipped.
    """
    existing = read_dataset(dataset, trim=True)
    done = latest_per_key(existing)
    host = host_info()
    written = skipped = 0
    keys = []
    try:
        sandbox.ensure_image()  # may pull the published image, or say how to build it
        image = sandbox.image_identity()
        build = {"sandglass_version": __version__, "image_digest": image["digest"]}
        others = [r for r in existing if build_label(r) != build_label(build)]
        if others:
            print(f"note: {dataset}: {len(others)} rows were made by another Sandglass version or image "
                  f"({', '.join(count_builds(others))}). They stay in the file, but don't count as done "
                  f"for this one ({build_label(build)}).", file=sys.stderr)
        for row in rows:
            sha = policy_sha256(row.policy)
            proposed_sha = row.proposed["sha256"] if row.proposed else None
            key = key_of({"package": str(row.spec), "policy_sha256": sha, "depth": row.depth,
                          "inputs": inputs_mode, **build, "proposed_sha256": proposed_sha})
            keys.append(key)
            latest = done.get(key)
            if latest is not None and not (retry_incomplete and retry(latest)):
                print(f"skip {row.spec} ({row.policy.name}, {row.depth}): already in the dataset, "
                      f"{latest['verdict']}")
                skipped += 1
                continue
            print(f"\n===== batch: {row.spec} ({row.policy.name}, {row.depth}) =====")
            try:
                report = client.run_scan(row.spec, row.policy, registry_dir, inputs_mode=inputs_mode,
                                         **client.depth_argument(row.depth),
                                         **client.proposed_argument(row.proposed, Path(row.inputs_file or "")))
            except PolicyError as exc:
                raise BatchStopped(terminal(f"policy {row.policy}: {exc}"), written, 2) from None
            now = sandbox.image_identity()
            if now != image:  # rebuilt or replaced meanwhile: which one ran this scan is unknown
                raise BatchStopped(
                    f"the sandbox image changed during the batch, from {image['digest']} ({image['kind']}) to "
                    f"{now['digest']} ({now['kind']}); no row was written for {row.spec}",
                    written, client.EXIT_CODES["INCOMPLETE"],
                    hint="this is not a resume: with the new image, the same command scans every row again")
            new = row_from_report(report, str(row.spec), row.policy, sha, host, image,
                                  retries=latest["retries"] + 1 if latest else 0,
                                  scored=own_policy_score(row.policy, sha, report), proposed_sha=proposed_sha)
            append_row(dataset, new)
            done[key] = new
            written += 1
    except sandbox.SandboxError as exc:
        raise BatchStopped(terminal(f"Sandbox error: {exc}"), written, client.EXIT_CODES["INCOMPLETE"]) from None
    except KeyboardInterrupt:
        # Ctrl-C during a scan or between two: the rows written so far stay.
        raise BatchStopped("interrupted", written, INTERRUPTED_EXIT) from None
    # Read the file back: every list row must have its row, for the image this batch ran with.
    on_disk = load_done(dataset)
    missing = sum(key not in on_disk for key in keys)
    if missing:
        raise BatchStopped(f"{missing} rows of the list have no row in {dataset}", written,
                           client.EXIT_CODES["INCOMPLETE"])
    return written, skipped


# ---------------------------------------------------------------------------
# CSV export
# ---------------------------------------------------------------------------

def _cell(value) -> str:
    """One CSV cell: null empty, a list joined with ";", a formula start
    escaped, in every item of a list too (#259: a spreadsheet that separates
    on ";" would split the list into cells)."""
    if value is None:
        return ""
    if isinstance(value, list):
        return ";".join(_cell(item) for item in value)
    text = str(value)
    return "'" + text if text.startswith(FORMULA_STARTS) else text


def write_csv(rows: list[dict], out: Path) -> None:
    """The rows as CSV, CSV_COLUMNS in order (a dict field one column per key)."""
    with open(out, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, quoting=csv.QUOTE_ALL)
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
    builds = count_builds(rows)
    print(f"builds in it (Sandglass version and image): {len(builds)}: "
          + ", ".join(f"{label} ({count})" for label, count in builds.items()))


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
    parser.add_argument("list", type=Path, help="the list file: SPEC [POLICY|-] [quick|deep] [INPUTS.json] per line")
    parser.add_argument("--policy", type=Path, help="the policy for rows that name none (or '-')")
    parser.add_argument("--deep", action="store_true", help="make every row a deep scan")
    parser.add_argument("--dataset", type=Path, default=client.REPORTS_DIR / "dataset.jsonl",
                        help="the dataset file (default: reports/dataset.jsonl)")
    parser.add_argument("--registry-dir", type=Path,
                        help="a local folder of test packages (e.g. test_packages/dist)")
    parser.add_argument("--inputs", choices=MODES, default=DEFAULT_MODE,
                        help=f"how each tool's input is built, for every row (default: {DEFAULT_MODE})")
    parser.add_argument("--retry-incomplete", action="store_true",
                        help="scan again the rows whose latest dataset row is INCOMPLETE, or whose "
                             "proposed-inputs run did not complete")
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
            for r in rows:
                if r.proposed:
                    raise BatchError(f"{args.list.name} line {r.line}: {DEEP_PROPOSED}")
            rows = [BatchRow(r.line, r.spec, r.policy, "deep") for r in rows]
        check_policies(rows)
        load_done(args.dataset)
    except BatchError as exc:
        parser.error(str(exc))

    try:
        written, skipped = run_batch(rows, args.dataset, registry_dir, args.inputs, args.retry_incomplete)
    except BatchStopped as exc:
        if exc.exit_code == INTERRUPTED_EXIT:
            print(f"\nstopped: {exc.written} rows written; {exc.hint}", file=sys.stderr)
        else:
            print(f"{exc}\nstopped: {exc.written} rows written; {exc.hint}", file=sys.stderr)
        sys.exit(exc.exit_code)
    print(f"\nbatch: {written} rows written, {skipped} skipped, dataset {args.dataset}")
    sys.exit(0)
