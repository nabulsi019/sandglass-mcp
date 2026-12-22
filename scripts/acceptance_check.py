"""Checks for scripts/acceptance.sh (#195): one small command per check.

    python3 -I scripts/acceptance_check.py version  <pyproject.toml>
    python3 -I scripts/acceptance_check.py git-key  <check_fixtures.py> <owner/repo>
    python3 -I scripts/acceptance_check.py report   <report.json> <VERDICT>
    python3 -I scripts/acceptance_check.py diff     <diff.json>
    python3 -I scripts/acceptance_check.py pdf      <file.pdf>
    python3 -I scripts/acceptance_check.py inside   <path> <folder>
    python3 -I scripts/acceptance_check.py batch    <dataset.jsonl> <dataset.csv>
    python3 -I scripts/acceptance_check.py policy-score <scores.jsonl>

Standard library only, and it never imports sandglass or check_fixtures.py:
the acceptance test must judge the installed wheel's output, not the
checkout's code. Each command prints what it found and exits 1 with the
reason if the result is wrong.
"""

import ast
import csv
import json
import sys
import tomllib
from pathlib import Path

# (#29) The postmark-style diff: exactly this record added, nothing removed.
# The same record as EXPECTED_POSTMARK_DIFF in check_fixtures.py, as
# (category, phase, kind, target, outcome).
POSTMARK_ADDED = {("network", "tool-call", "request", "POST copy.example:80", "not allowed")}
DIFF_FIELDS = ("phase", "kind", "target", "outcome")  # one diff record (sandglass/diff.py FIELDS)

# (#255) The batch step: one dataset row per package, with this verdict.
# The same verdicts as EXPECTED_BATCH in check_fixtures.py.
BATCH_VERDICTS = {
    "pypi:sandglass-test-notes@1.0.0": "CLEAN",
    "npm:sandglass-test-postinstall@1.0.0": "VIOLATIONS",
}
BATCH_SCHEMA = 3  # the dataset row format since #264 (docs/usage.md, "The row")

# (#277) The policy-score step: the postmark 2.0.0 run did exactly one thing
# its policy doesn't allow, the request to copy.example. The same count as
# EXPECTED_POLICY_SCORES in check_fixtures.py.
POLICY_SCORE_OUTSIDE = {"outside_domains": 1}


def fail(message: str) -> None:
    print(f"FAIL: {message}")
    sys.exit(1)


def version(pyproject: Path) -> str:
    """The one version number, from pyproject.toml."""
    with open(pyproject, "rb") as f:
        return tomllib.load(f)["project"]["version"]


def git_key(check_fixtures: Path, repo: str) -> str:
    """The commit of the CLEAN `github:<repo>@<commit>` key of EXPECTED_GIT_SCANS,
    read from check_fixtures.py's source with ast (never imported, never
    hard-coded here)."""
    tree = ast.parse(check_fixtures.read_text(encoding="utf-8"))
    for node in tree.body:
        if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict)
                and any(isinstance(t, ast.Name) and t.id == "EXPECTED_GIT_SCANS" for t in node.targets)):
            for key, value in zip(node.value.keys, node.value.values):
                spec = key.value if isinstance(key, ast.Constant) else None
                verdict = value.elts[0].value if isinstance(value, ast.Tuple) and value.elts else None
                if isinstance(spec, str) and spec.startswith(f"github:{repo}@") and verdict == "CLEAN":
                    return spec.split("@", 1)[1]
    fail(f"no CLEAN github:{repo}@<commit> key in EXPECTED_GIT_SCANS of {check_fixtures}")


def report(path: Path, want: str) -> None:
    """The JSON report's verdict is `want`."""
    r = json.loads(path.read_text(encoding="utf-8"))
    print(f"{path.name}: verdict {r.get('verdict')}, {len(r.get('violations', []))} violations")
    if r.get("verdict") != want:
        fail(f"{path.name}: expected verdict {want}, got {r.get('verdict')} "
             f"(reasons: {r.get('incomplete_reasons')})")


def diff_records(d: dict, which: str) -> set:
    return {(category, *(record[f] for f in DIFF_FIELDS))
            for category, records in d[which].items() for record in records}


def diff(path: Path) -> None:
    """The postmark diff: exactly POSTMARK_ADDED added, nothing removed."""
    d = json.loads(path.read_text(encoding="utf-8"))
    added, removed = diff_records(d, "added"), diff_records(d, "removed")
    print(f"{path.name}: added {sorted(added)}, removed {sorted(removed)}")
    if added != POSTMARK_ADDED or removed:
        fail(f"{path.name}: expected added {sorted(POSTMARK_ADDED)} and nothing removed")


def pdf(path: Path) -> None:
    """A real PDF: the file exists and starts with %PDF."""
    try:
        with open(path, "rb") as f:
            head = f.read(4)
    except OSError as exc:
        fail(f"no PDF at {path}: {exc}")
    print(f"{path.name}: {path.stat().st_size} bytes, starts with {head!r}")
    if head != b"%PDF":
        fail(f"{path.name} doesn't start with %PDF")


def inside(path: Path, folder: Path) -> None:
    """(#237) `path` exists and is inside `folder`, both by their real paths:
    on macOS /var is a symlink to /private/var, so comparing them as text
    can say no for the same folder."""
    real_path, real_folder = path.resolve(), folder.resolve()
    print(f"{real_path} in {real_folder}?")
    if not real_path.exists():
        fail(f"{real_path} doesn't exist")
    if not real_path.is_relative_to(real_folder):  # whole path parts: venv2 isn't in venv
        fail(f"{real_path} isn't inside {real_folder}")


def batch(dataset: Path, csv_path: Path) -> None:
    """(#255) The batch step's dataset: exactly one schema-3 row per package
    of BATCH_VERDICTS, with its verdict; and its CSV export: a header and
    one line per row."""
    rows = [json.loads(line) for line in dataset.read_text(encoding="utf-8").splitlines() if line.strip()]
    got = {row.get("package"): (row.get("schema"), row.get("verdict")) for row in rows}
    print(f"{dataset.name}: {len(rows)} rows: {got}")
    if len(rows) != len(BATCH_VERDICTS):
        fail(f"{dataset.name}: expected {len(BATCH_VERDICTS)} rows, found {len(rows)}")
    want = {spec: (BATCH_SCHEMA, verdict) for spec, verdict in BATCH_VERDICTS.items()}
    if got != want:
        fail(f"{dataset.name}: expected {want}")
    with open(csv_path, newline="", encoding="utf-8") as f:
        lines = list(csv.reader(f))  # csv.reader: a quoted newline in a cell stays one line
    print(f"{csv_path.name}: {len(lines)} lines")
    if len(lines) != len(BATCH_VERDICTS) + 1:
        fail(f"{csv_path.name}: expected {len(BATCH_VERDICTS) + 1} lines (a header and one per row), "
             f"found {len(lines)}")


def policy_score(path: Path) -> None:
    """(#277) The file `sandglass policy-score --output` wrote: one line, scored,
    with exactly POLICY_SCORE_OUTSIDE outside the policy."""
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(lines) != 1:
        fail(f"{path.name}: expected 1 line, found {len(lines)}")
    status, numbers = lines[0].get("status"), lines[0].get("numbers") or {}  # numbers: null unless scored
    outside = {name: n for name, n in numbers.items() if name.startswith("outside_") and n}
    print(f"{path.name}: {status}, outside the policy: {outside}")
    if status != "scored" or outside != POLICY_SCORE_OUTSIDE:
        fail(f"{path.name}: expected scored with {POLICY_SCORE_OUTSIDE}")


def main(argv: list[str]) -> int:
    command, args = (argv[0], argv[1:]) if argv else ("", [])
    if command == "version" and len(args) == 1:
        print(version(Path(args[0])))
    elif command == "git-key" and len(args) == 2:
        print(git_key(Path(args[0]), args[1]))
    elif command == "report" and len(args) == 2:
        report(Path(args[0]), args[1])
    elif command == "diff" and len(args) == 1:
        diff(Path(args[0]))
    elif command == "pdf" and len(args) == 1:
        pdf(Path(args[0]))
    elif command == "inside" and len(args) == 2:
        inside(Path(args[0]), Path(args[1]))
    elif command == "batch" and len(args) == 2:
        batch(Path(args[0]), Path(args[1]))
    elif command == "policy-score" and len(args) == 1:
        policy_score(Path(args[0]))
    else:
        print("\n".join(__doc__.strip().splitlines()[2:10]), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
