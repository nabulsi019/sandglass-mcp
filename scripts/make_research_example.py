"""Regenerate docs/research/example/ (#208): an example dataset of our own test packages, and its analysis.

Needs Docker and the sandbox image, like make_examples.py; run by hand, not in CI:

    docker build -t sandglass-sandbox .
    uv run --group research python scripts/make_research_example.py

What it does:
1. Builds the local test registry (test_packages/dist) and runs
   `sandglass batch` on docs/research/example/list.txt into a temporary
   dataset: our own test packages only, quick under no_network.v1 and
   read_only_folder.v1, deep under read_only_folder.v1.
2. Checks every quick read_only_folder.v1 row's verdict against
   check_fixtures.EXPECTED_SCANS and EXPECTED_PLANTER_SCANS (the packages
   they name; postmark is pinned only under listed_domains_only.v1, so its
   rows here aren't checked). If one differs it stops and writes nothing.
3. Makes every row shareable with make_examples.relative_paths (host paths
   inside the project become relative to it) and writes
   docs/research/example/dataset.jsonl. Everything else (scanned_at,
   durations, image_digest) stays the run's real value.
4. Runs scripts/analyze_dataset.py on it with categories.csv, into the same folder.

The reports themselves stay in reports/ (not committed): the dataset's
`report` column points at nothing in the repository. `image_digest` is the
local id of the image on the machine that ran this (`image_kind` "local"):
building the image from this repository gives another one.
"""

import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path

from sandglass import PROJECT_ROOT, batch

EXAMPLE_DIR = PROJECT_ROOT / "docs" / "research" / "example"
LIST = EXAMPLE_DIR / "list.txt"
CATEGORIES = EXAMPLE_DIR / "categories.csv"
DATASET = EXAMPLE_DIR / "dataset.jsonl"
CHECKED_POLICY = "read_only_folder.v1.yaml"  # the template EXPECTED_SCANS was written for


def _load(name: str):
    """A script of scripts/ as a module (imported, never edited)."""
    spec = importlib.util.spec_from_file_location(name, PROJECT_ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_fixtures = _load("check_fixtures")
make_examples = _load("make_examples")
analyze_dataset = _load("analyze_dataset")


def expected_verdicts() -> dict[str, str]:
    """package spec -> the verdict check_fixtures.py pins under read_only_folder.v1."""
    want = {spec: verdict for spec, (verdict, _violations) in check_fixtures.EXPECTED_SCANS.items()}
    want |= {spec: entry[0] for spec, entry in check_fixtures.EXPECTED_PLANTER_SCANS.items()}
    return want


def verdict_failures(rows: list[dict]) -> list[str]:
    """Every quick read_only_folder.v1 row whose verdict isn't the pinned one."""
    want = expected_verdicts()
    failures = []
    for row in rows:
        if (row["depth"] == "quick" and Path(row["policy"]).name == CHECKED_POLICY
                and row["package"] in want and row["verdict"] != want[row["package"]]):
            failures.append(f"{row['package']}: {row['verdict']}, expected {want[row['package']]}")
    return failures


def main() -> int:
    os.chdir(PROJECT_ROOT)  # the list's policy paths are relative to the project
    check_fixtures.build_test_packages()
    rows = batch.parse_list(LIST)
    batch.check_policies(rows)
    with tempfile.TemporaryDirectory() as tmp:
        dataset = Path(tmp) / "dataset.jsonl"
        batch.run_batch(rows, dataset, check_fixtures.TEST_REGISTRY)
        written = batch.read_dataset(dataset)

    print("\n===== research example =====")
    failures = verdict_failures(written)
    if len(written) != len(rows):
        failures.append(f"expected {len(rows)} dataset rows, got {len(written)}")
    if failures:
        for line in failures:
            print("FAIL", line)
        print("docs/research/example/ not written")
        return 1

    # One JSON line per row, as batch.append_row writes them.
    DATASET.write_text("".join(json.dumps(make_examples.relative_paths(row)) + "\n" for row in written),
                       encoding="utf-8")
    print(f"wrote {DATASET.relative_to(PROJECT_ROOT)} ({len(written)} rows)")
    return analyze_dataset.main([str(DATASET.relative_to(PROJECT_ROOT)), "--out",
                                 str(EXAMPLE_DIR.relative_to(PROJECT_ROOT)), "--categories",
                                 str(CATEGORIES.relative_to(PROJECT_ROOT))])


if __name__ == "__main__":
    sys.exit(main())
