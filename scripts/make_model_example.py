"""Regenerate docs/research/model-example/ (#275): the model comparison, start to end, on our own test packages.

Needs Docker and the sandbox image, like make_research_example.py; run by hand, not in CI:

    docker build -t sandglass-sandbox .
    uv run python scripts/make_model_example.py

No model is called: the 12 answers in raw/hand-written/ were written by hand,
to show every outcome. This script makes the same calls as the commands of
docs/research/model-comparison-runbook.md, in the same order:

1. The normal quick scans under no_network.v1 with --inputs minimal, schema
   and described, and one deep scan of every server that started.
2. scripts/model_answers.py prompts, with the package files of the local test registry.
3. (The answers: already there, by hand.)
4. scripts/model_answers.py record.
5. The batch of list.txt: every server with every different proposal.
6. sandglass policy-score for every line of policy-scores.txt.
7. scripts/analyze_dataset.py with --answers and --policy-scores.

Everything it writes is committed, with paths relative to the project; the
reports and traces themselves stay in reports/ (not committed).
"""

import importlib.util
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

from sandglass import PROJECT_ROOT, batch, policy_score

EXAMPLE = Path("docs/research/model-example")  # relative: the paths in list.txt are committed
POLICY = Path("policies/templates/no_network.v1.yaml")
WRITTEN = ("prompts", "prompts.jsonl", "files", "answers.jsonl", "list.txt", "policy-scores.txt", "dataset.jsonl",
           "scores.jsonl", "analysis")


def _load(name: str):
    """A script of scripts/ as a module."""
    spec = importlib.util.spec_from_file_location(name, PROJECT_ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_fixtures = _load("check_fixtures")
make_examples = _load("make_examples")
analyze_dataset = _load("analyze_dataset")
model_answers = _load("model_answers")


def main() -> int:
    os.chdir(PROJECT_ROOT)
    check_fixtures.build_test_packages()
    for name in WRITTEN:
        path = EXAMPLE / name
        shutil.rmtree(path) if path.is_dir() else path.unlink(missing_ok=True)

    dataset = EXAMPLE / "dataset.jsonl"
    servers = batch.parse_list(EXAMPLE / "servers.txt", POLICY)
    for mode in ("minimal", "schema", "described"):
        batch.run_batch(servers, dataset, check_fixtures.TEST_REGISTRY, mode)
    started = {row["package"] for row in batch.read_dataset(dataset) if row["verdict"] != "INCOMPLETE"}
    deep = [batch.BatchRow(r.line, r.spec, r.policy, "deep") for r in servers if str(r.spec) in started]
    batch.run_batch(deep, dataset, check_fixtures.TEST_REGISTRY)

    with tempfile.TemporaryDirectory() as tmp:  # one folder with every package file
        for kind in ("npm", "pypi"):
            for path in (check_fixtures.TEST_REGISTRY / kind).iterdir():
                shutil.copy(path, tmp)
        model_answers.make_prompts(dataset, Path(tmp), EXAMPLE)
    model_answers.record(dataset, EXAMPLE, POLICY)
    batch.run_batch(batch.parse_list(EXAMPLE / "list.txt"), dataset, check_fixtures.TEST_REGISTRY)
    for line in (EXAMPLE / "policy-scores.txt").read_text(encoding="utf-8").splitlines():
        policy, report = line.split("\t")
        batch.append_row(EXAMPLE / "scores.jsonl", policy_score.score(Path(policy), Path(report)))

    # Only now, with the reports read: no path of this machine is committed.
    for name in ("dataset.jsonl", "scores.jsonl"):
        rows = [json.loads(line) for line in (EXAMPLE / name).read_text(encoding="utf-8").splitlines()]
        (EXAMPLE / name).write_text("".join(json.dumps(make_examples.relative_paths(row)) + "\n" for row in rows),
                                    encoding="utf-8")
    scores = EXAMPLE / "policy-scores.txt"
    scores.write_text(make_examples.relative_paths(scores.read_text(encoding="utf-8")), encoding="utf-8")
    return analyze_dataset.main([str(dataset), "--out", str(EXAMPLE / "analysis"), "--no-charts", "--answers",
                                 str(EXAMPLE / "answers.jsonl"), "--policy-scores", str(EXAMPLE / "scores.jsonl")])


if __name__ == "__main__":
    sys.exit(main())
