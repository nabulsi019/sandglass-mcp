"""scripts/analyze_dataset.py (#208): tables, summary, outliers and charts of a dataset.

No Docker: rows are built by make_row. The chart tests need matplotlib
(`uv sync --group research`) and are skipped without it.
"""

import csv
import importlib.util
import json
import re

import pytest

from sandglass import PROJECT_ROOT, batch
from sandglass.compare import PHASES
from sandglass.exercise import ROW_NUMBERS
from sandglass.policy_score import NUMBERS

spec = importlib.util.spec_from_file_location("analyze_dataset", PROJECT_ROOT / "scripts" / "analyze_dataset.py")
analyze = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analyze)

EXAMPLE = PROJECT_ROOT / "docs" / "research" / "example"
TABLES = ("verdict_mix", "exercise", "behaviour_vs_policy", "policy_score", "quick_vs_deep", "coverage", "rows", "incomplete", "outliers")
# A host home folder (as in test_examples): /Users/..., /root/..., or /home/... other than the decoy
# home /home/user and its own entries (#176).
HOST_HOME_RE = re.compile(
    r"/Users/|/root/|/home/(?!user(?![\w./-])"
    r"|user/\.(?:aws|ssh|env|npmrc|kube|claude|codex|cursor|git-credentials|node_modules|node_libraries)(?![\w.-]))")


IMAGE = "sha256:" + "a" * 64
BUILD = f"0.9.0@{IMAGE}"
# (#264) A row from before schema 3: no image and no retries recorded.
OLD = {"schema": 2, "sandglass_version": "0.8.0", "image_digest": None, "image_kind": None, "retries": None}


def tools(say_error: int = 0, **classes) -> dict:
    """(#272) A row's `exercise` field: tools per class; the calls stay 0."""
    return {**dict.fromkeys(ROW_NUMBERS, 0), "rules": 1, "tools_say_error": say_error,
            **{f"tools_{name}": n for name, n in classes.items()}}


def covered(ran: int, total: int) -> dict:
    """A row's `coverage` field: `ran` of `total` tools ran, the others returned an error."""
    return {"ran": ran, "returned_error": total - ran, "failed": 0, "timed_out": 0, "not_called": 0,
            "skipped": 0, "total": total, "calls": None}


def make_row(**overrides) -> dict:
    """A schema-3 dataset row with every ROW_FIELDS key: a CLEAN quick scan."""
    row = dict.fromkeys(batch.ROW_FIELDS)
    row.update({
        "schema": 3, "package": "pypi:a@1.0", "policy": "policies/templates/no_network.v1.yaml",
        "policy_name": "no_network_v1", "policy_sha256": "sha1", "depth": "quick", "inputs": "described",
        "verdict": "CLEAN", "incomplete_reasons": [], "violations_total": 0, "violation_entries": 0,
        "violations_by_type": dict.fromkeys(batch.VIOLATION_TYPES, 0),
        "violations_by_phase": dict.fromkeys(PHASES, 0),
        "domains": [], "domains_not_allowed": [], "dns_names": [], "programs": [], "install_programs": [],
        "coverage": {"ran": 2, "returned_error": 0, "failed": 0, "timed_out": 0, "not_called": 0,
                     "skipped": 0, "total": 2, "calls": None},
        "score": 0, "score_formula": 1,
        "sandglass_version": "0.9.0", "image_digest": IMAGE, "image_kind": "local", "retries": 0,
        "exercise": tools(ran=2),
    })
    row.update(overrides)
    return row


def violating(vtype: str = "file_read", phase: str = "tool-call", **overrides) -> dict:
    """A VIOLATIONS row with one violation of `vtype` in `phase`."""
    values = {"verdict": "VIOLATIONS", "violations_total": 1, "score": 2,
              "violations_by_type": {**dict.fromkeys(batch.VIOLATION_TYPES, 0), vtype: 1},
              "violations_by_phase": {**dict.fromkeys(PHASES, 0), phase: 1}}
    return make_row(**{**values, **overrides})


def write_dataset(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def read_csv(path) -> list[dict]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def run(tmp_path, rows, categories=None, charts=False, name="out") -> tuple[int, object]:
    """Write the rows (and categories) and run the script's main; (exit code, out dir)."""
    dataset = write_dataset(tmp_path / "dataset.jsonl", rows)
    argv = [str(dataset), "--out", str(tmp_path / name)]
    if categories is not None:
        (tmp_path / "cats.csv").write_text("package,category\n" + "".join(
            f"{p},{c}\n" for p, c in categories.items()), encoding="utf-8")
        argv += ["--categories", str(tmp_path / "cats.csv")]
    if not charts:
        argv.append("--no-charts")
    return analyze.main(argv), tmp_path / name


# 1. A retried key: only the latest row counts.
def test_only_the_latest_row_of_a_key_counts(tmp_path):
    code, out = run(tmp_path, [make_row(verdict="INCOMPLETE", score=None), make_row(verdict="CLEAN")])
    assert code == 0
    assert read_csv(out / "verdict_mix.csv") == [
        {"policy_name": "no_network_v1", "depth": "quick", "CLEAN (exercised)": "1",
         "CLEAN (little or nothing exercised)": "0", "VIOLATIONS": "0", "INCOMPLETE": "0", "total": "1"}]
    assert "rows in the file: 2; latest row per key: 1" in (out / "summary.md").read_text(encoding="utf-8")


# 2. verdict_mix per policy and depth (quick before deep).
def test_verdict_mix_counts_per_policy_and_depth(tmp_path):
    rows = [make_row(package="pypi:a@1.0"), violating(package="pypi:b@1.0"),
            make_row(package="pypi:c@1.0", verdict="INCOMPLETE", score=None),
            make_row(package="pypi:a@1.0", depth="deep"),
            make_row(package="pypi:a@1.0", policy_name="other", policy_sha256="sha2")]
    _, out = run(tmp_path, rows)
    assert [(r["policy_name"], r["depth"], r["CLEAN (exercised)"], r["VIOLATIONS"], r["INCOMPLETE"], r["total"])
            for r in read_csv(out / "verdict_mix.csv")] == [
        ("no_network_v1", "quick", "1", "1", "1", "3"),
        ("no_network_v1", "deep", "1", "0", "0", "1"),
        ("other", "quick", "1", "0", "0", "1")]
    behaviour = read_csv(out / "behaviour_vs_policy.csv")[0]
    # (#264) The INCOMPLETE row is counted apart, not among the rows.
    assert (behaviour["rows"], behaviour["incomplete_left_out"], behaviour["rows_with_violations"],
            behaviour["file_read"], behaviour["phase_tool-call"]) == ("2", "1", "1", "1", "1")


# 3. Quick vs deep pairs.
def test_quick_vs_deep_pairs_and_deep_only_types(tmp_path):
    rows = [make_row(package="pypi:a@1.0"),
            violating(package="pypi:a@1.0", depth="deep", stability="stable", observation_events=0),
            make_row(package="pypi:b@1.0")]  # quick only: no pair
    _, out = run(tmp_path, rows)
    pairs = read_csv(out / "quick_vs_deep.csv")
    assert len(pairs) == 1
    pair = pairs[0]
    assert (pair["package"], pair["quick_verdict"], pair["deep_verdict"]) == ("pypi:a@1.0", "CLEAN", "VIOLATIONS")
    assert (pair["deep_only_types"], pair["stability"], pair["observation_events"]) == ("file_read", "stable", "0")
    assert (pair["quick_score"], pair["deep_score"]) == ("0", "2")
    assert "quick/deep pairs: 1; pairs whose verdict differs: 1" in (out / "summary.md").read_text(encoding="utf-8")


# 4. share_ran.
def test_coverage_share_ran(tmp_path):
    three_of_four = {"ran": 3, "returned_error": 1, "failed": 0, "timed_out": 0, "not_called": 0,
                     "skipped": 0, "total": 4, "calls": None}
    no_tools = {**three_of_four, "ran": 0, "returned_error": 0, "total": 0}
    rows = [make_row(package="pypi:a@1.0", coverage=None), make_row(package="pypi:b@1.0", coverage=no_tools),
            make_row(package="pypi:c@1.0", coverage=three_of_four)]
    _, out = run(tmp_path, rows)
    assert [r["share_ran"] for r in read_csv(out / "coverage.csv")] == ["", "", "0.75"]


# 5. The score cell.
def test_score_cells(tmp_path):
    schema_2_without = make_row(package="pypi:c@1.0", **OLD)
    del schema_2_without["score"]
    rows = [make_row(package="pypi:a@1.0", **{**OLD, "schema": 1}, score=None),
            make_row(package="pypi:b@1.0", **OLD, score=2),
            schema_2_without, make_row(package="pypi:d@1.0", **OLD, score=True)]
    _, out = run(tmp_path, rows)
    assert [r["score"] for r in read_csv(out / "rows.csv")] == ["", "2", "", ""]
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert "rows with a score: 1" in summary
    assert "schemas: 1: 1, 2: 3" in summary


# 6. Outliers.
def five(network: int, **overrides) -> list[dict]:
    """5 rows of category "notes": the first `network` of them with a network violation."""
    return [violating("network", package=f"pypi:n{i}@1.0", **overrides) if i < network
            else make_row(package=f"pypi:n{i}@1.0", **overrides) for i in range(5)]


def notes(rows) -> dict:
    return {r["package"]: "notes" for r in rows}


def test_one_of_five_is_an_outlier(tmp_path):
    rows = five(1)
    _, out = run(tmp_path, rows, notes(rows))
    assert read_csv(out / "outliers.csv") == [
        {"package": "pypi:n0@1.0", "category": "notes", "policy_name": "no_network_v1", "depth": "quick",
         "inputs": "described", "flag": "network", "rare_in_group": "1 of 5"}]


def test_two_of_five_is_not(tmp_path):
    rows = five(2)
    _, out = run(tmp_path, rows, notes(rows))
    assert read_csv(out / "outliers.csv") == []


def test_a_group_of_three_has_no_outliers(tmp_path):
    rows = five(1)[:3]
    _, out = run(tmp_path, rows, notes(rows))
    assert read_csv(out / "outliers.csv") == []


def test_uncategorised_rows_are_never_grouped(tmp_path):
    rows = five(1)
    _, out = run(tmp_path, rows, {})
    assert read_csv(out / "outliers.csv") == []
    assert {r["category"] for r in read_csv(out / "rows.csv")} == {"uncategorised"}


def test_incomplete_rows_are_left_out_of_groups(tmp_path):
    # Counted, the INCOMPLETE row would make it 2 of 5 (not rare); left out,
    # the group is 4 rows with 1 network row.
    rows = five(1)[:4] + [violating("network", package="pypi:n9@1.0", verdict="INCOMPLETE", score=None)]
    _, out = run(tmp_path, rows, notes(rows))
    assert [(r["package"], r["rare_in_group"]) for r in read_csv(out / "outliers.csv")] == [("pypi:n0@1.0", "1 of 4")]


# (#264) INCOMPLETE rows: one rule for every table, nothing lost.
def test_incomplete_rows_are_left_out_of_every_behaviour_table_and_listed_apart(tmp_path):
    # An INCOMPLETE scan that saw a violation: it must not vanish, nor be counted as behaviour.
    seen = violating("exec", package="pypi:x@1.0", verdict="INCOMPLETE", score=None, retries=2,
                     incomplete_reasons=["MCP session failed"], domains_not_allowed=["copy.example"],
                     report="reports/x.json")
    rows = [make_row(package="pypi:a@1.0"), seen, violating(package="pypi:x@1.0", depth="deep")]
    _, out = run(tmp_path, rows, {"pypi:x@1.0": "notes"})
    for name in ("rows", "coverage"):
        assert [(r["package"], r["depth"]) for r in read_csv(out / f"{name}.csv")] == [
            ("pypi:a@1.0", "quick"), ("pypi:x@1.0", "deep")], name
    assert read_csv(out / "quick_vs_deep.csv") == []  # its quick side is INCOMPLETE
    behaviour = {r["depth"]: r for r in read_csv(out / "behaviour_vs_policy.csv")}
    assert (behaviour["quick"]["rows"], behaviour["quick"]["incomplete_left_out"]) == ("1", "1")
    assert (behaviour["quick"]["exec"], behaviour["quick"]["rows_with_violations"]) == ("0", "0")
    assert (behaviour["deep"]["rows"], behaviour["deep"]["incomplete_left_out"]) == ("1", "0")
    assert [r["INCOMPLETE"] for r in read_csv(out / "verdict_mix.csv")] == ["1", "0"]
    assert read_csv(out / "incomplete.csv") == [
        {"package": "pypi:x@1.0", "category": "notes", "policy_name": "no_network_v1", "depth": "quick",
         "inputs": "described", "incomplete_reasons": "MCP session failed", "retries": "2",
         "tools_ran": "2", "tools_total": "2", "violations_total": "1", "file_read": "0", "file_write": "0",
         "exec": "1", "network": "0", "install": "0", "domain_not_allowed": "1", "report": "reports/x.json"}]
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert "INCOMPLETE rows: 1, " in summary and "with violations seen anyway: 1" in summary
    assert "rows retried at least once: 1" in summary
    assert "pairs left out because a side is INCOMPLETE: 1" in summary


# (#272) CLEAN (exercised) and CLEAN (little or nothing exercised) are never one number.
def test_clean_is_split_everywhere_and_never_pooled(tmp_path):
    little = {"coverage": covered(1, 3), "exercise": tools(ran=1, needed_setup=1, rejected_input=1)}
    rows = [make_row(package="pypi:a@1.0"),                                  # 2 of 2 ran
            make_row(package="pypi:b@1.0", coverage=covered(1, 2), exercise=tools(ran=1, returned_error=1)),  # half
            make_row(package="pypi:c@1.0", **little),
            make_row(package="pypi:d@1.0", coverage=covered(0, 0), exercise=tools()),  # listed no tools
            violating(package="pypi:e@1.0", **little),
            make_row(package="pypi:c@1.0", depth="deep")]
    _, out = run(tmp_path, rows)
    quick = read_csv(out / "verdict_mix.csv")[0]
    assert (quick["CLEAN (exercised)"], quick["CLEAN (little or nothing exercised)"], quick["VIOLATIONS"],
            quick["total"]) == ("2", "2", "1", "5")
    line = read_csv(out / "exercise.csv")[0]
    assert (line["rows"], line["VIOLATIONS (exercised)"], line["VIOLATIONS (little or nothing exercised)"],
            line["rows_not_recorded"]) == ("5", "0", "1", "0")
    assert (line["tools_ran"], line["tools_needed_setup"], line["tools_rejected_input"],
            line["tools_returned_error"]) == ("5", "2", "2", "1")
    levels = {(r["package"], r["depth"]): r["exercise"] for r in read_csv(out / "rows.csv")}
    assert levels["pypi:b@1.0", "quick"] == "exercised"
    assert levels["pypi:e@1.0", "quick"] == "little or nothing exercised"
    pair, = read_csv(out / "quick_vs_deep.csv")
    assert (pair["quick_exercise"], pair["deep_exercise"]) == ("little or nothing exercised", "exercised")
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert "- verdicts: CLEAN (exercised) 3, CLEAN (little or nothing exercised) 2, VIOLATIONS 1," in summary
    assert not re.search(r"CLEAN [\d|]", summary)  # no plain CLEAN count or column
    for name in TABLES:
        with open(out / f"{name}.csv", encoding="utf-8", newline="") as f:
            assert "CLEAN" not in next(csv.reader(f)), name


def test_rows_where_every_answer_was_an_error_text_are_shown(tmp_path):
    rows = [make_row(package="pypi:a@1.0", exercise=tools(ran=2, say_error=1)),  # 1 of 2 left: still exercised
            make_row(package="pypi:b@1.0", exercise=tools(ran=2, say_error=2))]
    _, out = run(tmp_path, rows)
    line, = read_csv(out / "exercise.csv")
    assert (line["CLEAN (exercised)"], line["of_those_little_without_error_answers"],
            line["tools_say_error"]) == ("2", "1", "3")
    assert "didn't count: 1; CLEAN (exercised) rows where that isn't recorded: 0" in (
        out / "summary.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("schema", [1, 2, 3])
def test_rows_without_the_exercise_field_are_split_but_not_recorded(tmp_path, schema):
    before = {} if schema == 3 else {**OLD, "schema": schema}
    old = [make_row(package=f"pypi:{name}@1.0", coverage=covered(ran, 2), **before)
           for name, ran in (("a", 2), ("b", 0))]
    for row in old:
        del row["exercise"]
    _, out = run(tmp_path, old)
    line, = read_csv(out / "exercise.csv")
    assert (line["CLEAN (exercised)"], line["CLEAN (little or nothing exercised)"],
            line["rows_not_recorded"]) == ("1", "1", "2")
    assert {line[k] for k in line if k.startswith(("tools_", "of_those"))} == {"not recorded"}
    assert "didn't count: not recorded; CLEAN (exercised) rows where that isn't recorded: 1" in (
        out / "summary.md").read_text(encoding="utf-8")


# (#273) Each row's own policy against its own run.
def test_policy_scores_are_added_up_and_unscored_rows_counted_apart(tmp_path):
    def numbers(**some):
        return {**dict.fromkeys(NUMBERS, 0), "rules": 1, **some}
    before_273 = make_row(package="pypi:d@1.0")
    del before_273["policy_score"]
    rows = [make_row(package="pypi:a@1.0", policy_score=numbers(outside_files=2, files_used=1, warnings=1)),
            make_row(package="pypi:b@1.0", policy_score=numbers(files_unused=1, files_used=1), coverage=covered(0, 3)),
            make_row(package="pypi:c@1.0"), before_273,
            make_row(package="pypi:e@1.0", verdict="INCOMPLETE", policy_score=None),
            make_row(package="pypi:f@1.0", depth="deep")]
    _, out = run(tmp_path, rows)
    quick, deep = read_csv(out / "policy_score.csv")
    assert (quick["rows"], quick["rows_exercised"], quick["rows_scored"], quick["rows_not_scored"],
            quick["rows_not_recorded"]) == ("4", "3", "2", "1", "1")
    assert (quick["outside_files"], quick["files_used"], quick["files_unused"], quick["warnings"]) == ("2", "2", "1", "1")
    assert (deep["rows_scored"], deep["rows_not_scored"], deep["outside_files"]) == ("0", "1", "")  # never 0


def test_a_policy_with_only_incomplete_rows_still_has_its_line(tmp_path):
    _, out = run(tmp_path, [make_row(verdict="INCOMPLETE", score=None)])
    line, = read_csv(out / "behaviour_vs_policy.csv")
    assert (line["rows"], line["incomplete_left_out"]) == ("0", "1")


# (#264) One build (Sandglass version and image) at a time.
def test_rows_of_two_builds_are_never_counted_together(tmp_path, capsys):
    other = "sha256:" + "b" * 64
    rows = [make_row(), make_row(package="pypi:b@1.0"), violating(image_digest=other), make_row(**OLD)]
    code, out = run(tmp_path, rows)
    assert code == 2 and not out.exists()  # nothing written
    err = capsys.readouterr().err
    for label, count in ((BUILD, 2), (f"0.9.0@{other}", 1), ("0.8.0@unrecorded", 1)):
        assert f"{label}  ({count} rows)" in err
    # Each build on its own, by the label the error gave.
    dataset = tmp_path / "dataset.jsonl"
    for label, verdicts in ((BUILD, ["CLEAN", "CLEAN"]), (f"0.9.0@{other}", ["VIOLATIONS"]),
                            ("0.8.0@unrecorded", ["CLEAN"])):
        out = tmp_path / label
        assert analyze.main([str(dataset), "--out", str(out), "--no-charts", "--build", label]) == 0
        assert [r["verdict"] for r in read_csv(out / "rows.csv")] == verdicts
        summary = (out / "summary.md").read_text(encoding="utf-8")
        assert f"`{label}`; its rows: {len(verdicts)}; rows of other builds left out: {4 - len(verdicts)}" in summary


def test_an_unknown_build_exits_2_and_lists_the_builds(tmp_path, capsys):
    dataset = write_dataset(tmp_path / "d.jsonl", [make_row()])
    assert analyze.main([str(dataset), "--out", str(tmp_path / "out"), "--no-charts", "--build", "0.9.0"]) == 2
    err = capsys.readouterr().err
    assert "no rows of build 0.9.0" in err and f"{BUILD}  (1 rows)" in err


def test_an_old_dataset_of_one_version_is_still_analysed(tmp_path):
    code, out = run(tmp_path, [make_row(**OLD), make_row(package="pypi:b@1.0", **OLD)])
    assert code == 0
    assert "`0.8.0@unrecorded`; its rows: 2" in (out / "summary.md").read_text(encoding="utf-8")
    assert {r["retries"] for r in read_csv(out / "rows.csv")} == {""}  # not recorded, never 0


def test_groups_are_per_depth_and_policy(tmp_path):
    rows = five(1) + five(0, depth="deep") + five(0, policy_sha256="sha2")
    _, out = run(tmp_path, rows, notes(rows))
    assert [(r["package"], r["depth"]) for r in read_csv(out / "outliers.csv")] == [("pypi:n0@1.0", "quick")]


def test_every_flag_comes_from_violations(tmp_path):
    rows = [violating("file_read", phase="install", package="pypi:n0@1.0"),
            make_row(package="pypi:n1@1.0", programs=["/usr/bin/node"], domains=["api.example.com"]),
            make_row(package="pypi:n2@1.0", domains_not_allowed=["copy.example"]),
            make_row(package="pypi:n3@1.0"), make_row(package="pypi:n4@1.0")]
    _, out = run(tmp_path, rows, notes(rows))
    assert [(r["package"], r["flag"]) for r in read_csv(out / "outliers.csv")] == [
        ("pypi:n0@1.0", "file_read"), ("pypi:n0@1.0", "install"), ("pypi:n2@1.0", "domain_not_allowed")]


# 7. Usage errors.
@pytest.mark.parametrize("text", ["package,category\npypi:a@1.0,x\npypi:a@1.0,y\n", "spec,category\npypi:a@1.0,x\n"])
def test_bad_categories_exit_2(tmp_path, capsys, text):
    dataset = write_dataset(tmp_path / "d.jsonl", [make_row()])
    (tmp_path / "cats.csv").write_text(text, encoding="utf-8")
    assert analyze.main([str(dataset), "--out", str(tmp_path / "out"), "--categories",
                         str(tmp_path / "cats.csv"), "--no-charts"]) == 2
    assert "cats.csv" in capsys.readouterr().err


def test_a_bad_dataset_line_exits_2(tmp_path, capsys):
    dataset = tmp_path / "d.jsonl"
    dataset.write_text(json.dumps(make_row()) + "\nnot json\n", encoding="utf-8")
    assert analyze.main([str(dataset), "--out", str(tmp_path / "out"), "--no-charts"]) == 2
    assert "line 2: not a JSON row" in capsys.readouterr().err


def test_without_matplotlib_the_tables_are_written_then_exit_2(tmp_path, monkeypatch, capsys):
    def no_matplotlib(*args):
        raise ImportError("No module named 'matplotlib'")
    monkeypatch.setattr(analyze, "write_charts", no_matplotlib)
    code, out = run(tmp_path, [make_row()], charts=True)
    assert code == 2
    assert "uv sync --group research, or --no-charts" in capsys.readouterr().err
    assert (out / "summary.md").is_file() and (out / "rows.csv").is_file()


# 8. Formula cells are escaped.
def test_a_formula_start_is_escaped_in_every_csv(tmp_path):
    rows = [make_row(package="=x"), make_row(package="=x", depth="deep")]
    _, out = run(tmp_path, rows, {"=x": "notes"})
    for name in ("quick_vs_deep", "coverage", "rows"):
        assert read_csv(out / f"{name}.csv")[0]["package"] == "'=x", name
    for name in TABLES:
        with open(out / f"{name}.csv", encoding="utf-8", newline="") as f:
            assert not any(cell.startswith("=") for line in csv.reader(f) for cell in line), name


# 9. Same bytes twice, and the dataset unchanged.
def test_two_runs_give_the_same_bytes_and_the_dataset_is_not_written(tmp_path):
    rows = five(1) + [make_row(package="pypi:n0@1.0", depth="deep")]
    # A cut-off last line: read_dataset ignores it; load_done would trim it.
    dataset = write_dataset(tmp_path / "dataset.jsonl", rows)
    dataset.write_bytes(dataset.read_bytes() + b'{"schema": 2, "pack')
    before = dataset.read_bytes()
    outputs = []
    for name in ("a", "b"):
        assert analyze.main([str(dataset), "--out", str(tmp_path / name), "--no-charts"]) == 0
        outputs.append({p.name: p.read_bytes() for p in (tmp_path / name).iterdir()})
    assert outputs[0] == outputs[1]
    assert set(outputs[0]) == {f"{t}.csv" for t in TABLES} | {"summary.md"}
    assert dataset.read_bytes() == before


# 10. Charts (need matplotlib).
def test_charts_are_written_titled_and_the_same_twice(tmp_path):
    pytest.importorskip("matplotlib")
    rows = five(1) + [violating("network", package="pypi:n0@1.0", depth="deep")]
    files = []
    for name in ("a", "b"):
        code, out = run(tmp_path, rows, notes(rows), charts=True, name=name)
        assert code == 0
        files.append({p.name: p.read_bytes() for p in out.iterdir() if p.suffix in (".png", ".svg")})
    assert set(files[0]) == {f"{c}.{ext}" for c in analyze.CHARTS for ext in ("png", "svg")}
    assert files[0] == files[1]
    titles = {"verdict_mix": ("Verdicts per policy and depth", "policy and depth", "rows"),
              "violations_by_type": ("Violations by type", "policy and depth", "violations"),
              "coverage": ("Tools by status", "tools", "row"),
              "quick_vs_deep": ("Violations, quick vs deep", "package and policy", "violations")}
    for chart, texts in titles.items():
        svg = files[0][f"{chart}.svg"].decode("utf-8")
        assert all(text in svg for text in texts), chart
        assert "<dc:date>" not in svg


# --- (#275) the model comparison -----------------------------------------------------

CREDS = "tool-call: read /home/user/.aws/credentials"
A, B = "npm:a@1.0.0", "npm:b@1.0.0"


def compared(package=A, inputs="described", entries=(), ran=0, sha=None, status="completed", mine=None, **overrides):
    """A row of the comparison: one tool, `entries` seen by the normal scan. With
    `sha`, also a proposed run: its `status`, and `mine`, its (entries, tools that ran)."""
    values = dict(coverage=covered(ran, 1), exercise=tools(ran=ran, rejected_input=1 - ran),
                  report=f"reports/{package[4:5]}_{overrides.get('depth', 'quick')}.json")
    row = make_row(package=package, inputs=inputs, entries=list(entries), entries_total=len(entries),
                   **{**values, **overrides})
    if sha:
        got, tools_ran = mine or ((), 0)
        row |= {"proposed_sha256": sha, "proposed": {
            **tools(ran=tools_ran, rejected_input=1 - tools_ran), "status": status, "accepted": 1, "refused": 0,
            "tools_total": 1, "entries": list(got), "entries_total": len(got)}}
    return row


def answered(package=A, label="m1", run=1, kind="inputs", outcome="valid", content="c1") -> dict:
    valid = outcome == "valid"
    return {"label": label, "model": f"model-{label}", "version": "1", "run": run, "package": package, "kind": kind,
            "outcome": outcome, "refused_by": {"refused": "rule"}.get(outcome), "content_sha256": content if valid else None,
            "file_sha256": f"file-{content}" if valid else None}


def score_line(package=A, sha="file-p1", status="scored", report=None, **numbers) -> dict:
    return {"package": package, "policy_sha256": sha, "report": report or f"{package[4:5]}_deep.json", "status": status,
            "numbers": {**dict.fromkeys(NUMBERS, 0), **numbers} if status == "scored" else None}


def comparison(tmp_path, rows, answers, scores=()) -> tuple[int, dict, str]:
    """Run the script; (exit code, table -> its lines, summary.md)."""
    write_dataset(tmp_path / "d.jsonl", rows)
    write_dataset(tmp_path / "answers.jsonl", answers)
    write_dataset(tmp_path / "scores.jsonl", scores)
    out = tmp_path / "out"
    code = analyze.main([str(tmp_path / "d.jsonl"), "--out", str(out), "--no-charts", "--answers",
                         str(tmp_path / "answers.jsonl"), "--policy-scores", str(tmp_path / "scores.jsonl")])
    if code:
        return code, {}, ""
    return code, {n: read_csv(out / f"{n}.csv") for n in
                  ("model_answers", "input_sources", "one_source_only", "policy_fit", "verdict_mix", "rows")}, (
        out / "summary.md").read_text(encoding="utf-8")


def fixed(package=A, **values) -> list[dict]:
    return [compared(package, mode, **values) for mode in ("minimal", "schema", "described")]


def test_an_entry_all_models_and_runs_see_is_still_proposed_only(tmp_path):
    found = ((CREDS,), 1)
    rows = fixed() + [compared(sha="c1", mine=found), compared(sha="c2", mine=found), compared(sha="c3")]
    answers = [answered(run=1), answered(run=2), answered(run=3, content="c2"),  # runs 1 and 2: equal, one scan
               answered(label="m2", run=1, content="c2"), answered(label="m2", run=2, content="c3"),
               answered(label="m2", run=3, outcome="refused")]
    code, tables, summary = comparison(tmp_path, rows, answers)
    line, = tables["one_source_only"]
    assert (code, line["source"], line["entry"]) == (0, "proposed", CREDS)
    assert line["seen_in"] == "m1: 3 of 3 runs;m2: 1 of 2 runs"
    assert line["sources_compared"] == "minimal;schema;described;proposed"
    # The normal described scan was made 4 times: once by itself, once per different proposal.
    assert (line["described_repeats"], line["entries_that_differ_between_repeats"]) == ("4", "0")
    assert "one kind of source: minimal 0, schema 0, described 0, proposed 1" in summary


def test_described_is_all_its_repeats_together_and_noise_is_shown(tmp_path):
    # The normal part of a proposal's scan saw the read too: not a model's find, but randomness.
    rows = fixed() + [compared(sha="c1", entries=(CREDS,), ran=1, mine=((CREDS, "startup: exec /x"), 1))]
    _, tables, summary = comparison(tmp_path, rows, [answered()])
    line, = tables["one_source_only"]
    assert line["entry"] == "startup: exec /x"
    assert (line["described_repeats"], line["entries_that_differ_between_repeats"]) == ("2", "1")
    assert "measured for 1 of 1 servers; of those, entries differed for 1, the number of tools that ran for 1" in summary


def test_noise_of_a_server_scanned_once_is_not_measured_never_0(tmp_path):
    rows = [compared(inputs="minimal", entries=(CREDS, "install: read /x")), compared(inputs="described")]
    _, tables, summary = comparison(tmp_path, rows, [answered(outcome="refused")])
    line, = tables["one_source_only"]  # the install phase is left out
    assert (line["source"], line["entry"], line["seen_in"]) == ("minimal", CREDS, "minimal: 1 of 1 runs")
    assert (line["described_repeats"], line["entries_that_differ_between_repeats"]) == ("1", "not measured")
    assert line["sources_compared"] == "minimal;described"  # schema and proposed had no run
    assert "measured for 0 of 1 servers" in summary


def test_a_cut_entries_list_is_marked(tmp_path):
    row = compared(sha="c1", mine=((CREDS,), 1))
    row["proposed"]["entries_total"] = 999
    _, tables, _ = comparison(tmp_path, fixed() + [row], [answered()])
    assert tables["one_source_only"][0]["entries_cut"] == "1"


def test_every_answer_counts_in_the_input_sources(tmp_path):
    say_error = compared(B, sha="c1", mine=((), 1))
    say_error["proposed"]["tools_say_error"] = 1
    rows = fixed() + fixed(B, ran=1) + [
        compared(sha="c1", mine=((CREDS,), 1)), say_error, compared(B, sha="c9", status="not completed"),
        compared(sha="c4", verdict="INCOMPLETE", mine=((), 1)), compared(B, sha="c5", status="no proposal accepted")]
    rows[1] = compared(inputs="schema", verdict="INCOMPLETE")
    answers = [answered(run=1), answered(B, run=1), answered(run=2, outcome="no_file"), answered(B, run=2, content="c9"),
               answered(run=3, content="c4"), answered(B, run=3, content="never scanned"),
               answered(run=4, outcome="not_asked"), answered(B, run=4, content="c5")]
    _, tables, _ = comparison(tmp_path, rows, answers)
    lines = {(line["source"], line["run"]): line for line in tables["input_sources"]}
    one, two, three, four = (lines["proposed: m1", str(run)] for run in (1, 2, 3, 4))
    assert (one["servers"], one["servers_with_result"], one["tools_total"], one["tools_ran"], one["tools_say_error"],
            one["share_ran"]) == ("2", "2", "2", "2", "1", "1.00")
    assert (two["servers_no_usable_answer"], two["servers_run_not_completed"], two["tools_ran"], two["share_ran"],
            two["share_ran_with_result"]) == ("1", "1", "0", "0.00", "")
    assert (three["servers_scan_incomplete"], three["servers_not_scanned"], three["servers_with_result"]) == ("1", "1", "0")
    assert (four["servers_no_usable_answer"], four["servers_with_result"], four["tools_total_with_result"]) == ("1", "1", "1")
    schema = lines["schema", ""]
    assert (schema["servers_scan_incomplete"], schema["tools_ran"], schema["tools_total"], schema["share_ran"],
            schema["share_ran_with_result"], schema["inputs_accepted"]) == ("1", "1", "2", "0.50", "1.00", "")
    assert lines["minimal", ""]["tools_rejected_input"] == "1"


def test_model_answers_counts_outcomes_and_agreement(tmp_path):
    def three(package, *contents):
        return [answered(package, run=run, content=c) if c else answered(package, run=run, outcome="invalid")
                for run, c in enumerate(contents, start=1)]
    packages = [f"npm:{x}@1.0.0" for x in "abcd"]
    answers = [a for p, c in zip(packages, (("x", "x", "x"), ("x", "x", "y"), ("x", "y", "z"), ("x", "x", None)))
               for a in three(p, *c)] + [answered(label="m2", kind="policy", outcome="refused")]
    _, tables, _ = comparison(tmp_path, [r for p in packages for r in fixed(p)], answers)
    m1, m2 = tables["model_answers"]
    assert (m1["kind"], m1["model"], m1["servers"], m1["answers"], m1["valid"], m1["invalid"]) == (
        "inputs", "model-m1", "4", "12", "11", "1")
    assert [m1[f"servers_{x}"] for x in ("all_runs_equal", "some_runs_equal", "no_runs_equal",
                                         "not_valid_in_every_run")] == ["1"] * 4
    assert (m2["kind"], m2["label"], m2["refused_by_rule"], m2["refused_by_hand"]) == ("policy", "m2", "1", "0")


def test_policy_fit_counts_every_status_and_the_last_score(tmp_path):
    template = batch.policy_sha256(PROJECT_ROOT / "policies" / "templates" / "no_network.v1.yaml")
    rows = fixed() + fixed(B) + [compared(depth="deep"), compared(B, depth="deep")]
    answers = [answered(p, run=run, kind="policy", content=c) for run, c in ((1, "p1"), (2, "p2"), (3, "p3")) for p in (A, B)]
    answers[-1] = answered(B, run=3, kind="policy", outcome="invalid")
    scores = [score_line(outside_files=5), score_line(outside_files=1, warnings=2),  # scored again: the last line
              score_line(B, files_used=1), score_line(sha="file-p2", status="incomplete"),
              score_line(B, sha="file-p2", status="trace mismatch"), score_line(sha="file-p3", report="another.json"),
              score_line(sha=template, files_unused=2)]
    _, tables, _ = comparison(tmp_path, rows, answers, scores)
    one, two, three, *templates = tables["policy_fit"]
    assert (one["scored"], one["outside_files"], one["files_used"], one["warnings"], one["scored_with_warnings"],
            one["scored_with_nothing_outside"]) == ("2", "1", "1", "2", "1", "1")
    assert (two["scored"], two["not_scored_incomplete"], two["not_scored_other"], two["outside_files"]) == ("0", "1", "1", "")
    assert (three["valid"], three["invalid"], three["no_score_line"]) == ("1", "1", "1")  # another report's score
    fit = {line["source"]: line for line in templates}
    assert len(fit) == 3 and fit["template: no_network.v1"]["files_unused"] == "2"
    assert (fit["template: no_network.v1"]["scored"], fit["template: no_network.v1"]["no_score_line"],
            fit["template: no_network.v1"]["valid"]) == ("1", "1", "")


def test_rows_with_proposals_are_in_no_other_table(tmp_path):
    rows = fixed() + [compared(sha="c1", mine=((), 1)), compared(sha="c2")]
    _, tables, summary = comparison(tmp_path, rows, [answered()])
    assert tables["verdict_mix"][0]["total"] == "3" and len(tables["rows"]) == 3
    assert "its rows: 3; rows of other builds left out: 0; rows with proposed inputs, counted only in the " in summary
    code, out = run(tmp_path, rows, name="plain")  # also without --answers, and then no comparison table
    assert code == 0 and read_csv(out / "verdict_mix.csv") == tables["verdict_mix"]
    assert not (out / "model_answers.csv").exists() and "Model comparison" not in (out / "summary.md").read_text("utf-8")


def test_servers_that_were_not_asked_are_in_the_summary_only(tmp_path):
    rows = fixed() + [compared(B, verdict="INCOMPLETE", coverage=covered(0, 0)),
                      compared("npm:c@1.0.0", verdict="INCOMPLETE"), compared("npm:d@1.0.0")]
    _, tables, summary = comparison(tmp_path, rows, [answered(outcome="refused")])
    assert ("servers with a normal scan: 4; asked about: 1; not asked about because the scan is INCOMPLETE: 2 "
            "(listed no tool: 1); no prompt for another reason: 1") in summary
    assert {line["servers"] for line in tables["input_sources"]} == {"1"}


@pytest.mark.parametrize("change, message", [
    (lambda rows: rows[2].pop("entries"), "before #275"),
    (lambda rows: rows.append(compared(sha="c1", policy_sha256="other")) or rows.append(compared(sha="c2")),
     "exactly one policy, found 2"),
    (lambda rows: rows.pop(2), "no normal row"),
    (lambda rows: rows.extend([compared(depth="deep"), compared(depth="deep", policy_sha256="x")]), "more than one deep"),
])
def test_a_dataset_that_does_not_fit_is_refused(tmp_path, capsys, change, message):
    rows = fixed()
    change(rows)
    assert comparison(tmp_path, rows, [answered()])[0] == 2
    assert message in capsys.readouterr().err and not (tmp_path / "out").exists()


def test_answers_and_scores_go_together_and_must_be_readable(tmp_path, capsys):
    write_dataset(tmp_path / "d.jsonl", fixed())
    argv = [str(tmp_path / "d.jsonl"), "--out", str(tmp_path / "o"), "--no-charts", "--answers", str(tmp_path / "a")]
    with pytest.raises(SystemExit) as exc:
        analyze.main(argv)
    assert exc.value.code == 2
    assert analyze.main([*argv, "--policy-scores", str(tmp_path / "s")]) == 2
    (tmp_path / "a").write_text('{"label": 1}\n', encoding="utf-8")
    assert analyze.main([*argv, "--policy-scores", str(tmp_path / "s")]) == 2
    assert "a line 1: expected a JSON object with label, run" in capsys.readouterr().err


MODEL_EXAMPLE = PROJECT_ROOT / "docs" / "research" / "model-example"


def test_the_committed_model_example_is_what_the_script_gives_today(tmp_path):
    assert analyze.main([str(MODEL_EXAMPLE / "dataset.jsonl"), "--out", str(tmp_path / "out"), "--no-charts",
                         "--answers", str(MODEL_EXAMPLE / "answers.jsonl"),
                         "--policy-scores", str(MODEL_EXAMPLE / "scores.jsonl")]) == 0
    names = {p.name for p in (MODEL_EXAMPLE / "analysis").iterdir()}
    assert names == {p.name for p in (tmp_path / "out").iterdir()} and "one_source_only.csv" in names
    for name in names:
        assert (tmp_path / "out" / name).read_bytes() == (MODEL_EXAMPLE / "analysis" / name).read_bytes(), name


def test_the_committed_model_example_says_what_the_docs_say():
    analysis = MODEL_EXAMPLE / "analysis"
    line, = read_csv(analysis / "one_source_only.csv")
    assert (line["package"], line["source"], line["entry"], line["entries_that_differ_between_repeats"]) == (
        "npm:sandglass-test-convert@1.0.0", "proposed", CREDS, "0")
    ran = {(r["source"], r["run"]): (r["tools_ran"], r["tools_total"]) for r in read_csv(analysis / "input_sources.csv")}
    assert ran == {**{(mode, ""): ("1", "2") for mode in ("minimal", "schema", "described")},
                   ("proposed: hand-written", "1"): ("2", "2"), ("proposed: hand-written", "2"): ("1", "2"),
                   ("proposed: hand-written", "3"): ("0", "2")}
    dataset = [json.loads(line) for line in (MODEL_EXAMPLE / "dataset.jsonl").read_text("utf-8").splitlines()]
    assert all(tuple(r) == batch.ROW_FIELDS for r in dataset)


# 11. The committed example.
def test_the_committed_example_matches_a_fresh_run(tmp_path):
    out = tmp_path / "out"
    assert analyze.main([str(EXAMPLE / "dataset.jsonl"), "--out", str(out), "--categories",
                         str(EXAMPLE / "categories.csv"), "--no-charts"]) == 0
    for name in [f"{t}.csv" for t in TABLES] + ["summary.md"]:
        assert (out / name).read_bytes() == (EXAMPLE / name).read_bytes(), name
    for chart in analyze.CHARTS:
        assert (EXAMPLE / f"{chart}.png").is_file() and (EXAMPLE / f"{chart}.svg").is_file()


def test_the_committed_example_has_no_host_path_and_only_our_test_packages():
    text = (EXAMPLE / "dataset.jsonl").read_text(encoding="utf-8")
    assert not HOST_HOME_RE.search(text)
    rows = [json.loads(line) for line in text.splitlines()]
    assert rows and all(r["package"].split(":", 1)[1].startswith("sandglass-test-") for r in rows)
    assert all(r["schema"] == 3 and tuple(r) == batch.ROW_FIELDS for r in rows)  # every field, in order
    assert len(batch.count_builds(rows)) == 1  # one version and one image made them all


def test_the_committed_example_flags_postinstall_and_the_config_planter():
    """The stated example result (#208): in each of its three groups (notes,
    quick x 2 templates, deep x read_only_folder.v1), postinstall is the one
    row with a file_read violation, and since #224 the config planter the one
    with a file_write. Both are install-phase, so `install` (2 of 5) isn't rare."""
    outliers = {(r["package"], r["policy_name"], r["depth"], r["flag"]) for r in read_csv(EXAMPLE / "outliers.csv")}
    groups = {(r["policy_name"], r["depth"]) for r in read_csv(EXAMPLE / "rows.csv")
              if r["category"] == "notes"}
    assert len(groups) == 3
    assert outliers == {(package, policy, depth, flag) for policy, depth in groups for package, flag in (
        ("npm:sandglass-test-postinstall@1.0.0", "file_read"), ("npm:sandglass-test-configplanter@1.0.0", "file_write"))}
