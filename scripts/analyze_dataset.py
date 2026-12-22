"""Analyse a `sandglass batch` dataset (#208): tables, charts, a summary, outliers.

    uv run --group research python scripts/analyze_dataset.py DATASET.jsonl --out DIR \
        [--categories CATS.csv] [--build VERSION@DIGEST] [--no-charts] \
        [--answers ANSWERS.jsonl --policy-scores SCORES.jsonl]

Plain statistics only: counting and fixed rules. No model is called, no
Docker is started, and the dataset is only read, never written. The
verdicts are only counted here, never changed or re-decided.

Which rows count: the LATEST row of every key (batch.KEY_FIELDS), the same
rule as `sandglass batch --retry-incomplete`.

One build only (#264): a build is the Sandglass version and the sandbox image
that made a row. A package scanned by two builds has a latest row for each,
so counting both would count it twice: a dataset with more than one build is
refused (exit 2, the builds listed) until --build names one of them.

INCOMPLETE rows (#264), one rule, applied once in split_incomplete(): they
are in no table but verdict_mix.csv (their own column) and incomplete.csv
(one line each, with what was seen before the scan fell short). They are left
out of every behaviour count and chart, because what an INCOMPLETE scan
didn't see says nothing about the server.

CLEAN is never one number (#272): a CLEAN row whose tools mostly didn't run
says little. verdict_group() splits it into "CLEAN (exercised)" and "CLEAN
(little or nothing exercised)" by sandglass/exercise.py's one rule, level(),
from the row's coverage, so rows of every schema are split.

Rows with proposed inputs (#275, a list file's 4th column) repeat a normal
scan, so counting them would count a server many times: they are left out of
every table above, and used only by the model comparison.

What it writes into --out (every file in a fixed order, so two runs on the
same dataset give the same bytes):
  verdict_mix.csv          verdicts per policy and depth, CLEAN split in two
  exercise.csv             complete rows by verdict and exercise level, and what the tools did
  behaviour_vs_policy.csv  violations per type and per phase, per policy and depth
  policy_score.csv         what fell outside each row's own policy, and what became of its allowances
  quick_vs_deep.csv        every package scanned at both depths, side by side
  coverage.csv             what happened to each row's tools
  rows.csv                 one line per row: verdict, behaviour flags, score
  incomplete.csv           one line per INCOMPLETE row: why, and what was seen
  outliers.csv             rows whose flag is rare in their group (see below)
  summary.md               the numbers, no wording beyond them
  *.png and *.svg          4 charts (skipped with --no-charts)

With --answers (scripts/model_answers.py record) and --policy-scores (sandglass
policy-score --output), also the model comparison (#275, see
docs/research/model-comparison-runbook.md):
  model_answers.csv        what every model answered, by outcome, and how often its runs agree
  input_sources.csv        what the tools did per source of inputs: the 3 fixed ones, each model's runs
  one_source_only.csv      what fell outside the policy with only one of the 4 kinds of source
  policy_fit.csv           each model's policies, and the templates, against one deep scan per server

The outlier rule (fixed, so anyone can work it out again by hand):
  - A row's behaviour flags come from its VIOLATIONS only (raw program lists
    measure the runtime: every npm server runs node): file_read, file_write,
    exec and network (violations_by_type > 0), install (any violation in the
    install phase) and domain_not_allowed (domains_not_allowed not empty).
  - Groups are (category, policy sha256, depth). Categories come only from
    --categories, a CSV the owner writes by hand (header `package,category`,
    the exact spec). A package that isn't listed is "uncategorised" and is
    never grouped.
  - A row is listed for a flag when it has the flag, its group has at least
    MIN_GROUP rows, and at most RARE_SHARE of the group has that flag.
  - No z-scores: with counts that are mostly 0, the spread is 0 and a
    z-score says nothing. These are counts in small hand-labelled groups,
    with no significance test.

Exit codes: 0 done, 2 usage error (a bad dataset, several builds and no
--build, bad categories, or charts asked for without matplotlib: the tables
are still written then).
"""

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path

from sandglass import PROJECT_ROOT, batch, outside_input
from sandglass.compare import PHASES
from sandglass.exercise import EXERCISED, LITTLE, TOOL_CLASSES, level
from sandglass.inputs import DEFAULT_MODE, MODES
from sandglass.policy_score import NUMBERS as SCORE_NUMBERS

# The outlier rule's two constants (see the module docstring).
MIN_GROUP = 4      # a group needs at least this many rows to have outliers
RARE_SHARE = 0.25  # a flag is rare when at most this share of the group has it

# What a row counts as in every count of verdicts (#272): never a plain CLEAN.
CLEAN_EXERCISED, CLEAN_LITTLE = f"CLEAN ({EXERCISED})", f"CLEAN ({LITTLE})"
VERDICT_GROUPS = (CLEAN_EXERCISED, CLEAN_LITTLE, "VIOLATIONS", "INCOMPLETE")
NOT_RECORDED = "not recorded"  # a row from before #272 has no `exercise` field
DEPTHS = ("quick", "deep")
# The behaviour flags, in this order everywhere (rows.csv, outliers.csv).
FLAGS = ("file_read", "file_write", "exec", "network", "install", "domain_not_allowed")
UNCATEGORISED = "uncategorised"
# Quoted once in summary.md (docs/research/running-the-study.md says the same).
CLEAN_RULE = ("CLEAN never means safe. It means nothing outside the policy was seen "
              "while the tools Sandglass could call ran.")
CHARTS = ("verdict_mix", "violations_by_type", "coverage", "quick_vs_deep")
NO_MATPLOTLIB = "matplotlib is missing: uv sync --group research, or --no-charts"


# (#275) The model comparison.
KINDS = ("inputs", "policy")
OUTCOMES = ("valid", "refused", "no_file", "invalid", "not_asked")  # as scripts/model_answers.py gives them
PROPOSED = "proposed"  # the 4th kind of source, next to Sandglass's own input modes
NOT_MEASURED = "not measured"  # the noise of a server scanned only once
POLICY_TEMPLATES = PROJECT_ROOT / "policies" / "templates"
COMPARISON_NOTE = ("A proposed run has the sample files and a normal quick scan doesn't, and every policy is compared "
                   "with one run. Counts only, no significance test: an entry seen with one source may be chance.")


class UsageError(ValueError):
    """A bad dataset, build or categories file (exit 2)."""


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------

def _text(value) -> str:
    """A sort-key part: None becomes "" so rows without a value still sort."""
    return "" if value is None else str(value)


def sort_key(row: dict) -> tuple:
    return tuple(_text(row.get(k)) for k in ("package", "policy_name", "policy_sha256", "depth", "inputs"))


def latest_rows(rows: list[dict]) -> list[dict]:
    """The last row of every key (a retried INCOMPLETE replaced by its
    retry), sorted so every output comes out in a fixed order."""
    return sorted(batch.latest_per_key(rows).values(), key=sort_key)


def load_rows(path: Path) -> list[dict]:
    """The dataset's latest rows. read_dataset, never load_done: load_done
    trims a cut-off last line, and the analysis must never write the dataset."""
    if not path.is_file():
        raise UsageError(f"dataset not found: {path}")
    try:
        rows = batch.read_dataset(path)
    except batch.BatchError as exc:
        raise UsageError(str(exc)) from None
    return latest_rows(rows)


def one_build(rows: list[dict], wanted: str | None) -> list[dict]:
    """(#264) The rows of one build: the only one there is, or `wanted`
    (--build). UsageError, listing the builds, if that isn't exactly one."""
    builds = batch.count_builds(rows)
    if wanted is None and len(builds) <= 1:
        return rows
    if wanted in builds:
        return [r for r in rows if batch.build_label(r) == wanted]
    problem = (f"no rows of build {wanted}" if wanted is not None else
               "rows of more than one build (Sandglass version and image): they can't be counted together")
    listing = "".join(f"\n  {label}  ({count} rows)" for label, count in builds.items())
    raise UsageError(f"{problem}. Pick one with --build:{listing}")


def split_incomplete(rows: list[dict]) -> tuple[list[dict], list[dict]]:
    """(complete rows, INCOMPLETE rows): the one place that decides which
    rows are behaviour (see the module docstring)."""
    return ([r for r in rows if r.get("verdict") != "INCOMPLETE"],
            [r for r in rows if r.get("verdict") == "INCOMPLETE"])


def load_categories(path: Path | None) -> dict[str, str]:
    """package spec -> category, from the owner's hand-written CSV."""
    if path is None:
        return {}
    if not path.is_file():
        raise UsageError(f"categories file not found: {path}")
    with open(path, encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        if header != ["package", "category"]:
            raise UsageError(f"{path.name}: the header must be exactly package,category, got {header}")
        categories = {}
        for number, cells in enumerate(reader, start=2):
            if not cells:
                continue  # a blank line
            if len(cells) != 2 or not cells[0] or not cells[1]:
                raise UsageError(f"{path.name} line {number}: expected package,category")
            if cells[0] in categories:
                raise UsageError(f"{path.name} line {number}: {cells[0]} is listed twice")
            categories[cells[0]] = cells[1]
    return categories


# ---------------------------------------------------------------------------
# One row's values
# ---------------------------------------------------------------------------

def score_cell(row: dict):
    """The score if the row has a number there (schema 2, #209), else None.
    A bool is not a score (True would otherwise count as 1)."""
    value = row.get("score")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value


def flags(row: dict) -> dict[str, bool]:
    """The row's behaviour flags, from its violations only."""
    by_type = row.get("violations_by_type") or {}
    by_phase = row.get("violations_by_phase") or {}
    return {
        "file_read": by_type.get("file_read", 0) > 0,
        "file_write": by_type.get("file_write", 0) > 0,
        "exec": by_type.get("exec", 0) > 0,
        "network": by_type.get("network", 0) > 0,
        "install": by_phase.get("install", 0) > 0,
        "domain_not_allowed": bool(row.get("domains_not_allowed")),
    }


def exercise_level(row: dict) -> str:
    """(#272) "exercised" or "little or nothing exercised", from the row's coverage."""
    coverage = row.get("coverage") or {}
    return level(coverage.get("ran") or 0, coverage.get("total") or 0)


def verdict_group(row: dict) -> str | None:
    """The one of VERDICT_GROUPS a row counts as: its verdict, a CLEAN split by its level."""
    if row.get("verdict") != "CLEAN":
        return row.get("verdict")
    return CLEAN_EXERCISED if exercise_level(row) == EXERCISED else CLEAN_LITTLE


def drops_without_error_answers(row: dict) -> bool:
    """(#272) Would this row's level drop if the tools that only answered with
    an error text ("Error: API key missing") didn't count as ran? Those texts
    are the server's own, so this is shown next to the level, never used in it."""
    coverage, numbers = row.get("coverage") or {}, row.get("exercise") or {}
    ran = (coverage.get("ran") or 0) - (numbers.get("tools_say_error") or 0)
    return exercise_level(row) == EXERCISED and level(ran, coverage.get("total") or 0) == LITTLE


def recorded(rows: list[dict], count) -> int | str:
    """count(the rows that have an `exercise` field), or "not recorded" if
    there are rows and none has one: never 0 for something nobody looked at."""
    have = [r for r in rows if r.get("exercise")]
    return count(have) if have or not rows else NOT_RECORDED


def share_ran(coverage: dict | None) -> str:
    """ran / total to 2 decimals; "" when there is no coverage or no tool."""
    if not coverage or not coverage.get("total"):
        return ""
    return f"{coverage.get('ran', 0) / coverage['total']:.2f}"


def label(row: dict) -> str:
    """A short name of a row for the charts: "spec (policy, depth)"."""
    return f"{row.get('package')} ({row.get('policy_name')}, {row.get('depth')})"


# ---------------------------------------------------------------------------
# The tables (each a header and its lines, the cells not yet escaped)
# ---------------------------------------------------------------------------

def _policy_depths(rows: list[dict]) -> list[tuple]:
    """Every (policy_name, depth) in the rows, quick before deep."""
    pairs = {(row.get("policy_name"), row.get("depth")) for row in rows}
    return sorted(pairs, key=lambda p: (_text(p[0]), DEPTHS.index(p[1]) if p[1] in DEPTHS else 9, _text(p[1])))


def verdict_mix(rows: list[dict]) -> tuple[list, list]:
    header = ["policy_name", "depth", *VERDICT_GROUPS, "total"]
    lines = []
    for policy, depth in _policy_depths(rows):
        group = [r for r in rows if (r.get("policy_name"), r.get("depth")) == (policy, depth)]
        lines.append([policy, depth, *(sum(verdict_group(r) == v for r in group) for v in VERDICT_GROUPS),
                      len(group)])
    return header, lines


def exercise_table(rows: list[dict]) -> tuple[list, list]:
    """(#272) Per policy and depth: the complete rows by verdict and level, how
    many CLEAN (exercised) rows would drop to little exercised if error texts
    didn't count, and the tools of all the rows by class."""
    header = ["policy_name", "depth", "rows", CLEAN_EXERCISED, "of_those_little_without_error_answers",
              CLEAN_LITTLE, f"VIOLATIONS ({EXERCISED})", f"VIOLATIONS ({LITTLE})", "rows_not_recorded",
              *(f"tools_{name}" for name in TOOL_CLASSES), "tools_say_error"]
    lines = []
    for policy, depth in _policy_depths(rows):
        group = [r for r in rows if (r.get("policy_name"), r.get("depth")) == (policy, depth)]
        clean = [r for r in group if verdict_group(r) == CLEAN_EXERCISED]
        violations = [exercise_level(r) for r in group if r.get("verdict") == "VIOLATIONS"]
        lines.append([
            policy, depth, len(group), len(clean),
            recorded(clean, lambda have: sum(drops_without_error_answers(r) for r in have)),
            sum(verdict_group(r) == CLEAN_LITTLE for r in group),
            violations.count(EXERCISED), violations.count(LITTLE),
            sum(not r.get("exercise") for r in group),
            *(recorded(group, lambda have, key=key: sum(r["exercise"].get(key) or 0 for r in have))
              for key in (*(f"tools_{name}" for name in TOOL_CLASSES), "tools_say_error"))])
    return header, lines


def behaviour_vs_policy(rows: list[dict], incomplete: list[dict]) -> tuple[list, list]:
    """What the complete rows did; `incomplete` is only counted, as left out."""
    header = ["policy_name", "depth", "rows", "incomplete_left_out", "rows_with_violations",
              *batch.VIOLATION_TYPES, *(f"phase_{p}" for p in PHASES)]
    lines = []
    for policy, depth in _policy_depths(rows + incomplete):
        group = [r for r in rows if (r.get("policy_name"), r.get("depth")) == (policy, depth)]
        left_out = sum((r.get("policy_name"), r.get("depth")) == (policy, depth) for r in incomplete)
        lines.append([policy, depth, len(group), left_out, sum((r.get("violations_total") or 0) > 0 for r in group),
                      *(sum((r.get("violations_by_type") or {}).get(t, 0) for r in group)
                        for t in batch.VIOLATION_TYPES),
                      *(sum((r.get("violations_by_phase") or {}).get(p, 0) for r in group) for p in PHASES)])
    return header, lines


def pairs(rows: list[dict]) -> list[tuple[dict, dict]]:
    """(quick row, deep row) for every (package, policy sha256, inputs) with both."""
    by_key = {}
    for row in rows:
        by_key.setdefault((row.get("package"), row.get("policy_sha256"), row.get("inputs")), {})[row.get("depth")] = row
    return [(d["quick"], d["deep"]) for d in by_key.values() if "quick" in d and "deep" in d]


def quick_vs_deep(rows: list[dict]) -> tuple[list, list]:
    header = ["package", "policy_name", "inputs", "quick_verdict", "deep_verdict",
              "quick_violations_total", "deep_violations_total", "quick_not_called", "deep_not_called",
              "quick_score", "deep_score", "deep_only_types", "stability", "observation_events",
              "quick_exercise", "deep_exercise"]
    lines = []
    for quick, deep in pairs(rows):
        q_types, d_types = quick.get("violations_by_type") or {}, deep.get("violations_by_type") or {}
        lines.append([
            quick.get("package"), quick.get("policy_name"), quick.get("inputs"),
            quick.get("verdict"), deep.get("verdict"),
            quick.get("violations_total"), deep.get("violations_total"),
            (quick.get("coverage") or {}).get("not_called"), (deep.get("coverage") or {}).get("not_called"),
            score_cell(quick), score_cell(deep),
            # Types never seen in the quick scan but seen in the deep one.
            [t for t in batch.VIOLATION_TYPES if not q_types.get(t) and d_types.get(t)],
            deep.get("stability"), deep.get("observation_events"),
            exercise_level(quick), exercise_level(deep),
        ])
    return header, lines


def policy_score_table(rows: list[dict]) -> tuple[list, list]:
    """(#273) Per policy and depth, over the complete rows: each row's own
    policy against its own run, the `policy_score` numbers added up. A null
    field is a row that could not be scored, a missing one a row from before
    #273; neither is counted as 0, and with no scored row the sums are empty."""
    numbers = [name for name in SCORE_NUMBERS if name != "rules"]
    header = ["policy_name", "depth", "rows", f"rows_{EXERCISED}", "rows_scored", "rows_not_scored",
              "rows_not_recorded", *numbers]
    lines = []
    for policy, depth in _policy_depths(rows):
        group = [r for r in rows if (r.get("policy_name"), r.get("depth")) == (policy, depth)]
        scored = [r["policy_score"] for r in group if r.get("policy_score")]
        old = sum("policy_score" not in r for r in group)
        lines.append([policy, depth, len(group), sum(exercise_level(r) == EXERCISED for r in group),
                      len(scored), len(group) - len(scored) - old, old,
                      *(sum(s.get(name) or 0 for s in scored) if scored else None for name in numbers)])
    return header, lines


def coverage_table(rows: list[dict]) -> tuple[list, list]:
    header = ["package", "policy_name", "depth", "inputs", *batch.COVERAGE_FIELDS, "share_ran"]
    lines = []
    for row in rows:
        coverage = row.get("coverage")
        lines.append([row.get("package"), row.get("policy_name"), row.get("depth"), row.get("inputs"),
                      *((coverage or {}).get(k) for k in batch.COVERAGE_FIELDS), share_ran(coverage)])
    return header, lines


def rows_table(rows: list[dict], categories: dict[str, str]) -> tuple[list, list]:
    header = ["package", "category", "policy_name", "depth", "inputs", "verdict", "exercise",
              "violations_total", *FLAGS, "score", "retries", "report"]
    lines = []
    for row in rows:
        row_flags = flags(row)
        lines.append([row.get("package"), categories.get(row.get("package"), UNCATEGORISED),
                      row.get("policy_name"), row.get("depth"), row.get("inputs"), row.get("verdict"),
                      exercise_level(row), row.get("violations_total"), *(int(row_flags[f]) for f in FLAGS),
                      score_cell(row), row.get("retries"), row.get("report")])
    return header, lines


def incomplete_table(rows: list[dict], categories: dict[str, str]) -> tuple[list, list]:
    """(#264) One line per INCOMPLETE row: why, and what was seen anyway. A
    flag at 0 only means "not seen before the scan fell short"."""
    header = ["package", "category", "policy_name", "depth", "inputs", "incomplete_reasons", "retries",
              "tools_ran", "tools_total", "violations_total", *FLAGS, "report"]
    lines = []
    for row in rows:
        row_flags, coverage = flags(row), row.get("coverage") or {}
        lines.append([row.get("package"), categories.get(row.get("package"), UNCATEGORISED),
                      row.get("policy_name"), row.get("depth"), row.get("inputs"),
                      row.get("incomplete_reasons"), row.get("retries"),
                      coverage.get("ran"), coverage.get("total"),
                      row.get("violations_total"), *(int(row_flags[f]) for f in FLAGS), row.get("report")])
    return header, lines


def outliers(rows: list[dict], categories: dict[str, str]) -> tuple[list, list]:
    """One line per (row, flag) that is rare in the row's group (the rule
    in the module docstring)."""
    groups = {}
    for row in rows:
        category = categories.get(row.get("package"))
        if category is None:
            continue  # uncategorised rows are never grouped
        groups.setdefault((category, row.get("policy_sha256"), row.get("depth")), []).append(row)
    header = ["package", "category", "policy_name", "depth", "inputs", "flag", "rare_in_group"]
    lines = []
    for (category, _sha, _depth), group in groups.items():
        if len(group) < MIN_GROUP:
            continue
        group_flags = [flags(r) for r in group]
        for row, row_flags in zip(group, group_flags):
            for flag in FLAGS:
                having = sum(f[flag] for f in group_flags)
                if row_flags[flag] and having / len(group) <= RARE_SHARE:
                    lines.append([row.get("package"), category, row.get("policy_name"), row.get("depth"),
                                  row.get("inputs"), flag, f"{having} of {len(group)}"])
    lines.sort(key=lambda line: [_text(c) for c in line])
    return header, lines


def write_table(path: Path, header: list, lines: list) -> None:
    """One CSV file, every cell through batch._cell (a cell a spreadsheet
    would run as a formula gets a leading ')."""
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, lineterminator="\n", quoting=csv.QUOTE_ALL)
        writer.writerow(header)
        for line in lines:
            writer.writerow([batch._cell(cell) for cell in line])


# ---------------------------------------------------------------------------
# The model comparison (#275)
# ---------------------------------------------------------------------------

def read_records(path: Path, needed: tuple) -> list[dict]:
    """The lines of answers.jsonl or a policy-score --output file."""
    if not path.is_file():
        raise UsageError(f"file not found: {path}")
    records = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        try:
            record = json.loads(line)
        except ValueError:
            record = None
        if not isinstance(record, dict) or not all(key in record for key in needed):
            raise UsageError(f"{path} line {number}: expected a JSON object with {', '.join(needed)}")
        records.append(record)
    return records


class Comparison:
    """The rows, answers and scores of one comparison, looked up by package.

    `packages` are the servers that were asked about: their normal scan was
    complete and a prompt could be made. Everything is counted over them."""

    def __init__(self, rows: list[dict], answers: list[dict], scores: list[dict]):
        self.answers = answers
        self.packages = sorted({a["package"] for a in answers})
        mine = [r for r in rows if r.get("package") in self.packages]
        quick = [r for r in mine if r.get("depth") == "quick"]
        policies = {r["policy_sha256"] for r in quick if r.get("proposed_sha256")} or {
            r["policy_sha256"] for r in quick}
        if len(policies) != 1:
            raise UsageError(f"the comparison needs quick rows under exactly one policy, found {len(policies)}")
        self.policy_sha = policies.pop()
        quick = [r for r in quick if r["policy_sha256"] == self.policy_sha]
        if any("entries" not in r or not r.get("exercise") for r in quick if r["verdict"] != "INCOMPLETE"):
            raise UsageError("a row was written before #275 (it has no `entries` or `exercise`): scan again")
        # Sandglass's own inputs: (package, mode) -> the normal row.
        self.fixed = {(r["package"], r["inputs"]): r for r in quick if not r.get("proposed_sha256")}
        # Proposed inputs: (package, the proposals' sha256) -> the row that ran them.
        self.proposed = {(r["package"], r["proposed_sha256"]): r for r in quick if r.get("proposed_sha256")}
        # Every scan with a proposal also made the normal `described` calls first:
        # the same source again, so the differences between these rows are noise.
        self.repeats = {p: [r for r in quick if r["package"] == p and r["inputs"] == DEFAULT_MODE
                            and r["verdict"] != "INCOMPLETE"] for p in self.packages}
        if not all((p, DEFAULT_MODE) in self.fixed for p in self.packages):
            raise UsageError(f"a server that was asked about has no normal row ({DEFAULT_MODE} inputs, quick)")
        deep = [r for r in mine if r.get("depth") == "deep" and r["inputs"] == DEFAULT_MODE]
        if len({r["package"] for r in deep}) != len(deep):
            raise UsageError("a server has more than one deep row: which run are the policies compared with?")
        report = {r["package"]: Path(r["report"]).name for r in deep}
        # The LAST line of every (server, policy): scoring again appends.
        self.scores = {(s["package"], s["policy_sha256"]): s for s in scores
                       if s["report"] == report.get(s["package"])}

    def models(self, kind: str) -> list[tuple[str, int, list[dict]]]:
        """(label, run, its answers of this kind), in order."""
        groups = {}
        for a in self.answers:
            if a["kind"] == kind:
                groups.setdefault((a["label"], a["run"]), []).append(a)
        return [(label, run, groups[label, run]) for label, run in sorted(groups)]

    def result(self, answer: dict) -> tuple[str, dict | None]:
        """What became of an inputs answer: ("result", the numbers of its
        proposed-inputs run), or why there are none and None."""
        if answer["outcome"] != "valid":
            return "no_usable_answer", None
        row = self.proposed.get((answer["package"], answer["content_sha256"]))
        if row is None:
            return "not_scanned", None
        if row["verdict"] == "INCOMPLETE":  # #264's rule: an INCOMPLETE scan is in no count
            return "scan_incomplete", None
        if row["proposed"]["status"] not in (outside_input.COMPLETED, outside_input.NONE_ACCEPTED):
            return "run_not_completed", None
        return "result", row["proposed"]


def model_answers_table(c: Comparison) -> tuple[list, list]:
    """Per kind and model: the outcomes, and how many servers got the same
    valid answer (equal content) in all runs, in some, or in none."""
    header = ["kind", "label", "model", "version", "servers", "answers", *(o for o in OUTCOMES if o != "refused"),
              "refused_by_rule", "refused_by_hand", "servers_all_runs_equal", "servers_some_runs_equal",
              "servers_no_runs_equal", "servers_not_valid_in_every_run"]
    lines = []
    for kind in KINDS:
        for label in sorted({a["label"] for a in c.answers}):
            mine = [a for a in c.answers if (a["kind"], a["label"]) == (kind, label)]
            if not mine:
                continue
            equal = {"all": 0, "some": 0, "none": 0, "not_valid": 0}
            for package in sorted({a["package"] for a in mine}):
                contents = [a["content_sha256"] for a in mine if a["package"] == package]
                different = len(set(contents))
                equal["not_valid" if None in contents else "all" if different == 1
                      else "none" if different == len(contents) else "some"] += 1
            lines.append([kind, label, mine[0]["model"], mine[0]["version"], len({a["package"] for a in mine}),
                          len(mine), *(sum(a["outcome"] == o for a in mine) for o in OUTCOMES if o != "refused"),
                          *(sum(a["refused_by"] == by for a in mine) for by in ("rule", "hand")), *equal.values()])
    return header, lines


NO_RESULT = ("no_usable_answer", "not_scanned", "scan_incomplete", "run_not_completed")


def input_sources(c: Comparison) -> tuple[list, list]:
    """Per source of inputs: what the tools did (#272's classes). `share_ran`
    is over every server (no result = nothing ran), `share_ran_with_result`
    only over the servers that have one."""
    classes = [f"tools_{name}" for name in TOOL_CLASSES]
    header = ["source", "run", "servers", "servers_with_result", *(f"servers_{why}" for why in NO_RESULT),
              "tools_total", *classes, "tools_say_error", "share_ran", "tools_total_with_result",
              "share_ran_with_result", "inputs_accepted", "inputs_refused"]
    totals = {p: c.fixed[p, DEFAULT_MODE]["coverage"]["total"] for p in c.packages}

    def line(source: str, run, results: list[tuple[str, dict | None, int]], accepted=None, refused=None) -> list:
        """`results`: per server (what became of it, its numbers, its tools)."""
        have = [(numbers, tools) for why, numbers, tools in results if why == "result"]
        ran, tools, all_tools = sum(n["tools_ran"] for n, _ in have), sum(t for _, t in have), sum(totals.values())
        return [source, run, len(results), len(have), *(sum(w == why for w, _, _ in results) for why in NO_RESULT),
                all_tools, *(sum(n[name] for n, _ in have) for name in (*classes, "tools_say_error")),
                share_ran({"ran": ran, "total": all_tools}), tools, share_ran({"ran": ran, "total": tools}),
                accepted, refused]
    lines = []
    for mode in MODES:
        results = []
        for package in c.packages:
            row = c.fixed.get((package, mode))
            why = "not_scanned" if row is None else "scan_incomplete" if row["verdict"] == "INCOMPLETE" else "result"
            results.append((why, row["exercise"], row["coverage"]["total"]) if why == "result" else (why, None, 0))
        lines.append(line(mode, None, results))
    for label, run, answers in c.models("inputs"):
        results = [(why, numbers, numbers["tools_total"] if numbers else 0) for why, numbers in map(c.result, answers)]
        lines.append(line(f"{PROPOSED}: {label}", run, results,
                          *(sum(n[key] for _, n, _ in results if n) for key in ("accepted", "refused"))))
    return header, lines


def own_entries(numbers: dict) -> set[str]:
    """A run's entries without the install phase: every source installs the
    same package."""
    return {e for e in numbers["entries"] if not e.startswith("install: ")}


def one_source_only(c: Comparison) -> tuple[list, list]:
    """The entries (what fell outside the policy) seen with exactly one KIND of
    source: minimal, schema, described (all its repeats together) or proposed
    (all models and runs together). Next to each: how often it was seen there,
    which kinds had a complete run at all, and the server's noise."""
    header = ["package", "source", "entry", "seen_in", "sources_compared", "described_repeats",
              "entries_that_differ_between_repeats", "entries_cut"]
    lines = []
    for package in c.packages:
        runs = {mode: [c.fixed[package, mode]] for mode in MODES if mode != DEFAULT_MODE
                and c.fixed.get((package, mode), {"verdict": "INCOMPLETE"})["verdict"] != "INCOMPLETE"}
        runs[DEFAULT_MODE] = c.repeats[package]
        by_label = {}
        for label, _, answers in c.models("inputs"):
            by_label.setdefault(label, []).extend(
                numbers for a in answers if a["package"] == package and (numbers := c.result(a)[1]))
        runs[PROPOSED] = [numbers for found in by_label.values() for numbers in found]
        runs = {source: found for source, found in runs.items() if found}
        seen = {source: set().union(*map(own_entries, found)) for source, found in runs.items()}
        cut = any(n["entries_total"] > len(n["entries"]) for found in runs.values() for n in found)
        for entry in sorted(set().union(*seen.values())):
            source, *more = [source for source in seen if entry in seen[source]]
            if more:
                continue
            groups = by_label if source == PROPOSED else {source: runs[source]}
            lines.append([package, source, entry,
                          [f"{name}: {sum(entry in own_entries(n) for n in found)} of {len(found)} runs"
                           for name, found in groups.items() if found],
                          list(runs), len(c.repeats[package]), noise(c.repeats[package]), int(cut)])
    return header, lines


def noise(repeats: list[dict]) -> int | str:
    """How many entries are not the same in every repeat of one server's
    normal scan; NOT_MEASURED, never 0, if there is only one."""
    if len(repeats) < 2:
        return NOT_MEASURED
    sets = [own_entries(r) for r in repeats]
    return len(set().union(*sets) - set.intersection(*sets))


def policy_fit(c: Comparison) -> tuple[list, list]:
    """Per model run, and per template: how its policies fit the servers' deep
    scans (sandglass policy-score's numbers added up over the scored ones).
    A policy that allows everything has nothing outside it: read the
    warnings next to it."""
    numbers = [name for name in SCORE_NUMBERS if name != "rules"]
    header = ["source", "run", "servers", *OUTCOMES, "scored", "not_scored_incomplete", "not_scored_other",
              "no_score_line", "scored_with_nothing_outside", "scored_with_warnings", *numbers]

    def line(source: str, run, answers: list[dict] | None, shas: list[tuple[str, str]]) -> list:
        found = [c.scores.get(key) for key in shas]
        scored = [s["numbers"] for s in found if s and s["status"] == "scored"]
        incomplete = sum(bool(s) and s["status"] == "incomplete" for s in found)
        outside = [name for name in numbers if name.startswith("outside_")]
        return [source, run, len(answers if answers is not None else shas),
                *(sum(a["outcome"] == o for a in answers) if answers is not None else None for o in OUTCOMES),
                len(scored), incomplete, len(found) - found.count(None) - len(scored) - incomplete, found.count(None),
                sum(not any(s[name] for name in outside) for s in scored), sum(s["warnings"] > 0 for s in scored),
                *(sum(s[name] for s in scored) if scored else None for name in numbers)]
    lines = [line(label, run, answers, [(a["package"], a["file_sha256"]) for a in answers if a["outcome"] == "valid"])
             for label, run, answers in c.models("policy")]
    for template in sorted(POLICY_TEMPLATES.glob("*.yaml")):
        sha = batch.policy_sha256(template)
        lines.append(line(f"template: {template.stem}", None, None, [(package, sha) for package in c.packages]))
    return header, lines


def comparison_summary(c: Comparison, rows: list[dict], tables: dict) -> list[str]:
    """The model comparison's part of summary.md: numbers only."""
    normal = [r for r in rows if (r.get("depth"), r.get("inputs"), r.get("proposed_sha256"), r["policy_sha256"])
              == ("quick", DEFAULT_MODE, None, c.policy_sha)]
    incomplete = [r for r in normal if r["verdict"] == "INCOMPLETE"]
    no_tool = sum(not (r.get("coverage") or {}).get("total") for r in incomplete)
    repeated = [found for found in c.repeats.values() if len(found) > 1]
    lines = tables["one_source_only"][1]
    out = ["", "## Model comparison", "",
           f"- servers with a normal scan: {len(normal)}; asked about: {len(c.packages)}; not asked about because the "
           f"scan is INCOMPLETE: {len(incomplete)} (listed no tool: {no_tool}); no prompt for another reason: "
           f"{len(normal) - len(incomplete) - len(c.packages)}"]
    for kind in KINDS:
        mine = [a for a in c.answers if a["kind"] == kind]
        out.append(f"- answers, {kind}: {len(mine)}: "
                   + ", ".join(f"{o} {sum(a['outcome'] == o for a in mine)}" for o in OUTCOMES))
    out += [
        "- entries outside the policy with only one kind of source: "
        + ", ".join(f"{source} {sum(line[1] == source for line in lines)}" for source in (*MODES, PROPOSED)),
        f"- noise (the same normal scan repeated): measured for {len(repeated)} of {len(c.packages)} servers; of those, "
        f"entries differed for {sum(noise(found) > 0 for found in repeated)}, the number of tools that ran for "
        f"{sum(len({r['exercise']['tools_ran'] for r in found}) > 1 for found in repeated)}. `minimal` and `schema` "
        "are never repeated",
        "", f"> {COMPARISON_NOTE}", ""]
    return out


# ---------------------------------------------------------------------------
# The summary
# ---------------------------------------------------------------------------

def summary(dataset: Path, all_rows: int, latest: int, rows: list[dict], tables: dict, proposed: int = 0) -> str:
    """summary.md: numbers only, built from the tables. No timestamps, no paths.

    `all_rows` and `latest` count the whole file; `rows` are the one build's
    latest rows, INCOMPLETE ones included; `proposed` is how many more it has
    with proposed inputs (#275), in none of these counts."""
    complete, incomplete = split_incomplete(rows)
    digest = hashlib.sha256(dataset.read_bytes()).hexdigest()
    schemas = {}
    for row in rows:
        schemas[row.get("schema")] = schemas.get(row.get("schema"), 0) + 1
    clean = [r for r in complete if verdict_group(r) == CLEAN_EXERCISED]
    pair_lines = tables["quick_vs_deep"][1]
    outlier_lines = tables["outliers"][1]
    out = [
        "# Dataset summary",
        "",
        f"- dataset: `{dataset.name}`, sha256 `{digest}`",
        f"- rows in the file: {all_rows}; latest row per key: {latest}",
        "- build (Sandglass version and image): "
        + (", ".join(f"`{b}`" for b in batch.count_builds(rows)) or "none")
        + f"; its rows: {len(rows)}; rows of other builds left out: {latest - len(rows) - proposed}"
        + (f"; rows with proposed inputs, counted only in the model comparison: {proposed}" if proposed else ""),
        "- schemas: " + ", ".join(f"{s}: {n}" for s, n in sorted(schemas.items(), key=lambda i: _text(i[0]))),
        "- verdicts: " + ", ".join(f"{v} {sum(verdict_group(r) == v for r in rows)}" for v in VERDICT_GROUPS),
        f"- {CLEAN_EXERCISED} rows that would be \"{LITTLE}\" if tools that only answered with an error text "
        f"didn't count: {recorded(clean, lambda have: sum(drops_without_error_answers(r) for r in have))}"
        f"; {CLEAN_EXERCISED} rows where that isn't recorded: {sum(not r.get('exercise') for r in clean)}",
        f"- INCOMPLETE rows: {len(incomplete)}, left out of every behaviour count and listed in "
        f"incomplete.csv; with violations seen anyway: "
        f"{sum((r.get('violations_total') or 0) > 0 for r in incomplete)}",
        f"- rows retried at least once: {sum((r.get('retries') or 0) > 0 for r in rows)}",
        f"- quick/deep pairs: {len(pair_lines)}; pairs whose verdict differs: "
        f"{sum(line[3] != line[4] for line in pair_lines)}; pairs left out because a side is INCOMPLETE: "
        f"{len(pairs(rows)) - len(pairs(complete))}",
        f"- rows with a score: {sum(score_cell(r) is not None for r in rows)}",
        f"- outliers (row and flag): {len(outlier_lines)}, in "
        f"{len({tuple(line[:5]) for line in outlier_lines})} rows; "
        f"MIN_GROUP {MIN_GROUP}, RARE_SHARE {RARE_SHARE}",
        "",
        "## Verdicts per policy and depth",
        "",
        "| policy | depth | " + " | ".join(VERDICT_GROUPS) + " | total |",
        "|---|---|" + "---:|" * (len(VERDICT_GROUPS) + 1),
    ]
    for line in tables["verdict_mix"][1]:
        out.append("| " + " | ".join(batch._cell(c) for c in line) + " |")
    out += [
        "",
        f"\"{EXERCISED}\" means the server said at least one tool, and at least half of its tools, worked.",
        "",
        "Outliers are counts in small hand-labelled groups, with no significance test.",
        "",
        f"> {CLEAN_RULE}",
        "",
    ]
    return "\n".join(out)


# ---------------------------------------------------------------------------
# The charts
# ---------------------------------------------------------------------------

def write_charts(out: Path, rows: list[dict]) -> list[Path]:
    """The 4 charts, each as PNG and SVG. matplotlib is imported here only,
    so the tables work without it. Raises ImportError if it's missing.
    Only verdict_mix shows the INCOMPLETE rows, as the tables do."""
    import matplotlib
    matplotlib.use("Agg")  # no window: files only
    import matplotlib.pyplot as plt
    from matplotlib.ticker import MaxNLocator

    # Same bytes for the same data, within one environment: a fixed hash
    # salt for SVG ids, text kept as text, one font, no dates in the files.
    plt.rcParams.update({"svg.hashsalt": "sandglass", "svg.fonttype": "none",
                         "font.family": "DejaVu Sans", "font.size": 9})
    complete, incomplete = split_incomplete(rows)
    written = []

    def save(fig, name: str) -> None:
        for ax in fig.axes:  # counts: whole numbers only on the count axis
            (ax.xaxis if name == "coverage" else ax.yaxis).set_major_locator(MaxNLocator(integer=True))
        fig.tight_layout()
        for ext, metadata in (("png", {"Software": None}), ("svg", {"Date": None})):
            path = out / f"{name}.{ext}"
            fig.savefig(path, format=ext, dpi=100, metadata=metadata)
            written.append(path)
        plt.close(fig)

    # 1. verdict_mix: one stacked bar per policy/depth.
    header, lines = verdict_mix(rows)
    names = [f"{line[0]}\n{line[1]}" for line in lines]
    fig, ax = plt.subplots(figsize=(8, 4.5))
    bottom = [0] * len(lines)
    for i, verdict in enumerate(VERDICT_GROUPS):
        counts = [line[2 + i] for line in lines]
        ax.bar(names, counts, bottom=bottom, label=verdict)
        bottom = [b + c for b, c in zip(bottom, counts)]
    ax.set(title="Verdicts per policy and depth", xlabel="policy and depth", ylabel="rows")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.22), ncol=2)  # below the bars, not over them
    save(fig, "verdict_mix")

    # 2. violations_by_type: grouped bars, one group per policy/depth.
    header, lines = behaviour_vs_policy(complete, incomplete)
    fig, ax = plt.subplots(figsize=(8, 4.5))
    width = 0.8 / len(batch.VIOLATION_TYPES)
    for i, vtype in enumerate(batch.VIOLATION_TYPES):
        column = header.index(vtype)
        ax.bar([x + i * width for x in range(len(lines))], [line[column] for line in lines],
               width=width, label=vtype)
    ax.set_xticks([x + 0.4 - width / 2 for x in range(len(lines))], [f"{l[0]}\n{l[1]}" for l in lines])
    ax.set(title="Violations by type", xlabel="policy and depth", ylabel="violations")
    ax.legend()
    save(fig, "violations_by_type")

    # 3. coverage: one horizontal stacked bar per row, its tools by status.
    header, lines = coverage_table(complete)
    statuses = [k for k in batch.COVERAGE_FIELDS if k not in ("total", "calls")]
    fig, ax = plt.subplots(figsize=(8, max(3, 0.35 * len(lines) + 1.5)))
    ys = range(len(lines))  # positions, not names: two rows may share a label
    left = [0] * len(lines)
    for status in statuses:
        column = header.index(status)
        counts = [line[column] or 0 for line in lines]
        ax.barh(list(ys), counts, left=left, label=status)
        left = [a + c for a, c in zip(left, counts)]
    ax.set_yticks(list(ys), [label(r) for r in complete])
    ax.invert_yaxis()  # first row on top, as in coverage.csv
    ax.set(title="Tools by status", xlabel="tools", ylabel="row")
    ax.legend(loc="upper left", bbox_to_anchor=(1.01, 1))  # beside the bars, not over them
    save(fig, "coverage")

    # 4. quick_vs_deep: paired bars of violations_total.
    header, lines = quick_vs_deep(complete)
    fig, ax = plt.subplots(figsize=(8, 4.5))
    xs = range(len(lines))
    ax.bar([x - 0.2 for x in xs], [line[5] or 0 for line in lines], width=0.4, label="quick")
    ax.bar([x + 0.2 for x in xs], [line[6] or 0 for line in lines], width=0.4, label="deep")
    ax.set_xticks(list(xs), [f"{line[0]}\n{line[1]}" for line in lines], rotation=30, ha="right")
    ax.set(title="Violations, quick vs deep", xlabel="package and policy", ylabel="violations")
    ax.legend()
    save(fig, "quick_vs_deep")
    return written


# ---------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------

def analyse(dataset: Path, out: Path, categories_path: Path | None = None, charts: bool = True,
            build: str | None = None, answers: Path | None = None, scores: Path | None = None) -> list[Path]:
    """Write every output into `out`; return the files. Raises UsageError
    for a bad input, ImportError (after the tables) if charts need matplotlib."""
    categories = load_categories(categories_path)
    latest = load_rows(dataset)
    every_row = one_build(latest, build)
    rows = [r for r in every_row if not r.get("proposed_sha256")]  # (#275) see the module docstring
    complete, incomplete = split_incomplete(rows)
    all_rows = len(batch.read_dataset(dataset))  # before taking the latest per key
    tables = {
        "verdict_mix": verdict_mix(rows),
        "exercise": exercise_table(complete),
        "behaviour_vs_policy": behaviour_vs_policy(complete, incomplete),
        "policy_score": policy_score_table(complete),
        "quick_vs_deep": quick_vs_deep(complete),
        "coverage": coverage_table(complete),
        "rows": rows_table(complete, categories),
        "incomplete": incomplete_table(incomplete, categories),
        "outliers": outliers(complete, categories),
    }
    text = summary(dataset, all_rows, len(latest), rows, tables, len(every_row) - len(rows))
    if answers is not None:
        c = Comparison(every_row,
                       read_records(answers, ("label", "run", "package", "kind", "outcome", "content_sha256")),
                       read_records(scores, ("package", "report", "policy_sha256", "status", "numbers")))
        tables |= {"model_answers": model_answers_table(c), "input_sources": input_sources(c),
                   "one_source_only": one_source_only(c), "policy_fit": policy_fit(c)}
        text += "\n".join(comparison_summary(c, every_row, tables))
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for name, (header, lines) in tables.items():
        write_table(out / f"{name}.csv", header, lines)
        written.append(out / f"{name}.csv")
    (out / "summary.md").write_text(text, encoding="utf-8")
    written.append(out / "summary.md")
    if charts:
        written += write_charts(out, rows)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Tables, charts and a summary of a sandglass batch dataset. Plain statistics, "
                    "no model; the dataset is only read.")
    parser.add_argument("dataset", type=Path, help="the dataset file (JSON Lines)")
    parser.add_argument("--out", type=Path, required=True, help="the folder to write into")
    parser.add_argument("--categories", type=Path, help="a hand-written CSV: package,category")
    parser.add_argument("--build", metavar="VERSION@DIGEST",
                        help="the one Sandglass version and image whose rows to analyse, as the error for "
                             "a dataset with several lists them")
    parser.add_argument("--answers", type=Path,
                        help="answers.jsonl of scripts/model_answers.py record: adds the model comparison's tables")
    parser.add_argument("--policy-scores", type=Path,
                        help="the file `sandglass policy-score --output` wrote; needed with --answers")
    parser.add_argument("--no-charts", action="store_true", help="write the tables and summary only")
    args = parser.parse_args(argv)
    if (args.answers is None) != (args.policy_scores is None):
        parser.error("--answers and --policy-scores go together")
    try:
        written = analyse(args.dataset, args.out, args.categories, charts=not args.no_charts, build=args.build,
                          answers=args.answers, scores=args.policy_scores)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except ImportError:
        print(f"error: {NO_MATPLOTLIB} (the tables and summary were written)", file=sys.stderr)
        return 2
    for path in written:
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
