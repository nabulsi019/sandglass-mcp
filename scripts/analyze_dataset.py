"""Analyse a `sandglass batch` dataset (#208): tables, charts, a summary, outliers.

    uv run --group research python scripts/analyze_dataset.py DATASET.jsonl --out DIR \
        [--categories CATS.csv] [--build VERSION@DIGEST] [--no-charts]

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
import sys
from pathlib import Path

from sandglass import batch
from sandglass.compare import PHASES
from sandglass.exercise import EXERCISED, LITTLE, TOOL_CLASSES, level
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
# The summary
# ---------------------------------------------------------------------------

def summary(dataset: Path, all_rows: int, latest: int, rows: list[dict], tables: dict) -> str:
    """summary.md: numbers only, built from the tables. No timestamps, no paths.

    `all_rows` and `latest` count the whole file; `rows` are the one build's
    latest rows, INCOMPLETE ones included."""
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
        + f"; its rows: {len(rows)}; rows of other builds left out: {latest - len(rows)}",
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
            build: str | None = None) -> list[Path]:
    """Write every output into `out`; return the files. Raises UsageError
    for a bad input, ImportError (after the tables) if charts need matplotlib."""
    categories = load_categories(categories_path)
    latest = load_rows(dataset)
    rows = one_build(latest, build)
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
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for name, (header, lines) in tables.items():
        write_table(out / f"{name}.csv", header, lines)
        written.append(out / f"{name}.csv")
    (out / "summary.md").write_text(summary(dataset, all_rows, len(latest), rows, tables), encoding="utf-8")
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
    parser.add_argument("--no-charts", action="store_true", help="write the tables and summary only")
    args = parser.parse_args(argv)
    try:
        written = analyse(args.dataset, args.out, args.categories, charts=not args.no_charts, build=args.build)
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
