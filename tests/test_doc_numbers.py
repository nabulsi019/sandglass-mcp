"""The docs quote one unit-test count and one fixture count (#263).

Both totals are in one place, the table in docs/results.md, measured at a
release. Any copy of them elsewhere goes stale, so this test fails when the
README or a document quotes another number. It never counts the real tests or
fixtures: a PR that adds some doesn't have to touch the docs.

The one exception: a paragraph, list item or table row with a date
(YYYY-MM-DD) in it says when its number was measured, so it is history.
"""

import re

import pytest

from sandglass import PROJECT_ROOT

RESULTS = PROJECT_ROOT / "docs" / "results.md"
DOCS = [PROJECT_ROOT / "README.md", PROJECT_ROOT / "benchmark" / "README.md",
        *sorted((PROJECT_ROOT / "docs").rglob("*.md"))]

DATE_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
# How a total is written. "8 first fixtures" or "7 runs" are not totals.
COUNT_RES = {
    "tests": [r"\b(\d[\d,]*) (?:unit )?tests\b", r"\b(\d[\d,]*) passed\b"],
    "fixtures": [r"\b(\d[\d,]*) fixture runs\b", r"\b(\d[\d,]*) fixtures\b", r"\ball (\d[\d,]*) match\b"],
}


def units(text):
    """The text cut into paragraphs, list items and table rows, each on one
    line. Every one of them needs its own date."""
    unit = []
    for line in text.splitlines():
        line = line.strip()
        starts_new = not line or re.match(r"\||#{1,6} |[-*+] |\d+[.)] ", line)
        if starts_new and unit:
            yield " ".join(unit)
            unit = []
        if line:
            unit.append(line)
        if re.match(r"\||#{1,6} ", line):  # a table row or a heading ends on its own line
            yield line
            unit = []
    if unit:
        yield " ".join(unit)


def counts(unit):
    """(kind, number) of every total the unit quotes ("**88** fixtures" too)."""
    unit = re.sub(r"[*`]", "", unit)
    return [(kind, int(number.replace(",", ""))) for kind, patterns in COUNT_RES.items()
            for pattern in patterns for number in re.findall(pattern, unit, re.IGNORECASE)]


def wrong_counts(text, totals):
    """The units that quote another total than the table's, without a date."""
    return [unit for unit in units(text) if not DATE_RE.search(unit)
            and any(number != totals[kind] for kind, number in counts(unit))]


def table_row(label):
    [row] = [unit for unit in units(RESULTS.read_text(encoding="utf-8")) if unit.startswith(f"| {label} |")]
    return row


def table_totals():
    return {"tests": int(re.match(r"\| Unit tests \| (\d+) passed", table_row("Unit tests")).group(1)),
            "fixtures": int(re.match(r"\| Fixture runs \| (\d+), all match", table_row("Fixture runs")).group(1))}


# ----- the real documents -----

def test_the_table_agrees_with_the_output_it_quotes():
    totals = table_totals()
    for label in ("Unit tests", "Fixture runs"):
        row = table_row(label)
        quoted = counts(row)
        assert len(quoted) >= (2 if label == "Unit tests" else 1), row  # the value, and the output in backticks
        assert all(number == totals[kind] for kind, number in quoted), row


@pytest.mark.parametrize("path", DOCS, ids=lambda path: str(path.relative_to(PROJECT_ROOT)))
def test_no_document_quotes_another_total(path):
    wrong = wrong_counts(path.read_text(encoding="utf-8"), table_totals())
    assert not wrong, (f"{path.name} quotes a test or fixture count that isn't docs/results.md's. "
                       f"Link to that table instead, or say when it was measured (YYYY-MM-DD): {wrong}")


# ----- the rule, on made-up text -----

TOTALS = {"tests": 900, "fixtures": 80}


@pytest.mark.parametrize("text", [
    "899 unit tests check the parser.",
    "All 1,900 tests pass.",
    "`uv run pytest`: 899 passed.",
    "77 fixture runs, all of them ours.",
    "It runs all 77 fixtures.",
    "It runs **77** fixtures.",
    "77 fixtures are ours.",
    "Of the fixture runs, all 77 match.",
    "The script makes 77\nfixture runs.",                        # over a line break
    "- 77 fixtures\n- measured on 2026-12-14",                  # the date is the next item's
    "1. 77 fixtures\n2. measured on 2026-12-14",
    "| Fixtures | 77 fixtures |\n| Date | 2026-12-14 |",         # ... or the next row's
    "77 fixtures.\n\nMeasured on 2026-12-14.",                  # ... or the next paragraph's
    "## 2026-12-14\n77 fixtures.",
])
def test_a_stale_count_is_found(text):
    assert len(wrong_counts(text, TOTALS)) == 1


@pytest.mark.parametrize("text", [
    "900 unit tests and 80 fixtures; all 80 match.",             # the table's own numbers
    "On 2026-12-14 all 77 fixtures\nmatched.",                   # dated, over a line break
    "| All 77 fixtures | 2026-12-14 |",
    "- 77 fixtures,\n  measured on 2026-12-14",
    "The 8 first fixtures; 7 runs; three fixtures; blind_5 tests something else.",
])
def test_a_right_or_dated_count_passes(text):
    assert wrong_counts(text, TOTALS) == []
