"""README.md (#276): short, correct on GitHub and on PyPI, and the same diagrams as docs/.

The README is also the package's description on PyPI. PyPI has no repository
around it, so a relative link breaks there, and it shows a Mermaid diagram as
its source, so a sentence after each diagram must say the same in words.
"""

import re

import pytest

from sandglass import PROJECT_ROOT
from tests.test_doc_numbers import counts, units

README = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
BLOB = "https://github.com/nabulsi019/sandglass-mcp/blob/main/"
LINKS = re.findall(r"\]\(([^)\s]+)\)", README)
MERMAID_RE = re.compile(r"^```mermaid\n(.*?)^```\n", re.MULTILINE | re.DOTALL)


def anchors(markdown):
    """The heading anchors GitHub gives a page: lowercase, punctuation removed, spaces as dashes."""
    headings = re.findall(r"^#{1,6} (.+)$", re.sub(r"^```.*?^```", "", markdown, flags=re.MULTILINE | re.DOTALL),
                          re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-") for heading in headings}


def test_the_readme_is_short():
    assert len(README.splitlines()) <= 200, "details belong in docs/"


@pytest.mark.parametrize("link", sorted(set(LINKS)))
def test_every_link_works_outside_the_repository_too(link):
    assert link.startswith(("https://", "#")), "relative links break on PyPI"
    if link.startswith("#"):
        assert link[1:] in anchors(README)
    elif link.startswith(BLOB):
        path, _, anchor = link.removeprefix(BLOB).partition("#")
        page = PROJECT_ROOT / path
        assert page.is_file(), path
        assert not anchor or anchor in anchors(page.read_text(encoding="utf-8")), link


def test_both_diagrams_are_explained_and_the_same_as_in_the_docs():
    diagrams = MERMAID_RE.findall(README)
    assert len(diagrams) == 2
    assert README.count("```\n\nIn words: ") == 2  # what PyPI's readers get instead
    for diagram, page in zip(diagrams, ("how-it-works.md", "usage.md")):
        text = (PROJECT_ROOT / "docs" / page).read_text(encoding="utf-8")
        assert MERMAID_RE.findall(text) == [diagram], f"docs/{page} has another version of this diagram"


def test_the_readme_quotes_no_test_or_fixture_count():
    # Those totals are only in docs/results.md (#263); the README links to it.
    assert not [unit for unit in units(README) if counts(unit)]
    assert BLOB + "docs/results.md" in LINKS
