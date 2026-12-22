"""Commands in the docs can be pasted into zsh, the Mac's default shell (#301).

A script may hold `# comments`, but zsh at the prompt doesn't know them: the
"#" and every word after it become arguments. `docker build -t x .   # note`
then builds nothing, and `cp a b   # note` copies nothing. So no shell block
of these documents has a comment; what it said goes in the text around it.
"""

import re

import pytest

from sandglass import PROJECT_ROOT
from tests.test_doc_numbers import DOCS  # README, benchmark/README.md and every page of docs/

# A fenced block marked as shell commands, also one indented in a list.
SHELL_BLOCK_RE = re.compile(r"^[ \t]*```(?:bash|zsh|sh|shell)[ \t]*\n(.*?)^[ \t]*```", re.MULTILINE | re.DOTALL)
COMMENT_RE = re.compile(r"(?:^|\s)#")  # "a#b" (a link's anchor) is no comment


def comment_lines(markdown):
    return [line.strip() for block in SHELL_BLOCK_RE.findall(markdown) for line in block.splitlines()
            if COMMENT_RE.search(line)]


@pytest.mark.parametrize("path", DOCS, ids=lambda path: str(path.relative_to(PROJECT_ROOT)))
def test_no_shell_block_has_a_comment(path):
    found = comment_lines(path.read_text(encoding="utf-8"))
    assert not found, f"{path.name}: zsh takes these comments as arguments, say it in the text: {found}"


@pytest.mark.parametrize("markdown", [
    "```bash\ncp a b   # then edit it\n```\n",
    "```zsh\ncp a b # then edit it\n```\n",
    "```bash\n# 1. copy\ncp a b\n```\n",
    "- in a list:\n  ```bash\n  uv sync\n  uv run x \\\n      --env A=1   # must be absolute\n  ```\n",
])
def test_a_comment_is_found(markdown):
    assert len(comment_lines(markdown)) == 1


@pytest.mark.parametrize("markdown", [
    "```bash\ncp a b\n```\n\n# A heading, not a command\n\n```bash\nuv sync\n```\n",
    "```bash\ndocker build https://github.com/x/y.git#v1\n```\n",
    "```yaml\nallow: false   # a YAML comment is fine\n```\n",
])
def test_anything_else_is_not(markdown):
    assert comment_lines(markdown) == []
