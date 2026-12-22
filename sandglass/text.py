"""Text Sandglass didn't write, made harmless to show (#259).

A package, a server, a trace or a policy file can hold any character. Shown
as it is, an escape sequence can move the terminal's cursor and overwrite a
line, a newline can fake a line of Sandglass's own ("Verdict: CLEAN"), and an
invisible character can hide or reorder text. Everything Sandglass prints or
writes as Markdown goes through one of these functions. The JSON report keeps
the original text (JSON escapes it).

    terminal(text)        one line for the terminal
    terminal_lines(text)  several lines (a tool's result, a log)
    code(text)            a Markdown code span
    md(text)              plain text inside Markdown
    table_code(text)      a code span inside a Markdown table cell
    fenced(text)          one line inside a ``` block
    html_text(text)       text or an attribute inside HTML

This file is the only place that says which characters are unsafe.
"""

import html
import re
import unicodedata

# Unicode categories: Cc control characters (escape, newline, tab), Cf
# invisible format characters (zero-width, bidi, tags), Zl and Zp line and
# paragraph separators, Cs lone surrogates (they can't be written as UTF-8).
UNSAFE_CATEGORIES = {"Cc", "Cf", "Zl", "Zp", "Cs"}


def is_unsafe(char: str) -> bool:
    """Can this character hide, move or reorder text? Also the whole block
    U+E0000 to U+E0FFF: tags and variation selectors, all invisible."""
    return unicodedata.category(char) in UNSAFE_CATEGORIES or 0xE0000 <= ord(char) <= 0xE0FFF


def replace_unsafe(text, replacement: str = "?") -> str:
    """Every unsafe character replaced; ordinary text is returned as it is."""
    return "".join(replacement if is_unsafe(char) else char for char in str(text))


def terminal(text) -> str:
    """One line for the terminal: unsafe characters, newlines too, are "?"."""
    return replace_unsafe(text)


def terminal_lines(text) -> list[str]:
    """Text of several lines for the terminal. Every line after the first
    starts with "  | ", so none can pass for a line of Sandglass's own."""
    first, *rest = str(text).replace("\r\n", "\n").replace("\t", "    ").split("\n")
    return [terminal(first)] + [f"  | {terminal(line)}" for line in rest]


def code(text) -> str:
    """A Markdown code span: unsafe characters and backticks are left out, so
    the text can't end the span or break the line."""
    return "`" + replace_unsafe(text, "").replace("`", "") + "`"


# Written as HTML entities, which Markdown shows as the plain character. A
# backslash too: in front of an escaped character it would undo the escape. And
# "&", or the text could write an unsafe character as an entity: "&#x202e;".
MD_ENTITIES = str.maketrans({"&": "&amp;", "\\": "&#92;", "`": "&#96;", "<": "&lt;", "[": "&#91;", "|": "&#124;"})


def md(text) -> str:
    """Plain text inside Markdown, also in a table cell: a newline is a
    space, other unsafe characters are "?", and nothing in it can make HTML,
    an image, a code span, a new cell, or a link that hides where it goes. (A
    bare web address may still become a link: it shows where it goes.)"""
    return replace_unsafe(str(text).replace("\n", " ")).translate(MD_ENTITIES)


def table_code(text) -> str:
    """A code span inside a Markdown table cell: a newline is a space, and
    "|" is written "\\|". After a backslash, a space goes in first: "\\\\|"
    would be an escaped backslash and then the end of the cell."""
    return code(str(text).replace("\n", " ")).replace("\\|", "\\ |").replace("|", "\\|")


def fenced(text) -> str:
    """One line inside a ``` block, which it can't close."""
    return replace_unsafe(text).replace("```", "'''")


# Half of a character pair, possible in JSON: it can't be written as UTF-8.
LONE_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def html_text(text) -> str:
    """Any value escaped for HTML text or an attribute (quotes too)."""
    return html.escape(LONE_SURROGATE_RE.sub("?", str(text)), quote=True)
