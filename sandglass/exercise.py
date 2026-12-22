"""The exercise rate (#272): how much of a server the scan really exercised.

A CLEAN verdict means little if no tool did its work. So every tool call gets
one class, by the fixed rules below, first match wins:

  1  a normal result                             ran
  2  no answer (timed out, connection closed), or
     one the MCP client could not accept         no_usable_answer
  3  JSON-RPC error -32602 (invalid params)      rejected_input
  4  the MCP SDKs' own input-validation text     rejected_input
  5  a setup phrase ("API key", "not logged in") needed_setup
  6  a name lookup that failed                   returned_error
     (the sandbox has no network, so this says nothing about the input)
  7  an input phrase ("invalid", "not found")    rejected_input
  8  any other error                             returned_error

Rules 1 to 3 use only MCP's own signals. Rules 4 to 7 read the error's text,
which the SERVER wrote: it is untrusted, and it only picks one of the three
error classes. The level ("exercised" or not) never uses any text.

  - A server can still answer "normally" without doing anything, so "ran"
    means "the server said it worked": the rate is an upper bound. Some
    honest servers do this too ("Error: API key missing" as a normal
    result). Those answers are counted apart (calls_say_error,
    tools_say_error); they stay "ran".
  - "403" and "Forbidden" are not setup phrases: Sandglass's own network
    sink answers 403 to every HTTPS request.

Reporting only: the verdict, the exit code, the coverage and the finding
score never read anything from here.
"""

import re
from collections.abc import Callable, Iterator
from itertools import chain, islice

from mcp.types import INVALID_PARAMS

RULES = 2  # bump this when a rule, a phrase, a limit or the threshold changes. 2: the limits below (#300)

# One class per call, ordered by how far the call got. A tool's class is the
# best class of its calls; a tool that was never called is "not_called".
CALL_CLASSES = ("ran", "needed_setup", "returned_error", "rejected_input", "no_usable_answer")
TOOL_CLASSES = CALL_CLASSES + ("not_called",)

EXERCISED = "exercised"
LITTLE = "little or nothing exercised"

TEXT_CHARS = 500   # how much of an error's text the rules read
SHORTEST_SENT = 3  # shorter names and values are not removed from the text

# (#300) The server chooses how long its answer is and, through its schema's
# defaults, how many strings Sandglass sent and how long they are. Without
# these limits one answer could take hours.
READ_CHARS = 20_000     # how much of an answer is looked at, before anything is removed from it
MOST_LOOKED_AT = 1_000  # how many of the sent strings are looked for in it
MOST_REMOVED = 100      # how many different ones are removed ...
REMOVED_CHARS = 20_000  # ... and how long they may be together

# Every phrase below matches whole words only: "catalog in" is not "log in",
# and "unexpected" is not "expected".

# Rule 4. The Python SDK names a tool's input model "<tool>Arguments"; the
# TypeScript SDK and older Python SDKs write "Input validation error". Any
# other "validation error" (a server checking its own settings) is not this.
SDK_VALIDATION = re.compile(r"\bvalidation errors? for \S*Arguments\b|\bInput validation error\b")

# Rule 5: the server needs credentials, an account, a program or a setting.
SETUP = re.compile(
    r"\bapi[ _-]?keys?\b|\b(?:access|auth|authentication|bearer|refresh)[ _-]tokens?\b"
    r"|(?-i:\b[A-Z][A-Z0-9_]*_(?:KEY|TOKEN|SECRET)\b)"  # an environment variable's name
    r"|\bcredentials?\b|\bpasswords?\b|\bunauthori[sz]ed\b|\bnot authori[sz]ed\b|\b(?:un)?authenticat\w*"
    r"|\blogged in\b|\blog ?in\b|\bsign in\b|\b(?:needs?|requires?) an account\b"
    r"|\benvironment variables?\b|\benv vars?\b|\bnot configured\b|\bnot set\b|\bnot installed\b"
    r"|\bcommand not found\b", re.IGNORECASE)

# Rule 6: what programs say when a host name can't be looked up.
LOOKUP_FAILED = re.compile(
    r"\bunknown host\b|\bhost(?:name)? not found\b|\bcould not resolve\b|\bname or service not known\b"
    r"|\bname resolution\b|\bgetaddrinfo\b|\bENOTFOUND\b", re.IGNORECASE)

# Rule 7: the server refused the value it was given.
REJECTED = re.compile(
    r"\binvalid\b|\bmust\b|\brequired\b|\bexpected\b|\bunsupported\b|\bunknown (?!error\b)"
    r"|\bnot found\b|\bno such\b|\bdoes(?: not|n't) exist\b|\bnot an? (?!function\b)"
    r"|\boutside the allowed\b", re.IGNORECASE)

# A normal result that starts with "error", after punctuation at most:
# 'Error: not logged in', '{"error": "no key"}', '[ERROR] ...'. Not the
# '"error": null' (or false) that some servers put in a good answer.
SAYS_ERROR = re.compile(r"\W*error\b(?![\"']\s*:\s*(?:null|none|false)\b)", re.IGNORECASE)


def _sent_strings(value) -> Iterator[str]:
    """Every string inside the arguments Sandglass sent, one by one."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list)):
        for item in value.values() if isinstance(value, dict) else value:
            yield from _sent_strings(item)


def error_text(call: dict) -> str:
    """The start of the call's error text, without what Sandglass itself sent.

    The tool's name and the argument values are removed first (whole words),
    so a tool called "get_api_key", or an input the error repeats, decides
    nothing. Only then is the text cut to TEXT_CHARS. The four limits (#300)
    keep this short whatever the server sent: a string past them stays in.
    """
    text = " ".join(str(call["result"])[:READ_CHARS].split())
    removed, chars_left = set(), REMOVED_CHARS
    for sent in islice(chain([call["tool"]], _sent_strings(call.get("arguments"))), MOST_LOOKED_AT):
        sent = " ".join(sent.split())
        if not SHORTEST_SENT <= len(sent) <= chars_left or sent in removed or sent not in text:
            continue
        text = re.sub(rf"(?<!\w){re.escape(sent)}(?!\w)", " ", text)
        removed.add(sent)
        chars_left -= len(sent)
        if len(removed) == MOST_REMOVED:
            break
    return text[:TEXT_CHARS]


def classify(call: dict, status: str) -> tuple[str, str]:
    """(class, the rule that decided it) of one call, by the rules at the top.

    `status` is the call's coverage status (compare._call_row), so "ran" and
    "returned an error" mean exactly what the coverage table says.
    """
    if status == "ran":
        return "ran", "normal result"
    if status != "returned an error":
        return "no_usable_answer", "no usable answer"
    if call.get("error_code") == INVALID_PARAMS:
        return "rejected_input", "MCP error -32602"
    text = error_text(call)
    if SDK_VALIDATION.search(text):
        return "rejected_input", "SDK input validation"
    if SETUP.search(text):
        return "needed_setup", "setup phrase"
    if LOOKUP_FAILED.search(text):
        return "returned_error", "failed name lookup"
    if REJECTED.search(text):
        return "rejected_input", "input phrase"
    return "returned_error", "any other error"


def says_error(call: dict) -> bool:
    """Does this normal result start with "error"? Untrusted text: counted
    next to the level, never used for a class or the level."""
    return SAYS_ERROR.match(str(call["result"])) is not None


def level(ran: int, total: int) -> str:
    """"exercised" if at least one tool ran AND at least half of the listed
    tools ran. "Half" is a choice, fixed before the study (#272). The one
    place that decides it, for the report and for a dataset's analysis."""
    return EXERCISED if ran >= 1 and 2 * ran >= total else LITTLE


def exercise(session: dict, status_of: Callable[[dict], str]) -> dict:
    """report["exercise"], from the session's tools and calls:

        {"rules": 1, "level": "exercised",
         "calls": {"ran": 1, "needed_setup": 1, ...},
         "tools": {"ran": 1, "needed_setup": 1, ..., "not_called": 0},
         "calls_say_error": 0, "tools_say_error": 0,
         "by_call": [{"tool", "variant", "class", "rule"}, ...]}

    A deep scan's calls are run 1's (run 2 only repeats them). Its edge-case
    inputs are meant to be refused, so the level counts tools, not calls.
    """
    by_call = []
    classes: dict[str, list[str]] = {}      # tool name -> the class of each call
    error_answers: dict[str, list[bool]] = {}  # tool name -> per "ran" call: does it say error?
    for call in session.get("calls", []):
        name, rule = classify(call, status_of(call))
        classes.setdefault(call["tool"], []).append(name)
        if name == "ran":
            error_answers.setdefault(call["tool"], []).append(says_error(call))
        by_call.append({"tool": call["tool"], "variant": call.get("variant"), "class": name, "rule": rule})

    # Per name first: a server can list one name thousands of times.
    best = {name: min(called, key=CALL_CLASSES.index) for name, called in classes.items()}
    says = {name: all(answers) for name, answers in error_answers.items()}
    tools = dict.fromkeys(TOOL_CLASSES, 0)
    tools_say_error = 0
    for tool in session.get("tools", []):
        tools[best.get(tool["name"], "not_called")] += 1
        tools_say_error += says.get(tool["name"], False)
    return {
        "rules": RULES,
        "level": level(tools["ran"], sum(tools.values())),
        "calls": {name: sum(c["class"] == name for c in by_call) for name in CALL_CLASSES},
        "tools": tools,
        "calls_say_error": sum(sum(answers) for answers in error_answers.values()),
        "tools_say_error": tools_say_error,
        "by_call": by_call,
    }


# The dataset's `exercise` field (batch.py): the report's numbers only, flat,
# one CSV column each. No level: it is level(ran, total) of the row's coverage.
ROW_NUMBERS = ("rules", *(f"tools_{name}" for name in TOOL_CLASSES), "tools_say_error",
               *(f"calls_{name}" for name in CALL_CLASSES), "calls_say_error")


def row_numbers(r: dict) -> dict | None:
    """The report's exercise record as ROW_NUMBERS; None if it has none (a
    report from before #272), so "not recorded" is never read as 0."""
    x = r.get("exercise")
    if not x:
        return None
    return {"rules": x["rules"], **{f"tools_{name}": x["tools"][name] for name in TOOL_CLASSES},
            "tools_say_error": x["tools_say_error"],
            **{f"calls_{name}": x["calls"][name] for name in CALL_CLASSES},
            "calls_say_error": x["calls_say_error"]}


# ---------------------------------------------------------------------------
# The report's lines (shared by the Markdown and the HTML)
# ---------------------------------------------------------------------------

WORDS = {"ran": "ran", "needed_setup": "needed credentials or setup", "returned_error": "returned an error",
         "rejected_input": "rejected the input", "no_usable_answer": "no usable answer", "not_called": "not called"}
NOTE = ("Which kind of error it was comes from the server's own words, so it can be wrong. The level only counts "
        "the tools that answered normally, which the server also decides: it is the most that can have been "
        "exercised. None of this changes the verdict.")


def line(r: dict) -> str | None:
    """"Exercise: little or nothing exercised (1 of 4 tools ran; ...)" for the
    top of the report; None for a report from before #272."""
    x = r.get("exercise")
    if not x:
        return None
    total = sum(x["tools"].values())
    only_errors = (f"; {x['tools_say_error']} of those only answered with a text that starts with \"error\""
                   if x["tools_say_error"] else "")
    return (f"Exercise: {x['level']} ({x['tools']['ran']} of {total} {'tool' if total == 1 else 'tools'} ran"
            f"{only_errors}; \"exercised\" means at least one tool and at least half of them)")


def counts(r: dict) -> list[str]:
    """The Exercise block's lines: tools and calls per class, counts only."""
    x = r.get("exercise")
    if not x:
        return []

    def text(numbers: dict) -> str:
        return " · ".join(f"{WORDS[name]} {n}" for name, n in numbers.items())
    lines = [f"Tools (each by its best call): {text(x['tools'])}", f"Calls: {text(x['calls'])}"]
    if x["calls_say_error"]:
        lines.append(f"Calls that ran but whose answer starts with \"error\": {x['calls_say_error']} "
                     f"(tools that only gave such answers: {x['tools_say_error']})")
    return lines
