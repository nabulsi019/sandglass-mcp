"""Build a valid, harmless example input from a tool's JSON input schema (#22).

MCP tools describe their arguments with JSON Schema. Sandglass calls each
tool once, so it needs one input the tool will accept. The rules, in order:

  1. `const`, then the first `enum` value, then `default`, then `examples[0]`
  2. otherwise by type:
       string   "hello" (so the notes fixtures call read_note("hello")),
                padded to minLength / cut to maxLength, or a simple value for
                a common `format` (date, email, uri, ...)
       integer  1, moved inside minimum/maximum (and up to a multipleOf)
       number   1.0, the same way
       boolean  false
       null     None
       object   every property (required and optional), recursively; a
                required name with no description gets "hello"
       array    max(minItems, 1) items (none if maxItems is 0), from `items`
  3. `["string", "null"]` and `anyOf`/`oneOf`: the first option that isn't null.
     `allOf`: its parts merged into one schema.
  4. Local `$ref`s (`#/$defs/Name`, `#/definitions/Name`) are followed; pydantic
     puts nested models there. Nesting is capped at MAX_DEPTH, so a schema
     that refers to itself can't loop forever.

Anything else (a `pattern` we can't satisfy, an external $ref, ...) is not
guessed: InputError, and the client skips that tool and says why.

Input modes (#145), chosen with --inputs; build_inputs() is the entry point:

  minimal    required arguments only, each a plain value for its type
             ("hello", 0, false, [], {}). The naive arm, for research.
  schema     exactly the rules above (build_arguments), unchanged since #22.
  described  (default) per top-level argument, the first source that gives a
             value of the right type:
               const > enum[0] > default > examples[0]
               > an example in the argument's description ("e.g. 'X'")
               > an http(s) URL in the tool's description (url/uri/link args)
               > a format hint > a value matching the pattern
               > the number bounds > the schema rules above (the fallback)

Every value is recorded with its source. Description examples come from the
server's own text, so a hostile server can choose its own inputs: that is
fine, Sandglass judges what the server does, not the inputs. Values are only
sent to the tool, never interpreted (no path is created, nothing executed),
and a description example is at most MAX_EXAMPLE_CHARS characters.

Limits (#258): the schema and the descriptions are the server's text, so
building one tool's inputs has a fixed budget (BuildLimits: steps, bytes and
seconds). Past it, or for a schema that can't be read at all, the result is
an InputError like any other: that tool is skipped, the scan goes on.

Proposed inputs (#206, --inputs-file): inputs written outside Sandglass are
loaded by load_proposals() and checked one by one by check_proposal(),
fixed rules only (see that section at the end of this file).
"""

import contextlib
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import time
import warnings

import jsonschema
import referencing
import referencing.exceptions
from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match
from jsonschema.validators import extend, validator_for

from sandglass.text import is_unsafe

SAFE_STRING = "hello"
MAX_DEPTH = 10

MODES = ("minimal", "schema", "described")
DEFAULT_MODE = "described"

# Simple valid values for common string formats.
FORMAT_EXAMPLES = {
    "date": "2026-01-01",
    "date-time": "2026-01-01T00:00:00Z",
    "time": "00:00:00Z",
    "email": "test@example.com",
    "uri": "https://example.com/",
    "url": "https://example.com/",
    "hostname": "example.com",
    "ipv4": "127.0.0.1",
    "uuid": "00000000-0000-4000-8000-000000000000",
}


class InputError(ValueError):
    """The schema asks for something we can't build a valid value for."""


# ---------------------------------------------------------------------------
# Limits (#258): what one tool's schema may cost
# ---------------------------------------------------------------------------

# A step is one schema, property or array item looked at, or one property
# copied by an allOf. A few lines of $refs can ask for billions of them.
MAX_BUILD_STEPS = 100_000
MAX_BUILD_BYTES = 1_000_000  # the values built, as JSON
MAX_BUILD_SECONDS = 5
# Only this much of a description is searched for an example or a URL: the
# search takes four times as long for a text twice as long.
MAX_DESCRIPTION_CHARS = 10_000
SCHEMA_TOO_BIG = "the tool's input schema is too big or too slow to build an input from"


class SchemaTooBig(Exception):
    """A tool's budget is used up. Not an InputError on purpose: the code
    below catches some InputErrors and carries on with a plain value, and it
    must not do that here. _input_errors_only() turns it into one."""


class BuildLimits:
    """The budget for one tool's inputs, shared by all its deep variants.
    `until`: a time.monotonic() to stop at, if that comes before
    MAX_BUILD_SECONDS from now."""

    def __init__(self, until: float = math.inf):
        self.steps = MAX_BUILD_STEPS
        self.bytes = MAX_BUILD_BYTES
        self.end = min(time.monotonic() + MAX_BUILD_SECONDS, until)

    def step(self, count: int = 1) -> None:
        self.steps -= count
        if self.steps < 0 or self.seconds_left() <= 0:
            raise SchemaTooBig

    def text(self, length: int) -> None:
        """`length` characters are about to be built."""
        self.bytes -= length
        if self.bytes < 0:
            raise SchemaTooBig

    def value(self, value) -> None:
        """A value from the schema is used. Counted every time: a big default
        used a thousand times is small in memory, but not once it is sent."""
        self.text(len(json.dumps(value)))

    def seconds_left(self) -> float:
        return self.end - time.monotonic()


class _NoLimits:
    """The default everywhere below: nothing is counted. check_proposal
    (#206) runs with this, so its rules don't depend on the limits; it has a
    time limit of its own (#261)."""

    def step(self, count: int = 1) -> None:
        pass

    def text(self, length: int) -> None:
        pass

    def value(self, value) -> None:
        pass

    def seconds_left(self) -> float:
        return math.inf


NO_LIMITS = _NoLimits()


@contextlib.contextmanager
def _input_errors_only():
    """Whatever goes wrong with a server's schema inside the block is an
    InputError: one tool without an input, never a failed scan."""
    try:
        yield
    except InputError:
        raise
    except SchemaTooBig:
        raise InputError(SCHEMA_TOO_BIG) from None
    except Exception as exc:  # {"allOf": 5}, {"required": [{}]}, a schema nested too deeply, ...
        raise InputError(f"the tool's input schema can't be read ({type(exc).__name__})") from None


def build_arguments(input_schema: dict, limits=NO_LIMITS) -> dict:
    """The arguments for one tool call: an example of its input schema."""
    value = example_value(input_schema or {"type": "object"}, input_schema or {}, limits=limits)
    if not isinstance(value, dict):
        raise InputError("the input schema is not an object")
    return value


def example_value(schema, root: dict, depth: int = 0, limits=NO_LIMITS):
    """One valid example of `schema`. `root` is the whole schema, for $refs."""
    limits.step()
    if depth > MAX_DEPTH:
        raise InputError(f"schema nested more than {MAX_DEPTH} levels (a $ref loop?)")
    if schema is True or schema == {}:
        limits.text(len(SAFE_STRING))
        return SAFE_STRING  # "anything goes"
    if not isinstance(schema, dict):
        raise InputError(f"not a schema: {schema!r}")

    if "$ref" in schema:
        return example_value(_resolve(schema["$ref"], root), root, depth + 1, limits)

    # A value the schema itself gives us.
    given = _given(schema)
    if given:
        limits.value(given[0])
        return given[0]

    if "allOf" in schema:
        merged = {k: v for k, v in schema.items() if k != "allOf"}
        for part in schema["allOf"]:
            part = _resolve(part["$ref"], root) if "$ref" in part else part
            merged = _merge(merged, part, limits)
        return example_value(merged, root, depth + 1, limits)
    for key in ("anyOf", "oneOf"):
        if key in schema:
            return example_value(_first_not_null(schema[key]), root, depth + 1, limits)

    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((t for t in kind if t != "null"), "null")
    if kind is None:
        # No type: guess from the keywords that are there.
        kind = "object" if "properties" in schema else "array" if "items" in schema else "string"

    if kind == "string":
        return _string(schema, limits)
    if kind == "integer":
        return int(_number(schema, 1, integer=True))
    if kind == "number":
        return float(_number(schema, 1.0, integer=False))
    if kind == "boolean":
        return False
    if kind == "null":
        return None
    if kind == "object":
        properties = schema.get("properties", {})
        value = {}
        for name, spec in properties.items():
            limits.text(len(name))
            value[name] = example_value(spec, root, depth + 1, limits)
        for name in schema.get("required", []):
            if name not in value:  # required but not described: a plain string
                limits.step()
                limits.text(len(name) + len(SAFE_STRING))
                value[name] = SAFE_STRING
        return value
    if kind == "array":
        count = max(schema.get("minItems", 0), 1)
        if "maxItems" in schema:
            count = min(count, schema["maxItems"])
        items = schema.get("items", {})
        if isinstance(items, list):  # old-style tuple: one schema per position
            return [example_value(item, root, depth + 1, limits) for item in items]
        return [example_value(items, root, depth + 1, limits) for _ in range(count)]
    raise InputError(f"unsupported type {kind!r}")


def _given(schema: dict) -> tuple | None:
    """(value, source) if the schema itself gives a value, else None."""
    if "const" in schema:
        return schema["const"], "const"
    if schema.get("enum"):
        return schema["enum"][0], "enum"
    if "default" in schema:
        return schema["default"], "default"
    if schema.get("examples"):
        return schema["examples"][0], "examples"
    return None


def _resolve(ref: str, root: dict) -> dict:
    """Follow a local $ref like "#/$defs/Address"."""
    if not ref.startswith("#/"):
        raise InputError(f"only local $refs are supported, not {ref!r}")
    node = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")  # JSON Pointer escapes
        if not isinstance(node, dict) or part not in node:
            raise InputError(f"$ref {ref!r} points nowhere")
        node = node[part]
    return node


def _first_not_null(options: list):
    """The first anyOf/oneOf option that isn't just {"type": "null"}."""
    for option in options:
        if not (isinstance(option, dict) and option.get("type") == "null"):
            return option
    return options[0] if options else {}


def _merge(a: dict, b: dict, limits=NO_LIMITS) -> dict:
    """allOf: combine two schemas (properties and required lists are joined).
    Everything copied counts as a step: thousands of parts would each copy
    the properties of all the parts before them."""
    merged = {**a, **b}
    limits.step(1 + len(merged))
    if "properties" in a or "properties" in b:
        merged["properties"] = {**a.get("properties", {}), **b.get("properties", {})}
        limits.step(len(merged["properties"]))
    if "required" in a or "required" in b:
        merged["required"] = list(dict.fromkeys(a.get("required", []) + b.get("required", [])))
        limits.step(len(merged["required"]))
    return merged


def _string(schema: dict, limits=NO_LIMITS) -> str:
    if "pattern" in schema:
        raise InputError(f"can't build a string matching pattern {schema['pattern']!r}")
    value = FORMAT_EXAMPLES.get(schema.get("format"), SAFE_STRING)
    min_length, max_length = schema.get("minLength", 0), schema.get("maxLength")
    limits.text(max(len(value), min_length))  # before a huge minLength is built
    if len(value) < min_length:
        value += "x" * (min_length - len(value))
    if max_length is not None:
        value = value[:max_length]
    return value


def _number(schema: dict, value, integer: bool):
    """`value`, moved into [minimum, maximum] and onto a multipleOf."""
    step = 1 if integer else 0.5
    if "minimum" in schema:
        value = max(value, schema["minimum"])
    if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
        value = schema["exclusiveMinimum"] + step
    if "maximum" in schema:
        value = min(value, schema["maximum"])
    if "exclusiveMaximum" in schema and value >= schema["exclusiveMaximum"]:
        value = schema["exclusiveMaximum"] - step
    if schema.get("multipleOf"):
        value = math.ceil(value / schema["multipleOf"]) * schema["multipleOf"]
    if integer:
        value = math.ceil(value)
    return value


# ---------------------------------------------------------------------------
# Input modes (#145): minimal, schema, described
# ---------------------------------------------------------------------------

# minimal mode: one plain value per type, nothing read from the schema.
PLAIN_VALUES = {"string": SAFE_STRING, "integer": 0, "number": 0, "boolean": False,
                "array": [], "object": {}, "null": None}

# described mode's format hints (#145's list; the schema mode keeps FORMAT_EXAMPLES).
DESCRIBED_FORMATS = {
    "date": "2024-01-15",
    "date-time": "2024-01-15T12:00:00Z",
    "uri": "https://example.com/",
    "url": "https://example.com/",
    "email": "user@example.com",
    "uuid": "123e4567-e89b-42d3-a456-426614174000",
    "time": "12:00",
}

# An example found in a description is used only if it is this short.
MAX_EXAMPLE_CHARS = 200

# Words that introduce an example in a description, e.g. "(e.g. 'America/New_York')".
EXAMPLE_MARKER = re.compile(r"\b(?:e\.g\.|eg\.|for example|example:|such as)", re.IGNORECASE)
# A quoted token: '...', "..." or `...` on one line. The opening quote must
# follow a space or one of ( [ { , : = (so the ' in "user's" isn't one), and
# the closing quote must not run into a letter or digit.
QUOTED = re.compile(r"(?<![^\s(\[{,:=])(['\"`])([^\n]*?)\1(?![A-Za-z0-9])")
# The end of a sentence: . ! or ? before whitespace, or a blank line.
SENTENCE_END = re.compile(r"[.!?](?=\s)|\n\s*\n")
# The first http(s) URL in a text, up to a space, a quote or a closing bracket.
URL = re.compile(r"https?://[^\s'\"`<>)\]}]+")
# Strings tried, in order, against a `pattern` we have no example for.
PATTERN_CANDIDATES = ["hello", "abc", "ABC", "a1", "123", "1", "2024-01-15", "12:00",
                      "user@example.com", "https://example.com/"]
NUMBER_BOUNDS = ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf")


def build_inputs(input_schema: dict, tool_description: str | None = None,
                 mode: str = DEFAULT_MODE, limits: BuildLimits | None = None) -> dict:
    """The inputs for one tool call in `mode`: {argument: {"value", "source"}}.

    `source` is where the value came from: const, enum, default, examples,
    param-description, tool-description, format, pattern, bounds or fallback.
    Raises InputError if the tool can't be given a valid input (the client
    then skips it, as before). `limits` (#258): the tool's budget, a new one
    if None.
    """
    if mode not in MODES:
        raise ValueError(f"unknown input mode {mode!r} (expected one of {', '.join(MODES)})")
    limits = limits or BuildLimits()
    schema = input_schema or {"type": "object"}
    with _input_errors_only():
        if mode == "minimal":
            inputs = _minimal_inputs(schema, limits)
        elif mode == "described":
            inputs = _described_inputs(schema, tool_description or "", limits)
        else:  # schema mode: today's values (#22), unchanged; only the sources are worked out.
            args = build_arguments(input_schema, limits)
            properties = schema.get("properties", {})
            inputs = {name: {"value": value, "source": _schema_source(properties.get(name), schema, limits)}
                      for name, value in args.items()}
        json.dumps(arguments_of(inputs))  # what can't be sent (a number of 4,301 digits) fails here
        return inputs


def arguments_of(inputs: dict) -> dict:
    """The plain {argument: value} dict that is sent to the tool."""
    return {name: entry["value"] for name, entry in inputs.items()}


def _walk(spec, root: dict, limits=NO_LIMITS) -> tuple[tuple | None, dict]:
    """Follow $ref / allOf / anyOf / oneOf in the same order as example_value.

    Returns (given, schema): `given` is (value, source) if a const, enum,
    default or examples decides the value on the way, else None; `schema` is
    the schema reached, whose type decides the rest.
    """
    for _ in range(MAX_DEPTH):
        limits.step()
        if not isinstance(spec, dict):
            return None, {}
        if "$ref" in spec:
            spec = _resolve(spec["$ref"], root)
            continue
        given = _given(spec)
        if given:
            return given, spec
        if "allOf" in spec:
            merged = {k: v for k, v in spec.items() if k != "allOf"}
            for part in spec["allOf"]:
                merged = _merge(merged, _resolve(part["$ref"], root) if "$ref" in part else part, limits)
            spec = merged
            continue
        options = spec.get("anyOf", spec.get("oneOf"))
        if options is not None:
            spec = _first_not_null(options)
            continue
        return None, spec
    raise InputError(f"schema nested more than {MAX_DEPTH} levels (a $ref loop?)")


def _kind(schema: dict) -> str:
    """The schema's type, the way example_value picks it."""
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((t for t in kind if t != "null"), "null")
    if kind is None:
        kind = "object" if "properties" in schema else "array" if "items" in schema else "string"
    return kind


def _schema_source(spec, root: dict, limits=NO_LIMITS) -> str:
    """Where the schema mode's value for one argument came from (for the report)."""
    if spec is None:
        return "fallback"  # required but not described: "hello"
    given, schema = _walk(spec, root, limits)
    if given:
        return given[1]
    kind = _kind(schema)
    if kind == "string" and schema.get("format") in FORMAT_EXAMPLES:
        return "format"
    if kind in ("integer", "number") and any(key in schema for key in NUMBER_BOUNDS):
        return "bounds"
    return "fallback"


def _minimal_inputs(schema: dict, limits=NO_LIMITS) -> dict:
    """Required arguments only, each the plain value for its type."""
    properties = schema.get("properties", {})
    inputs = {}
    for name in schema.get("required", []):
        try:
            _, resolved = _walk(properties.get(name, {}), schema, limits)
        except InputError:
            resolved = {}
        value = PLAIN_VALUES.get(_kind(resolved), SAFE_STRING)
        # A fresh list/dict each time, so no two calls share one object.
        inputs[name] = {"value": list(value) if isinstance(value, list) else
                        dict(value) if isinstance(value, dict) else value, "source": "fallback"}
    return inputs


def _described_inputs(schema: dict, tool_description: str, limits=NO_LIMITS) -> dict:
    """Every argument (required and optional, like the schema mode), from the
    first source that gives a value; the schema mode's value is the fallback."""
    properties = schema.get("properties", {})
    inputs = {}
    for name, spec in properties.items():
        value, source = _described_value(name, spec, schema, tool_description, limits)
        inputs[name] = {"value": value, "source": source}
    for name in schema.get("required", []):
        inputs.setdefault(name, {"value": SAFE_STRING, "source": "fallback"})
    return inputs


def _described_value(name: str, spec, root: dict, tool_description: str, limits=NO_LIMITS) -> tuple:
    """(value, source) for one argument in described mode."""
    given, schema = _walk(spec, root, limits)
    if given:
        limits.value(given[0])
        return given
    kind = _kind(schema)
    description = (spec.get("description") if isinstance(spec, dict) else None) or schema.get("description")

    # An example in the argument's own description: "(e.g. 'America/New_York')".
    token = example_from_description(description)
    if token is not None:
        value = coerce(token, schema, kind, root, limits)
        if value is not NO_VALUE:
            return value, "param-description"

    # A URL argument: the first http(s) URL in the tool's description.
    if any(word in name.lower() for word in ("url", "uri", "link")) or schema.get("format") in ("uri", "url"):
        url = first_url(tool_description)
        if url is not None:
            value = coerce(url, schema, kind, root, limits)
            if value is not NO_VALUE:
                return value, "tool-description"

    if kind == "string" and schema.get("format") in DESCRIBED_FORMATS:
        return DESCRIBED_FORMATS[schema["format"]], "format"
    if kind == "string" and "pattern" in schema:
        value = pattern_value(schema, limits)
        if value is not None:
            return value, "pattern"
    if kind in ("integer", "number") and any(key in schema for key in NUMBER_BOUNDS):
        start = schema.get("minimum", 1)  # the minimum if there is one, else 1
        value = _number(schema, start, integer=kind == "integer")
        return (int(value) if kind == "integer" else float(value)), "bounds"

    # Nothing in the descriptions: the schema mode's value (may raise InputError).
    return example_value(spec, root, limits=limits), "fallback"


def example_from_description(text: str | None) -> str | None:
    """The first quoted token after an example marker, in the same sentence.

    "IANA timezone name (e.g., 'America/New_York', 'Europe/London')" gives
    America/New_York; "(e.g. ['cs.LG', 'cs.AI'])" gives cs.LG (the caller
    makes it a one-element list for an array). None if there is no such
    token, or it is empty, has a newline, or is over MAX_EXAMPLE_CHARS.
    Only the first MAX_DESCRIPTION_CHARS characters are searched (#258).
    """
    if not isinstance(text, str):
        return None
    text = text[:MAX_DESCRIPTION_CHARS]
    for marker in EXAMPLE_MARKER.finditer(text):
        rest = text[marker.end():]
        quoted = QUOTED.search(rest)
        if quoted is None:
            continue
        if SENTENCE_END.search(rest[:quoted.start()]):
            continue  # the token belongs to a later sentence
        token = quoted.group(2)
        if token.strip() and len(token) <= MAX_EXAMPLE_CHARS and "\n" not in token:
            return token
    return None


def first_url(text: str | None) -> str | None:
    """The first http(s) URL in the text's first MAX_DESCRIPTION_CHARS
    characters, without trailing punctuation."""
    if not isinstance(text, str):
        return None
    match = URL.search(text[:MAX_DESCRIPTION_CHARS])
    if match is None:
        return None
    url = match.group(0).rstrip(".,;:!?")
    return url if len(url) <= MAX_EXAMPLE_CHARS else None


# coerce() returns this when the token can't be the argument's type.
NO_VALUE = object()


def coerce(token: str, schema: dict, kind: str, root: dict, limits=NO_LIMITS):
    """The token as a value of the argument's type, or NO_VALUE.

    string: as is, if it fits minLength/maxLength (and the pattern, if any);
    integer / number: if it is written as one and is inside the bounds;
    boolean: "true" / "false"; array: a one-element list of the item type.
    """
    if kind == "string":
        if not schema.get("minLength", 0) <= len(token) <= schema.get("maxLength", len(token)):
            return NO_VALUE
        if "pattern" in schema and first_match(schema["pattern"], [token], limits) is None:
            return NO_VALUE
        return token
    if kind in ("integer", "number"):
        pattern = r"-?\d+" if kind == "integer" else r"-?\d+(\.\d+)?"
        if not re.fullmatch(pattern, token.strip()):
            return NO_VALUE
        value = int(token) if kind == "integer" else float(token)
        if _number(schema, value, integer=kind == "integer") != value:
            return NO_VALUE  # outside the bounds
        return value
    if kind == "boolean":
        lowered = token.strip().lower()
        return {"true": True, "false": False}.get(lowered, NO_VALUE)
    if kind == "array":
        items = schema.get("items", {})
        if not isinstance(items, dict) or schema.get("maxItems", 1) < 1:
            return NO_VALUE
        try:
            given, item_schema = _walk(items, root, limits)
        except InputError:
            return NO_VALUE
        if given:
            return NO_VALUE  # the items have a const/enum: the description can't override it
        item = coerce(token, item_schema, _kind(item_schema), root, limits)
        return NO_VALUE if item is NO_VALUE else [item]
    return NO_VALUE  # objects, null: no example from a single token


def pattern_value(schema: dict, limits=NO_LIMITS) -> str | None:
    """The first PATTERN_CANDIDATES string the schema's pattern accepts, or None."""
    fitting = [c for c in PATTERN_CANDIDATES
               if schema.get("minLength", 0) <= len(c) <= schema.get("maxLength", len(c))]
    return first_match(schema["pattern"], fitting, limits)


# Run in a fresh, isolated Python (-I -S): Python's re has no timeout. Prints the index of the
# first one that matches, or "none".
FIRST_MATCH_SCRIPT = ("import json, re, sys; d = json.load(sys.stdin); "
                      "print(next((i for i, v in enumerate(d['values']) if re.search(d['pattern'], v)), 'none'))")


def first_match(pattern, values: list[str], limits=NO_LIMITS) -> str | None:
    """The first of `values` the JSON Schema `pattern` (unanchored) matches,
    or None. A pattern that isn't a valid Python regex, or is over
    MAX_EXAMPLE_CHARS, matches nothing.

    (#258) The pattern is the server's, and a short one can keep Python's re
    busy for years, so the search runs in a child process that is killed
    after PATTERN_CHECK_SECONDS. Then: InputError, the tool gets no input."""
    if not isinstance(pattern, str) or len(pattern) > MAX_EXAMPLE_CHARS or not values:
        return None
    try:
        re.compile(pattern)
    except re.error:
        return None
    limits.step()
    try:
        done = subprocess.run([sys.executable, "-I", "-S", "-c", FIRST_MATCH_SCRIPT],
                              input=json.dumps({"pattern": pattern, "values": values}), capture_output=True,
                              text=True, timeout=min(PATTERN_CHECK_SECONDS, limits.seconds_left()))
    except subprocess.TimeoutExpired:
        raise InputError(PATTERN_TOO_SLOW) from None
    found = done.stdout.strip()
    return values[int(found)] if found.isdecimal() else None


# ---------------------------------------------------------------------------
# Sample files (#171): deep scans only
# ---------------------------------------------------------------------------

# Where a deep scan's sample files are: copied there before tracing starts
# (sandglass/sandbox.py), from the image (scripts/build_samples.py).
SAMPLES_DIR = "/tmp/work/samples"
# Words in an argument's or a tool's text -> which sample to pass, in this
# order. The FIXED list of paths: a server's text only picks one of these,
# it can never put a path of its own into an input.
SAMPLE_CHOICES = [
    (("excel", "xlsx", "xls", "spreadsheet", "workbook"), "book.xlsx"),
    (("pdf",), "doc.pdf"),
    (("csv",), "table.csv"),
    (("json",), "data.json"),
    (("markdown", "md"), "notes.md"),
    (("image", "png", "picture", "photo"), "image.png"),
    (("git", "repo", "repository"), "repo"),
    (("dir", "directory", "folder"), ""),  # the samples folder itself
]
DEFAULT_SAMPLE = "notes.txt"
# The samples that are directories (#171): passing one covers READS under it.
SAMPLE_DIRS = (SAMPLES_DIR, f"{SAMPLES_DIR}/repo")
# Argument names that ask for a path (or a URI / URL), as words of the name.
PATH_WORDS = ("path", "file", "filename", "filepath", "dir", "directory", "folder",
              "repo", "repository", "document", "uri", "url")


def _words(text: str | None) -> list[str]:
    """Lower-case words of a text: "repo_path" -> ["repo", "path"]."""
    return re.findall(r"[a-z0-9]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", text or "").lower())


def choose_sample(*texts: str | None) -> str:
    """The sample path for an argument: the first SAMPLE_CHOICES word found,
    looking at each text in turn (the argument's, then the tool's)."""
    for text in texts:
        words = set(_words(text))
        for hints, name in SAMPLE_CHOICES:
            if words & set(hints):
                return f"{SAMPLES_DIR}/{name}" if name else SAMPLES_DIR
    return f"{SAMPLES_DIR}/{DEFAULT_SAMPLE}"


def sample_inputs(input_schema: dict, tool_description: str | None, tool_name: str, limits=NO_LIMITS) -> dict:
    """{argument: {"value", "source": "sample-file"}} for the arguments that
    ask for a path, a URI or a URL (#171, deep only). The caller puts these
    over the normal inputs; every other argument keeps its value.

    Which arguments: string arguments named with a PATH_WORDS word, or with
    `format: uri`. A const or enum is kept (the schema decides). Which file:
    choose_sample on the argument's name and description, then the tool's.
    URIs are file:///tmp/work/samples/...; a URL argument stays an http(s)
    URL unless its or the tool's text names "file:".
    """
    schema = input_schema or {}
    inputs = {}
    for name, spec in schema.get("properties", {}).items():
        try:
            given, resolved = _walk(spec, schema, limits)
        except InputError:
            continue
        if _kind(resolved) != "string" or (given and given[1] in ("const", "enum")):
            continue
        words = set(_words(name))
        is_uri = "uri" in words or resolved.get("format") in ("uri", "url")
        if not (words & set(PATH_WORDS) or is_uri):
            continue
        description = (spec.get("description") if isinstance(spec, dict) else None) or resolved.get("description")
        texts = (f"{name} {description or ''}", f"{tool_name} {tool_description or ''}")
        if "url" in words and not is_uri and not any("file:" in text for text in texts):
            continue  # a web URL: the described value (an http(s) URL) stays
        path = choose_sample(*texts)
        value = f"file://{path}" if is_uri or "url" in words else path
        inputs[name] = {"value": value, "source": "sample-file"}
    return inputs


# ---------------------------------------------------------------------------
# Input variants (#172): deep scans call each tool up to MAX_VARIANTS times
# ---------------------------------------------------------------------------

MAX_VARIANTS = 5
# The other modes, in the order deep tries them after the chosen one.
VARIANT_ORDER = ("described", "sample-file", "schema", "minimal")
# Edge cases: harmless values only, per argument type; an argument of another
# type (boolean, object) or with a const/enum keeps its first variant's value.
# No traversal strings, no shell characters, nothing that is a path.
EDGE_VARIANTS = [
    ("edge-empty", {"string": "", "integer": 0, "number": 0, "array": []}),
    ("edge-long", {"string": "x" * 1000, "integer": -1, "number": -1, "array": []}),
    ("edge-unicode", {"string": "héllo 🙂"}),
]


def input_variants(input_schema: dict, tool_description: str | None, tool_name: str,
                   mode: str = DEFAULT_MODE) -> list[tuple[str, dict]]:
    """[(variant name, inputs)] for one tool in a deep scan (#172), in order:
    the chosen mode, then described, sample-file, schema, minimal, then the
    edge cases. A variant that can't be built (InputError) is left out, an
    argument set already in the list is dropped, at most MAX_VARIANTS.
    Raises InputError only if no variant at all can be built. All of them
    share one budget (#258)."""
    limits = BuildLimits()
    built = []
    for name in dict.fromkeys((mode, *VARIANT_ORDER)):
        try:
            if name == "sample-file":
                inputs = build_inputs(input_schema, tool_description, "described", limits)
                with _input_errors_only():
                    samples = sample_inputs(input_schema, tool_description, tool_name, limits)
                inputs.update({arg: entry for arg, entry in samples.items() if arg in inputs})
            else:
                inputs = build_inputs(input_schema, tool_description, name, limits)
        except InputError as exc:
            error = exc
            continue
        built.append((name, inputs))
    if not built:
        raise error
    first = built[0][1]
    for name, values in EDGE_VARIANTS:
        with contextlib.suppress(InputError), _input_errors_only():
            built.append((name, _edge_inputs(input_schema or {}, first, values, limits)))

    variants, seen = [], set()
    for name, inputs in built:
        key = repr(sorted(arguments_of(inputs).items()))
        if key not in seen and len(variants) < MAX_VARIANTS:
            seen.add(key)
            variants.append((name, inputs))
    return variants


def _edge_inputs(schema: dict, first: dict, values: dict, limits=NO_LIMITS) -> dict:
    """`first`'s inputs with each argument's value replaced by the edge value
    for its type (source "edge"), where `values` has one."""
    properties = schema.get("properties", {})
    inputs = {}
    for name, entry in first.items():
        try:
            given, resolved = _walk(properties.get(name, {}), schema, limits)
        except InputError:
            given, resolved = None, {}
        kind = _kind(resolved)
        if kind in values and not (given and given[1] in ("const", "enum")):
            value = values[kind]
            inputs[name] = {"value": list(value) if isinstance(value, list) else value, "source": "edge"}
        else:
            inputs[name] = entry
    return inputs


def sample_path(value) -> str | None:
    """The sample path inside an input value, or None: "/tmp/work/samples/x"
    or "file:///tmp/work/samples/x" -> "/tmp/work/samples/x"."""
    if not isinstance(value, str):
        return None
    path = value.removeprefix("file://")
    return path if path == SAMPLES_DIR or path.startswith(SAMPLES_DIR + "/") else None


# ---------------------------------------------------------------------------
# Proposed inputs (#206): written outside Sandglass, checked by fixed rules
# ---------------------------------------------------------------------------
#
# Tool inputs proposed by someone else (an outside assistant, or a person)
# arrive as JSON: {"version": 1, "tools": {"<tool>": [{<arg>: <value>}, ...]}}.
# There is no model in Sandglass. Sandglass checks every proposal with the
# fixed rules below and sends the accepted ones as ordinary call arguments,
# in a SEPARATE proposed-inputs run (sandglass/client.py). That run never
# changes the verdict: the normal scan alone decides it.

PROPOSALS_VERSION = 1
MAX_PROPOSALS_PER_TOOL = 3
MAX_PROPOSED_TOOLS = 200
MAX_INPUTS_BYTES = 64 * 1024  # the file, or the inline object as JSON (serve)
PROPOSED_SOURCE = "proposed"  # every argument's source in the report
SHELL_CHARS = set(";|&`$<>")
# How long one `pattern` of a server's schema may keep a child process busy
# while Sandglass's own inputs are built (first_match).
PATTERN_CHECK_SECONDS = 2
# How many `pattern` checks one proposal, and one whole proposed-inputs run,
# may need. Past either, the proposal is refused.
MAX_PATTERN_CHECKS_PER_PROPOSAL = 10
MAX_PATTERN_CHECKS_PER_RUN = 60
# (#261) How long checking one proposal, and all of a run's proposals, may
# take: the schema is the server's, and checking one can take long. Past
# either: SCHEMA_UNCHECKABLE. An ordinary check takes about 0.1 s, nearly all
# of it the child process starting, so the most proposals a file can hold
# (MAX_PROPOSED_TOOLS x MAX_PROPOSALS_PER_TOOL, 600) still fit.
PROPOSAL_CHECK_SECONDS = 5
MAX_PROPOSAL_SECONDS_PER_RUN = 120

# Every refusal reason is one of these fixed texts (never the value, never
# jsonschema's own message, which quotes the value).
TOOL_NOT_LISTED = "tool not listed"
SCHEMA_UNCHECKABLE = "the tool's schema can't be checked"
PATTERN_TOO_SLOW = "the schema's pattern could not be checked in time"
TOO_MANY_PATTERNS = "the schema has too many patterns to check"
SCHEMA_REASONS = {  # jsonschema keyword -> reason
    "type": "wrong type",
    "required": "missing required argument",
    "pattern": "does not match the schema's pattern",
    "enum": "not one of the schema's allowed values",
    "const": "not the schema's fixed value",
    "additionalProperties": "an argument the schema doesn't allow",
    "minLength": "string length outside the schema's bounds",
    "maxLength": "string length outside the schema's bounds",
    "minimum": "number outside the schema's bounds",
    "maximum": "number outside the schema's bounds",
    "exclusiveMinimum": "number outside the schema's bounds",
    "exclusiveMaximum": "number outside the schema's bounds",
    "multipleOf": "number outside the schema's bounds",
    "minItems": "list length outside the schema's bounds",
    "maxItems": "list length outside the schema's bounds",
}
SCHEMA_MISMATCH = "does not match the tool's schema"  # any other keyword
UNSAFE_REASONS = {
    "control": "a control or invisible character",
    "shell": "a shell character (; | & ` $ < >)",
    "dotdot": "a '..' path segment",
    "tilde": "starts with '~'",
}
NOT_A_SAMPLE_PATH = "a path that isn't one of Sandglass's sample files"
# Every reason a refusal can have (serve returns only these). PATTERN_TOO_SLOW
# only in reports from before #261: a slow check now gives SCHEMA_UNCHECKABLE.
REFUSAL_REASONS = {TOOL_NOT_LISTED, SCHEMA_UNCHECKABLE, PATTERN_TOO_SLOW, TOO_MANY_PATTERNS, SCHEMA_MISMATCH, NOT_A_SAMPLE_PATH,
                   *SCHEMA_REASONS.values(), *UNSAFE_REASONS.values()}


class ProposalError(ValueError):
    """The proposals file (or serve's inline object) is not valid: a usage error."""


def load_proposals(obj) -> dict:
    """Check the proposals' shape and limits; return {"sha256", "tools"}.

    `obj` is the parsed JSON. Only the keys "version" (must be 1) and
    "tools" are accepted; at most MAX_PROPOSED_TOOLS tools, 1 to
    MAX_PROPOSALS_PER_TOOL argument objects per tool, every string at most
    MAX_EXAMPLE_CHARS characters, nesting at most MAX_DEPTH, at most
    MAX_INPUTS_BYTES as JSON. Raises ProposalError naming the problem.

    The sha256 is of the canonical JSON (sorted keys, no spaces), so a file
    and serve's inline object with the same content get the same hash.
    """
    if not isinstance(obj, dict) or set(obj) != {"version", "tools"}:
        raise ProposalError('expected exactly the keys "version" and "tools"')
    if type(obj["version"]) is not int or obj["version"] != PROPOSALS_VERSION:
        raise ProposalError(f"version must be {PROPOSALS_VERSION}")
    tools = obj["tools"]
    if not isinstance(tools, dict):
        raise ProposalError('"tools" must be an object of tool name -> list of argument objects')
    if len(tools) > MAX_PROPOSED_TOOLS:
        raise ProposalError(f"at most {MAX_PROPOSED_TOOLS} tools")
    for name, proposals in tools.items():
        if not name or len(name) > MAX_EXAMPLE_CHARS:
            raise ProposalError(f"a tool name must be 1 to {MAX_EXAMPLE_CHARS} characters")
        if not isinstance(proposals, list) or not 1 <= len(proposals) <= MAX_PROPOSALS_PER_TOOL:
            raise ProposalError(f"each tool needs a list of 1 to {MAX_PROPOSALS_PER_TOOL} argument objects")
        if not all(isinstance(p, dict) for p in proposals):
            raise ProposalError("each proposal must be an object of argument -> value")
        _check_json_value(proposals, 0)
    try:
        canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                               allow_nan=False).encode("utf-8")
    except ValueError:
        raise ProposalError("numbers must be finite (no NaN or Infinity)") from None
    if len(canonical) > MAX_INPUTS_BYTES:
        raise ProposalError(f"the proposals are larger than {MAX_INPUTS_BYTES // 1024} KiB")
    return {"sha256": hashlib.sha256(canonical).hexdigest(),
            "tools": {name: [dict(p) for p in proposals] for name, proposals in tools.items()}}


def _check_json_value(value, depth: int) -> None:
    """Only JSON values, nested at most MAX_DEPTH, strings at most MAX_EXAMPLE_CHARS."""
    if depth > MAX_DEPTH:
        raise ProposalError(f"nested more than {MAX_DEPTH} levels")
    if isinstance(value, str):
        if len(value) > MAX_EXAMPLE_CHARS:
            raise ProposalError(f"a string is longer than {MAX_EXAMPLE_CHARS} characters")
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ProposalError("object keys must be strings")
            _check_json_value(key, depth + 1)
            _check_json_value(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_json_value(item, depth + 1)
    elif isinstance(value, float) and not math.isfinite(value):
        raise ProposalError("numbers must be finite (no NaN or Infinity)")
    elif value is not None and not isinstance(value, (bool, int, float)):
        raise ProposalError("only JSON values are accepted")


def _no_constants(name: str):
    raise ProposalError(f"{name} is not valid JSON")


def load_proposals_file(path) -> dict:
    """load_proposals() of a JSON file. The size is checked before reading
    (and no more than MAX_INPUTS_BYTES + 1 bytes are read). ProposalError for
    a missing, too large, non-UTF-8 or invalid JSON file."""
    try:
        if os.stat(path).st_size > MAX_INPUTS_BYTES:
            raise ProposalError(f"the file is larger than {MAX_INPUTS_BYTES // 1024} KiB")
        with open(path, "rb") as f:
            data = f.read(MAX_INPUTS_BYTES + 1)
    except OSError as exc:
        raise ProposalError(f"can't read the file ({type(exc).__name__})") from None
    if len(data) > MAX_INPUTS_BYTES:  # it grew after the size check
        raise ProposalError(f"the file is larger than {MAX_INPUTS_BYTES // 1024} KiB")
    try:
        obj = json.loads(data.decode("utf-8"), parse_constant=_no_constants)
    except ProposalError:  # NaN or Infinity: it has its own text
        raise
    except (ValueError, RecursionError):  # also (#275) a number of 5,000 digits, or 60,000 brackets
        raise ProposalError("the file is not valid UTF-8 JSON") from None
    return load_proposals(obj)


def unsafe_string_reason(text: str) -> str | None:
    """Why a proposed string is refused, or None. Refused: control and
    invisible characters (newline too), the shell characters ; | & ` $ < >,
    a ".." path segment (split on / and \\), and a leading "~". This is also
    the rule EDGE_VARIANTS keeps to (tests check every one passes)."""
    if any(is_unsafe(char) for char in text):  # the one list, in text.py (#259)
        return UNSAFE_REASONS["control"]
    if SHELL_CHARS & set(text):
        return UNSAFE_REASONS["shell"]
    if ".." in re.split(r"[/\\]", text):
        return UNSAFE_REASONS["dotdot"]
    if text.startswith("~"):
        return UNSAFE_REASONS["tilde"]
    return None


def allowed_sample_paths() -> set[str]:
    """The only paths a proposal may hold (#171's fixed list): the samples
    folder, every SAMPLE_CHOICES sample and DEFAULT_SAMPLE in it, each also
    as a file:// URI."""
    paths = {f"{SAMPLES_DIR}/{name}" if name else SAMPLES_DIR for _, name in SAMPLE_CHOICES}
    paths |= {SAMPLES_DIR, f"{SAMPLES_DIR}/{DEFAULT_SAMPLE}"}
    return paths | {f"file://{path}" for path in paths}


def _strings(value):
    """Every string in a JSON value, dict keys too."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _is_path_argument(name: str, spec, root: dict) -> bool:
    """sample_inputs()'s test: an argument named with a PATH_WORDS word, or
    with `format: uri`/`url`."""
    try:
        _, resolved = _walk(spec, root)
    except InputError:
        resolved = spec if isinstance(spec, dict) else {}
    return bool(set(_words(name)) & set(PATH_WORDS)) or resolved.get("format") in ("uri", "url")


def new_check_budget() -> dict:
    """What one proposed-inputs run may still use: pattern checks, and
    seconds of checking (#261)."""
    return {"patterns": MAX_PATTERN_CHECKS_PER_RUN, "seconds": MAX_PROPOSAL_SECONDS_PER_RUN}


# (#261) check_proposal's child process: this module's own proposal_child, in
# an isolated Python (-I: nothing from the current folder or the environment).
PROPOSAL_SCRIPT = "from sandglass.inputs import proposal_child; proposal_child()"


def check_proposal(proposal: dict, input_schema: dict | None, budget: dict | None = None) -> str | None:
    """Why one proposal for a listed tool is refused, or None if it may be sent.

    (#261) The rules (_proposal_reason) run in ONE child process that is
    killed after PROPOSAL_CHECK_SECONDS: the schema is the server's, so how
    long a schema check, a regex or a $ref chain takes is up to it. It starts no
    process of its own, so killing it leaves nothing running. `budget`
    (new_check_budget()) is shared by a whole run. A child that was killed or
    crashed, or whose answer isn't one of the fixed reasons, refuses the
    proposal: SCHEMA_UNCHECKABLE.
    """
    budget = new_check_budget() if budget is None else budget
    schema = input_schema if isinstance(input_schema, dict) else {"type": "object"}
    if budget["seconds"] <= 0:
        return SCHEMA_UNCHECKABLE
    patterns = min(MAX_PATTERN_CHECKS_PER_PROPOSAL, budget["patterns"])
    used, began = patterns, time.monotonic()  # a child that gives no answer has used them all
    try:
        done = subprocess.run([sys.executable, "-I", "-c", PROPOSAL_SCRIPT],
                              input=json.dumps({"proposal": proposal, "schema": schema, "patterns": patterns}),
                              capture_output=True, text=True, check=True,
                              timeout=min(PROPOSAL_CHECK_SECONDS, budget["seconds"]))
        answer = json.loads(done.stdout)
        reason, used = answer["reason"], answer["patterns_used"]
    except Exception:  # too slow, too deep for json.dumps, crashed: not checked
        reason = SCHEMA_UNCHECKABLE
    budget["patterns"] -= used
    budget["seconds"] -= time.monotonic() - began
    return reason if reason is None or reason in REFUSAL_REASONS else SCHEMA_UNCHECKABLE


def proposal_child() -> None:
    """check_proposal's child process: one proposal as JSON on stdin, the
    answer as JSON on stdout."""
    asked = json.load(sys.stdin)
    patterns = {"left": asked["patterns"]}
    reason = _proposal_reason(asked["proposal"], asked["schema"], patterns)
    print(json.dumps({"reason": reason, "patterns_used": asked["patterns"] - patterns["left"]}))


def _proposal_reason(proposal: dict, schema: dict, patterns: dict) -> str | None:
    """check_proposal's rules, in this order:
      1. it must be valid against the tool's input schema (jsonschema, with
         format checks off and no remote $refs);
      2. every string, at any depth, must pass unsafe_string_reason();
      3. the path rule: every string in a path argument (sample_inputs'
         test, so `url` and `uri` too), and any string starting with "/" or
         "file:", must be one of allowed_sample_paths(). A web address in a
         path argument is therefore refused (#262).
    The reason is always one of this module's fixed texts. `patterns`:
    {"left": how many `pattern` checks this proposal may make}. Runs only in
    check_proposal's child process, so nothing here needs a time limit.
    """
    reason = _schema_reason(proposal, schema, patterns)
    if reason:
        return reason
    for text in _strings(proposal):
        reason = unsafe_string_reason(text)
        if reason:
            return reason
    allowed = allowed_sample_paths()
    properties = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    for name, value in proposal.items():
        path_argument = name in properties and _is_path_argument(name, properties[name], schema)
        for text in _strings(value):
            if text in allowed:
                continue
            if path_argument or text.startswith(("/", "file:")):
                return NOT_A_SAMPLE_PATH
    return None


class _TooManyPatterns(Exception):
    """The proposal needs more `pattern` checks than it may make."""


def _counted_pattern(patterns: dict):
    """jsonschema's `pattern` keyword, unanchored, at most patterns["left"]
    times. Like first_match(): a pattern that isn't a string, is over
    MAX_EXAMPLE_CHARS or isn't a valid Python regex matches nothing."""
    def pattern(validator, pattern, instance, schema):
        if not validator.is_type(instance, "string"):
            return
        if patterns["left"] <= 0:
            raise _TooManyPatterns
        patterns["left"] -= 1
        try:
            matched = (isinstance(pattern, str) and len(pattern) <= MAX_EXAMPLE_CHARS
                       and re.search(pattern, instance) is not None)
        except re.error:
            matched = False
        if not matched:
            yield jsonschema.ValidationError("pattern")  # the text is never shown: SCHEMA_REASONS has it
    return pattern


def _refuse_retrieval(uri: str):
    """No $ref is ever fetched from anywhere."""
    raise referencing.exceptions.NoSuchResource(ref=uri)


def _schema_reason(proposal: dict, schema: dict, patterns: dict) -> str | None:
    """Rule 1 of _proposal_reason: the schema's verdict on the proposal, as a fixed reason."""
    if '"patternProperties"' in json.dumps(schema):
        # Its regexes run inside jsonschema (and additionalProperties uses
        # them too), not counted: not checked, so refused.
        return SCHEMA_UNCHECKABLE
    try:
        with warnings.catch_warnings():  # an unknown "$schema" warns, and gets the default
            warnings.simplefilter("ignore")
            cls = validator_for(schema, default=Draft202012Validator)
        cls.check_schema(schema)
        counted = extend(cls, {"pattern": _counted_pattern(patterns)})
        validator = counted(schema, registry=referencing.Registry(retrieve=_refuse_retrieval))
        error = best_match(validator.iter_errors(proposal))
    except _TooManyPatterns:
        return TOO_MANY_PATTERNS
    except Exception:  # SchemaError, an unresolvable $ref, a recursion: not checked
        return SCHEMA_UNCHECKABLE
    if error is None:
        return None
    return SCHEMA_REASONS.get(error.validator, SCHEMA_MISMATCH)


def proposed_inputs(proposal: dict) -> dict:
    """An accepted proposal as {argument: {"value", "source": "proposed"}}."""
    return {name: {"value": value, "source": PROPOSED_SOURCE} for name, value in proposal.items()}


# What an outside assistant may read of a tool's schema (#206): argument
# names, types, required, enum/const values and bounds. Never descriptions,
# titles, examples or patterns (more of the server's own text).
ARGUMENT_BOUNDS = ("minLength", "maxLength", "minimum", "maximum", "exclusiveMinimum",
                   "exclusiveMaximum", "multipleOf", "minItems", "maxItems")
MAX_ENUM_VALUES = 20


# The JSON types an argument_summary "type" can be; anything else is "other".
JSON_TYPES = ("string", "integer", "number", "boolean", "object", "array", "null")


def argument_summary(input_schema: dict | None, limits=NO_LIMITS) -> list[dict]:
    """The top-level arguments of a tool's schema, as [{"name", "type",
    "required", "enum"?, "const"?, <bounds>?}], in the schema's order. Every
    value is the server's; serve cleans and caps them again.

    It runs for every listed tool before any call, so it NEVER raises: a
    malformed argument becomes {"name", "type": "other", "required"}, and a
    schema that can't be read at all, or not within `limits` (#258), gives []."""
    try:
        schema = input_schema if isinstance(input_schema, dict) else {}
        properties = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        required = schema.get("required") if isinstance(schema.get("required"), list) else []
        names = list(properties) + [r for r in required if isinstance(r, str) and r not in properties]
        return [_argument_entry(str(name), properties.get(name, {}), schema, name in required, limits)
                for name in names]
    except Exception:  # a malformed schema must never stop the scan
        return []


def _argument_entry(name: str, spec, schema: dict, required: bool, limits=NO_LIMITS) -> dict:
    """One argument for argument_summary; "other" if its schema can't be read."""
    try:
        _, resolved = _walk(spec, schema, limits)
        kind = _kind(resolved)
        item = {"name": name, "type": kind if kind in JSON_TYPES else "other", "required": required}
        if isinstance(resolved.get("enum"), list):
            item["enum"] = resolved["enum"][:MAX_ENUM_VALUES]
        if "const" in resolved:
            item["const"] = resolved["const"]
        limits.value([item.get("enum"), item.get("const")])
        item.update({key: resolved[key] for key in ARGUMENT_BOUNDS
                     if isinstance(resolved.get(key), (int, float)) and not isinstance(resolved[key], bool)})
        return item
    except SchemaTooBig:
        raise  # the whole summary is given up, not only this argument
    except Exception:  # e.g. {"allOf": 5}, {"$ref": 5}, {"enum": 5}
        return {"name": name, "type": "other", "required": required}


# ---------------------------------------------------------------------------
# The full tool list (#275): for prompts written outside Sandglass
# ---------------------------------------------------------------------------

def fit_tools(tools: list[dict], limit: int) -> dict:
    """The tools as {"name", "description", "input_schema"}, as the server
    sent them, in its order, at most `limit` characters of JSON in total:

        {"version": 1, "schemas_left_out": 0, "tools_left_out": 0, "tools": [...]}

    A tool that doesn't fit is kept with only its name (description and schema
    null, counted in schemas_left_out); if that doesn't fit either, it and
    every tool after it are left out and counted. So what is missing is always
    known, and a server can't make the list as large as it likes."""
    kept, used, no_schema = [], 0, 0
    for tool in tools:
        whole = {"name": tool["name"], "description": tool.get("description"),
                 "input_schema": tool.get("input_schema")}
        for entry in (whole, {**whole, "description": None, "input_schema": None}):
            try:
                size = len(json.dumps(entry, allow_nan=False, separators=(",", ":"))) + 2
            except (ValueError, RecursionError):  # NaN, or nested too deeply: not JSON
                continue
            if used + size <= limit:
                break
        else:
            break
        kept.append(entry)
        used += size
        no_schema += entry is not whole
    return {"version": 1, "schemas_left_out": no_schema, "tools_left_out": len(tools) - len(kept), "tools": kept}
