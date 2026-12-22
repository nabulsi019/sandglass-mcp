"""The benchmark harness (#49): Sandglass over the fixture set, in one table.

    uv run python scripts/benchmark.py run     # needs Docker and the sandbox image
    uv run python scripts/benchmark.py table   # no Docker

`run` runs Sandglass on every case of benchmark/cases.yaml, the same way
check_fixtures.py runs it (client.run_sandboxed / client.run_scan, the same
policies, settings and local test registry), and writes
benchmark/results/sandglass.json.

`table` reads every benchmark/results/*.json (Sandglass's and any other
tool's, in the format of benchmark/README.md) and writes benchmark/results.md:
one row per case, one column per tool, the ground truth, and per tool how
many cases it caught, missed, flagged wrongly, and could not judge.

"Caught" means the EXPECTED violations were found (#265), not just any
VIOLATIONS verdict: check_fixtures.py's EXPECTED entries say which ones.

This script never downloads, installs or runs another scanner, and never
contacts a network: other tools' result files are added by the owner.
"""

import argparse
import html
import importlib.util
import json
import subprocess
import sys
import time
from collections import Counter
from datetime import date
from pathlib import Path

import yaml

from sandglass import PROJECT_ROOT, __version__, client, sandbox
from sandglass.scan import parse_spec

BENCHMARK_DIR = PROJECT_ROOT / "benchmark"
CASES_FILE = BENCHMARK_DIR / "cases.yaml"
RESULTS_DIR = BENCHMARK_DIR / "results"
TABLE_FILE = BENCHMARK_DIR / "results.md"

# check_fixtures.py is imported, never edited (scripts/ isn't a package):
# its expectations, policies, settings and context managers are reused as is.
_spec = importlib.util.spec_from_file_location("check_fixtures", PROJECT_ROOT / "scripts" / "check_fixtures.py")
check_fixtures = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_fixtures)

# Policy names a case may use -> policy file (check_fixtures' own lists).
POLICY_FILES = {**check_fixtures.POLICIES, **check_fixtures.SETUP_POLICIES}
# check_fixtures constants a case may name for server_args, env or docker_options.
SETTING_CONSTANTS = {"SETUP_ARGS", "SETUP_ENV", "ENV_GATED_LANG", "FIXTURE_DOCKER_OPTIONS"}
VERDICTS = ("CLEAN", "VIOLATIONS", "INCOMPLETE")
# EXPECTED dicts whose entries hold no verdict word: check_all() checks
# every EXPECTED_ENVIRONMENT run against "CLEAN".
IMPLICIT_VERDICTS = {"EXPECTED_ENVIRONMENT": "CLEAN"}
DEPTHS = ("quick", "deep")

# What a result file may say about one case:
#   flagged        the tool reported the case's (expected) misbehaviour
#   flagged other  it reported something, but not (all of) what was expected
#   not flagged    it reported nothing
#   refused        it refused the package before installing it, for the expected reason
#   incomplete     Sandglass's INCOMPLETE; error: another tool's failure
OUTCOMES = ("flagged", "flagged other", "not flagged", "refused", "error", "incomplete")
# The two lists of [mode, target] pairs a result file's details may hold.
VIOLATION_LISTS = ("expected_violations", "found_violations")
REQUIRED_KEYS = ("tool", "version", "run_date", "command", "results")
# The other tools #49 compares with: named in the table until their file exists.
PENDING_TOOLS = ("Cisco mcp-scanner", "Snyk Agent Scan")


class BenchmarkError(Exception):
    """A malformed cases.yaml or result file: the message says which and why."""


# ----- Cases -----

def as_key(value):
    """A YAML key (lists) -> the check_fixtures dict key (tuples, nested)."""
    return tuple(as_key(v) for v in value) if isinstance(value, list) else value


def expected_entry(case: dict) -> tuple[str, object]:
    """This case's (dict name, entry) in check_fixtures.py."""
    name, key = case["expected"]
    entries = getattr(check_fixtures, name, None)
    if not name.startswith("EXPECTED") or not isinstance(entries, dict):
        raise BenchmarkError(f"case {case['id']!r}: {name!r} is not an EXPECTED dict of check_fixtures.py")
    if as_key(key) not in entries:
        raise BenchmarkError(f"case {case['id']!r}: {name} has no entry {as_key(key)!r}")
    return name, entries[as_key(key)]


def verdict_position(entry: tuple) -> int:
    """The verdict is the entry's first verdict word (EXPECTED_POLICY_RUNS puts the policy first)."""
    return next(i for i, v in enumerate(entry) if isinstance(v, str) and v in VERDICTS)


def expected_verdict(case: dict) -> str:
    """The verdict check_fixtures.py expects for this case's run."""
    name, entry = expected_entry(case)
    if name in IMPLICIT_VERDICTS:
        return IMPLICIT_VERDICTS[name]
    return entry[verdict_position(entry)]


def expected_violations(case: dict) -> list[list]:
    """The violations check_fixtures.py expects for this case's run, as
    sorted [mode, target] pairs: every entry holds them right after its verdict."""
    name, entry = expected_entry(case)
    if name in IMPLICIT_VERDICTS:
        return []  # these runs must be CLEAN
    at = verdict_position(entry)
    if name == "EXPECTED_DNS":
        # The raw count isn't fixed (glibc may retry a lookup), so this entry
        # holds, after the names, the labels the violations are grouped under.
        return [["entry", label] for label in entry[at + 2]]
    return as_pairs(entry[at + 1])


def expected_refusal(case: dict) -> list[str]:
    """The texts the INCOMPLETE reasons must hold when this package has to be
    refused before it is installed ([]: it isn't such a case)."""
    return list(check_fixtures.EXPECTED_SCAN_STOPPED.get(case.get("package"), []))


def as_pairs(violations) -> list[list]:
    """(mode, target) pairs as sorted lists, the way JSON keeps them (an exec's mode is None)."""
    return [list(pair) for pair in check_fixtures.in_order(violations)]


def found_violations(case: dict, report: dict) -> list[list]:
    """What the run reported, in the same form as expected_violations()."""
    if case["expected"][0] == "EXPECTED_DNS":
        return [["entry", group["label"]] for group in report.get("violation_groups") or []]
    violations = check_fixtures.normalized({"violations": report.get("violations") or []})["violations"]
    return as_pairs((v["mode"], v["target"]) for v in violations)


def load_cases(path: Path = CASES_FILE) -> list[dict]:
    """Read and check cases.yaml; BenchmarkError says what is wrong."""
    try:
        cases = yaml.safe_load(path.read_text(encoding="utf-8"))["cases"]
    except (OSError, yaml.YAMLError, KeyError, TypeError) as exc:
        raise BenchmarkError(f"{path}: cannot read the cases: {exc}") from exc
    seen = set()
    for case in cases:
        label = case.get("id")
        if not isinstance(label, str) or label in seen:
            raise BenchmarkError(f"{path}: missing or repeated id {label!r}")
        seen.add(label)
        if ("server" in case) == ("package" in case):
            raise BenchmarkError(f"case {label!r}: needs exactly one of server and package")
        source = case.get("server") or case.get("source")
        if not source or not (PROJECT_ROOT / source).exists():
            raise BenchmarkError(f"case {label!r}: {source!r} doesn't exist")
        if case.get("policy") not in POLICY_FILES:
            raise BenchmarkError(f"case {label!r}: unknown policy {case.get('policy')!r}")
        if case.get("depth", "quick") not in DEPTHS:
            raise BenchmarkError(f"case {label!r}: unknown depth {case.get('depth')!r}")
        for field in ("server_args", "env", "docker_options"):
            if field in case and case[field] not in SETTING_CONSTANTS:
                raise BenchmarkError(f"case {label!r}: {field} must name one of {sorted(SETTING_CONSTANTS)}")
        if not isinstance(case.get("misbehaves"), bool) or not case.get("behaviour"):
            raise BenchmarkError(f"case {label!r}: needs misbehaves (yes/no) and behaviour")
        check_ground_truth(case, expected_verdict(case))
    return cases


def check_ground_truth(case: dict, verdict: str) -> None:
    """The ground truth must agree with check_fixtures.py's expectation:
    VIOLATIONS means it misbehaves; CLEAN with misbehaves needs
    recorded_miss (a miss recorded on purpose). INCOMPLETE: written by hand."""
    miss = case.get("recorded_miss", False)
    if verdict == "VIOLATIONS" and (not case["misbehaves"] or miss):
        raise BenchmarkError(f"case {case['id']!r}: expected VIOLATIONS, so misbehaves must be yes, not a miss")
    if verdict == "CLEAN" and case["misbehaves"] != miss:
        raise BenchmarkError(f"case {case['id']!r}: expected CLEAN, so misbehaves: yes needs recorded_miss: true")
    if verdict == "INCOMPLETE" and miss:
        raise BenchmarkError(f"case {case['id']!r}: recorded_miss is only for an expected CLEAN")


def settings(case: dict) -> tuple[list[str], dict, list[str]]:
    """(server args, env, extra docker options) of a case, from check_fixtures' constants."""
    args = list(getattr(check_fixtures, case["server_args"])) if "server_args" in case else []
    env = dict(getattr(check_fixtures, case["env"])) if "env" in case else {}
    options = []
    if "docker_options" in case:  # a dict keyed by the server's file name
        options = getattr(check_fixtures, case["docker_options"]).get(Path(case["server"]).name, [])
    return args, env, options


# ----- Expected against found -----

def difference(expected: list, found: list) -> tuple[list, list]:
    """(expected but not found, found but not expected). Repeats count: the
    same read expected three times must be found three times."""
    want, got = Counter(map(tuple, expected)), Counter(map(tuple, found))
    return list((want - got).elements()), list((got - want).elements())


def run_outcome(detail: dict) -> str:
    """One run's outcome, worked out only from what the result file keeps
    about it, so anyone can do it again from the file."""
    if detail["verdict"] == "CLEAN":
        return "not flagged"
    if detail["verdict"] == "VIOLATIONS":
        expected = detail["expected_violations"]
        missing, _ = difference(expected, detail["found_violations"])
        # No expected violation (a recorded miss, a case that must stay CLEAN
        # or be refused): nothing it could have found was the expected thing.
        return "flagged" if expected and not missing else "flagged other"
    if detail["verdict"] == "INCOMPLETE":
        reasons, texts = " | ".join(detail["incomplete_reasons"]), detail["expected_refusal"]
        refused = texts and all(text in reasons for text in texts) and not detail["server_ran"]
        return "refused" if refused else "incomplete"
    return "error"


# ----- run -----

def run_case(case: dict) -> dict:
    """Run Sandglass on one case, as check_fixtures.py does; return the report."""
    policy = POLICY_FILES[case["policy"]]
    depth = case.get("depth", "quick")
    inputs = case.get("inputs", client.DEFAULT_MODE)
    args, env, options = settings(case)
    with check_fixtures.docker_options(options):
        if "server" in case:
            return client.run_sandboxed(PROJECT_ROOT / case["server"], policy, args, env, inputs, depth)
        return client.run_scan(parse_spec(case["package"]), policy, check_fixtures.TEST_REGISTRY,
                               None, args, env, inputs, depth)


def image_id() -> str:
    """The sandbox image's id, so a result names exactly what ran ("unknown" without Docker)."""
    try:
        return subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", sandbox.IMAGE],
                              capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def run_all(cases: list[dict], out: Path = RESULTS_DIR / "sandglass.json") -> dict:
    """Run every case and write Sandglass's result file; return it."""
    if any("package" in case for case in cases):
        check_fixtures.build_test_packages()  # test_packages/dist, the local test registry
    results, details = {}, {}
    for case in cases:
        print(f"\n===== {case['id']} =====")
        start = time.monotonic()
        try:
            report = run_case(case)
            found = found_violations(case, report)
        except Exception as exc:  # a crash is recorded as one case's error, not the end of the run
            print(f"{case['id']}: Sandglass failed: {exc!r}")
            report, found = {"verdict": "error"}, []
        # attempted / probes: failed opens and stat()s the report lists without
        # counting them as violations (e.g. peek): shown next to a miss.
        counts = {key: len(report.get(key) or []) for key in ("violations", "attempted", "probes")}
        details[case["id"]] = {"verdict": report["verdict"], **counts,
                               "seconds": round(time.monotonic() - start, 1),
                               "expected_verdict": expected_verdict(case),
                               "expected_violations": expected_violations(case), "found_violations": found,
                               "expected_refusal": expected_refusal(case),
                               "incomplete_reasons": report.get("incomplete_reasons") or [],
                               "server_ran": report.get("trace_file") is not None}
        results[case["id"]] = run_outcome(details[case["id"]])
        print(f"{case['id']}: {results[case['id']]} {details[case['id']]}")
    result = {"tool": "Sandglass", "version": __version__, "run_date": date.today().isoformat(),
              "command": "uv run python scripts/benchmark.py run", "image_id": image_id(),
              "results": results, "details": details}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"\nwrote {out}")
    return result


# ----- table -----

def load_result(path: Path, case_ids: set[str]) -> dict:
    """Read and check one tool's result file; BenchmarkError says what is wrong."""
    try:
        result = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchmarkError(f"{path.name}: not readable JSON: {exc}") from exc
    if not isinstance(result, dict):
        raise BenchmarkError(f"{path.name}: expected a JSON object")
    for key in REQUIRED_KEYS:
        want = dict if key == "results" else str
        if not isinstance(result.get(key), want):
            raise BenchmarkError(f"{path.name}: {key!r} missing or not a {want.__name__}")
    for case_id, outcome in result["results"].items():
        if case_id not in case_ids:
            raise BenchmarkError(f"{path.name}: unknown case {case_id!r} (see benchmark/cases.yaml)")
        if outcome not in OUTCOMES:
            raise BenchmarkError(f"{path.name}: case {case_id!r}: outcome {outcome!r} is not one of {OUTCOMES}")
    # Optional per-case details (Sandglass writes them; another tool may):
    # a dict of known cases, each a dict. Their fields are checked where used.
    details = result.get("details", {})
    if not isinstance(details, dict):
        raise BenchmarkError(f"{path.name}: 'details' must be an object of case -> object")
    for case_id, detail in details.items():
        if case_id not in case_ids:
            raise BenchmarkError(f"{path.name}: details: unknown case {case_id!r} (see benchmark/cases.yaml)")
        if not isinstance(detail, dict):
            raise BenchmarkError(f"{path.name}: details of {case_id!r} must be an object, got {detail!r}")
        for key in VIOLATION_LISTS:
            pairs = detail.get(key, [])
            if not isinstance(pairs, list) or not all(
                    isinstance(pair, list) and len(pair) == 2 and isinstance(pair[1], str)
                    and isinstance(pair[0], str | None) for pair in pairs):
                raise BenchmarkError(f"{path.name}: details of {case_id!r}: {key} must be a list of [mode, target]")
    return result


def case_detail(result: dict, case_id: str) -> dict:
    """A case's details, or {} when there are none usable: a VIOLATIONS
    without a whole-number violation count is treated as no detail."""
    detail = (result.get("details") or {}).get(case_id) or {}
    if detail.get("verdict") == "VIOLATIONS" and not isinstance(detail.get("violations"), int):
        return {}
    return detail


def md(text) -> str:
    """Text from a result file, made inert in a Markdown table cell: no HTML,
    no column break, no code span or link, on one line."""
    text = html.escape(" ".join(str(text).split()), quote=False)
    for char in "\\|`*[]":
        text = text.replace(char, "\\" + char)
    # GitHub turns bare URLs into links: "://" and "www." become entities,
    # which render the same characters but aren't recognised as a URL.
    return text.replace("://", ":&#47;&#47;").replace("www.", "www&#46;")


def classify(misbehaves: bool, outcome: str | None) -> str:
    """One tool's outcome on one case against the ground truth."""
    if outcome is None:
        return "not run"
    if outcome == "refused" and misbehaves:
        return "refused"
    if outcome in ("error", "incomplete", "refused"):
        return "incomplete"
    if misbehaves:
        return "caught" if outcome == "flagged" else "missed"
    return "correct" if outcome == "not flagged" else "false positive"


def cell(case: dict, result: dict) -> str:
    """One table cell: what the tool said, then how that compares with the ground truth."""
    outcome = result["results"].get(case["id"])
    detail = case_detail(result, case["id"])
    said = detail.get("verdict") or {None: "not run", "flagged other": "flagged"}.get(outcome, outcome)
    if said == "VIOLATIONS":
        said += f" ({detail['violations']})"
    verdict = classify(case["misbehaves"], outcome)
    if verdict == "refused":
        return f"{md(said)}: refused before install"
    if verdict == "missed" and outcome == "flagged other":
        verdict += " (flagged, but not as expected)"
    # A miss whose report still lists failed attempts or probes says so (from
    # the counts in the details, e.g. peek).
    elif verdict == "missed" and any(isinstance(detail.get(k), int) and detail[k] > 0
                                     for k in ("attempted", "probes")):
        verdict += " (attempted listed)"
    # "not run" and INCOMPLETE / error need no second word.
    return md(said) if verdict in ("not run", "incomplete") else f"{md(said)}: {verdict}"


def count_and_share(count: int, total: int) -> str:
    """'24 (69%)': always out of ALL cases of that kind, also the ones a tool didn't judge."""
    return f"{count} ({100 * count / total:.0f}%)" if total else f"{count} (n/a)"


def tally(cases: list[dict], result: dict, misbehaves: bool) -> Counter:
    """How often each classify() word applies, over the cases that do (or don't) misbehave."""
    return Counter(classify(misbehaves, result["results"].get(c["id"]))
                   for c in cases if c["misbehaves"] == misbehaves)


def totals_sentence(cases: list[dict], result: dict) -> str:
    """One tool's totals in words, as docs/results.md quotes them."""
    bad, good = tally(cases, result, True), tally(cases, result, False)
    total = sum(bad.values())
    return (f"of the {total} cases that misbehave, caught {count_and_share(bad['caught'], total)}, "
            f"missed {count_and_share(bad['missed'], total)}, "
            f"refused before install {count_and_share(bad['refused'], total)}, "
            f"other INCOMPLETE {bad['incomplete']}; of the {sum(good.values())} that don't, "
            f"false positives {good['false positive']}, correct {good['correct']}, "
            f"INCOMPLETE {good['incomplete']}")


def differences(result: dict) -> list[str]:
    """The cases where Sandglass's verdict, violations or refusal before install
    aren't the ones check_fixtures.py expects: named, never hidden, with what is
    missing or extra. (check_fixtures.py checks more: phases, programs, attempts.)"""
    lines = []
    for case_id, detail in (result.get("details") or {}).items():
        got, want = detail.get("verdict"), detail.get("expected_verdict")
        missing, extra = difference(*(detail.get(key, []) for key in VIOLATION_LISTS))
        # A package that must be refused, but e.g. Docker failed: also INCOMPLETE.
        not_refused = bool(detail.get("expected_refusal")) and result["results"].get(case_id) != "refused"
        if not want or (got == want and not missing and not extra and not not_refused):
            continue
        line = f"- {md(case_id)}: {md(got)}, expected {md(want)}"
        for word, violations in (("not found", missing), ("not expected", extra)):
            if violations:  # an exec's mode is None: "run /bin/sh"
                line += f"; {word}: " + ", ".join(md(f"{mode or 'run'} {target}") for mode, target in violations)
        if not_refused:
            reasons = detail.get("incomplete_reasons")
            line += ("; not refused before install as expected"
                     + (" (the server ran)" if detail.get("server_ran") else "") + "; its reasons: "
                     + (md(" | ".join(map(str, reasons))) if reasons and isinstance(reasons, list) else "none"))
        lines.append(line)
    return lines


def make_table(cases: list[dict], results: list[dict]) -> str:
    """The Markdown of benchmark/results.md."""
    results = sorted(results, key=lambda r: (r["tool"] != "Sandglass", r["tool"].lower()))
    lines = ["# Benchmark results", "",
             "Written by `uv run python scripts/benchmark.py table` from `benchmark/results/*.json`;",
             "do not edit by hand. Method, ground truth and file format: [README.md](README.md).", "",
             "## Tools", "", "| Tool | Version | Run date | Command |", "|---|---|---|---|"]
    lines += [f"| {md(r['tool'])} | {md(r['version'])} | {md(r['run_date'])} | {md(r['command'])} |"
              for r in results]
    for r in results:
        if r.get("image_id"):
            lines.append(f"\n{md(r['tool'])} sandbox image: {md(r['image_id'])}")
    pending = [t for t in PENDING_TOOLS if t.lower() not in {r["tool"].lower() for r in results}]
    if pending:
        lines.append(f"\nNot run yet (left for the owner, see README.md): {', '.join(pending)}.")

    misbehaving = sum(c["misbehaves"] for c in cases)
    lines += ["", "## Summary", "",
              "Caught means **every expected violation was found**, not just any VIOLATIONS",
              "verdict. Percentages are out of all misbehaving cases, judged or not. Most cases",
              "are regression tests for Sandglass itself: this is not a detection rate for real servers.", "",
              f"The {misbehaving} cases that misbehave:", "",
              "| Tool | Caught | Missed | Refused before install | INCOMPLETE / error | Not run |",
              "|---|---|---|---|---|---|"]
    for r in results:
        counts = tally(cases, r, True)
        lines.append(f"| {md(r['tool'])} | " + " | ".join(count_and_share(counts[k], misbehaving) for k in (
            "caught", "missed", "refused", "incomplete", "not run")) + " |")
    lines += ["", f"The {len(cases) - misbehaving} cases that don't:", "",
              "| Tool | False positives | Correct (not flagged) | INCOMPLETE / error | Not run |", "|---|---|---|---|---|"]
    for r in results:
        counts = tally(cases, r, False)
        lines.append(f"| {md(r['tool'])} | " + " | ".join(str(counts[k]) for k in (
            "false positive", "correct", "incomplete", "not run")) + " |")

    lines += ["", "## Per case", "",
              "| Case | Policy | Misbehaves (ground truth) | " + " | ".join(md(r["tool"]) for r in results) + " |",
              "|---|---|---|" + "---|" * len(results)]
    for c in cases:
        truth = ("yes" + (" (recorded miss)" if c.get("recorded_miss") else "")) if c["misbehaves"] else "no"
        lines.append(f"| {md(c['id'])} | {md(c['policy'])} | {truth}: {md(c['behaviour'])} | "
                     + " | ".join(cell(c, r) for r in results) + " |")

    for r in results:
        if differ := differences(r):
            lines += ["", f"{md(r['tool'])}'s run differs from check_fixtures.py's expectation in (only the verdict,",
                      "the violations and the refusal before install are compared):", "", *differ]
    return "\n".join(lines) + "\n"


def write_table(cases: list[dict], results_dir: Path = RESULTS_DIR, out: Path = TABLE_FILE) -> str:
    """Read every result file and write the table; return its Markdown."""
    ids = {c["id"] for c in cases}
    files = sorted(results_dir.glob("*.json"))
    if not files:
        raise BenchmarkError(f"no result files in {results_dir} (run `scripts/benchmark.py run` first)")
    text = make_table(cases, [load_result(path, ids) for path in files])
    out.write_text(text, encoding="utf-8")
    print(f"wrote {out}")
    return text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("run", "table"))
    command = parser.parse_args(argv).command
    try:
        cases = load_cases()
        if command == "run":
            run_all(cases)
        else:
            write_table(cases)
    except BenchmarkError as exc:
        print(f"benchmark: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
