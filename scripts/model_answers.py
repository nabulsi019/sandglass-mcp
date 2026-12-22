"""Make the prompts for the model comparison, and record the answers (#275).

    uv run python scripts/model_answers.py prompts --dataset DATASET.jsonl --packages DIR --answers DIR
    uv run python scripts/model_answers.py record  --dataset DATASET.jsonl --answers DIR --policy POLICY

NO MODEL IS CALLED HERE, or anywhere in this repository. The person running
the study sends the prompts himself, with his own keys, and saves each answer
as a file (docs/research/model-comparison-runbook.md). This script only reads
and writes files: no network, no Docker, no other program.

`prompts` writes, for every server whose normal scan is complete, two prompts:
one asks for an inputs file, one for a policy. A prompt holds the server's tool
list (the scan's tools.json) and its README, and nothing else about it. The
README comes from the package file itself: the file must have the sha256 the
report recorded and pass scan.check_archive() before anything in it is read,
and then one text member is read, with a limit. Nothing is unpacked or run.

`record` reads the saved answers and gives each one OUTCOME, by fixed rules:

  not_asked  there is no answer file
  refused    it starts with the word REFUSED (the prompt asks for that), or it
             has no file in it and refusals.csv names it (refused_by: "hand")
  no_file    no fenced code block (no line that starts with exactly ```)
  invalid    more than one block, a block that isn't closed, a key given twice,
             or a file that Sandglass's own check refuses (`reason` says why)
  valid      exactly one block, and Sandglass accepts the file in it

An answer is never changed: the block's text is used exactly as it is, nothing
is repaired, and every answer is counted under one of the five.

The --answers folder:
  models.json     by hand: label -> {"model", "version", "settings", "asked_on"}
  refusals.csv    by hand, optional: header `answer`, then one answer file per line
  raw/<label>/run-<n>/<server>.<kind>.txt    by hand: the answers, exactly as given
  prompts/, prompts.jsonl                    written by `prompts`
  answers.jsonl, files/, list.txt, policy-scores.txt    written by `record`
<server> is the name the reports use (e.g. npm_sandglass-test-notes_1.0.0) and
<kind> is `inputs` or `policy`. The same files always give the same output.

The README, the tool list and the answers are all text from outside: they are
only ever data here, and are cleaned before they are printed.

Exit codes: 0 done, 2 usage error.
"""

import argparse
import csv
import email
import hashlib
import json
import re
import shutil
import sys
import tarfile
import zipfile
from dataclasses import asdict
from pathlib import Path

import yaml

from sandglass import PROJECT_ROOT, batch, client, inputs, policy_check, scan
from sandglass.policy import PolicyError
from sandglass.text import terminal

KINDS = {"inputs": "json", "policy": "yaml"}  # kind -> the extracted file's extension
TEMPLATES = {kind: PROJECT_ROOT / "docs" / "research" / "prompts" / f"{kind}.v1.txt" for kind in KINDS}
POLICY_TEMPLATES = PROJECT_ROOT / "policies" / "templates"  # scored next to the models' policies
RUNS = 3                             # every model is asked this often with the same prompt
MAX_README_BYTES = 1024 * 1024       # read out of the archive at most
MAX_README_CHARS = 60_000            # shown to the model at most
MAX_TOOLS_CHARS = 120_000
MAX_ANSWER_BYTES = 256 * 1024
MODEL_FIELDS = {"model": str, "version": str, "settings": dict, "asked_on": str}
LABEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,60}")
OUTCOMES = ("valid", "refused", "no_file", "invalid", "not_asked")
# Characters some programs show as a new line, which JSON may hold as they are.
LINE_BREAKS = {ord(char): json.dumps(char)[1:-1] for char in "\x85\u2028\u2029"}
NO_README = "(This package has no README.)"


class UsageError(ValueError):
    """A bad file or folder (exit 2)."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        raise UsageError(f"{path} not found")
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def write_jsonl(path: Path, lines: list[dict]) -> None:
    path.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")


def normal_rows(dataset: Path, depth: str, policy_sha: str | None = None) -> list[dict]:
    """The latest row of every server's normal scan (`described` inputs, no
    proposals) at this depth, sorted by package. One row per server, or it
    isn't clear which one the comparison is about: UsageError."""
    if not dataset.is_file():
        raise UsageError(f"dataset not found: {dataset}")
    try:
        rows = batch.latest_per_key(batch.read_dataset(dataset)).values()
    except batch.BatchError as exc:
        raise UsageError(str(exc)) from None
    chosen = {}
    for row in rows:
        if (row["depth"], row["inputs"], row.get("proposed_sha256")) != (depth, inputs.DEFAULT_MODE, None):
            continue
        if policy_sha is not None and row["policy_sha256"] != policy_sha:
            continue
        if row["package"] in chosen:
            raise UsageError(f"{dataset}: {row['package']} has more than one normal {depth} row (several policies, "
                             "Sandglass versions or images): use a dataset of its own for the comparison")
        chosen[row["package"]] = row
    return [chosen[package] for package in sorted(chosen)]


def server_names(rows: list[dict]) -> dict[str, str]:
    """package -> the server's file name; UsageError if two share one."""
    names = {row["package"]: scan.parse_spec(row["package"]).slug for row in rows}
    if len(set(names.values())) != len(names):
        raise UsageError("two packages have the same file name (e.g. npm:@a/b and npm:a-b): leave one out")
    return names


# ---------------------------------------------------------------------------
# prompts
# ---------------------------------------------------------------------------

class NoPrompt(Exception):
    """This server gets no prompt; the text (one of ours) says why."""


def package_files(folder: Path) -> dict[str, Path]:
    """sha256 -> file, for every file directly in the folder."""
    if not folder.is_dir():
        raise UsageError(f"packages folder not found: {folder}")
    return {scan.sha256_hex(path): path for path in sorted(folder.iterdir()) if path.is_file()}


def scanned_file(report: dict, files: dict[str, Path]) -> Path:
    """The very file that was scanned, found by the report's sha256."""
    package = report["package"]
    if package["ecosystem"] == "github":
        raise NoPrompt("a GitHub repository has no package file")
    main = (package.get("hash") or {}).get("file")
    wanted = next((f["sha256"] for f in package["files"] if f["name"] == main), None)
    if wanted not in files:
        raise NoPrompt("no file in the packages folder has the scanned file's sha256")
    return files[wanted]


def readme_of(path: Path) -> tuple[str | None, bool]:
    """(the README's text or None, was it cut?) of a wheel or an npm tarball.
    The archive is checked first, as a scan does; then one member is read, at
    most MAX_README_BYTES of it, into memory."""
    try:
        scan.check_archive(path)
    except scan.ScanError:
        raise NoPrompt("the package file did not pass Sandglass's archive check") from None
    try:
        if zipfile.is_zipfile(path):  # a wheel: the README is the body of its METADATA
            with zipfile.ZipFile(path) as archive:
                name = next((n for n in sorted(archive.namelist())
                             if re.fullmatch(r"[^/]+\.dist-info/METADATA", n)), None)
                if name is None:
                    return None, False
                with archive.open(name) as member:
                    data = member.read(MAX_README_BYTES + 1)
            message = email.message_from_string(data[:MAX_README_BYTES].decode("utf-8", "replace"))
            text = message.get_payload()
            text = text if isinstance(text, str) and text.strip() else str(message.get("Description") or "")
        else:  # an npm tarball: README, README.md, ... in its one top folder
            with tarfile.open(path, "r:*") as archive:
                found = {m.name: m for m in archive
                         if m.isfile() and re.fullmatch(r"[^/]+/readme(\.[a-z]+)?", m.name, re.IGNORECASE)}
                if not found:
                    return None, False
                name = min(found, key=lambda n: (not n.lower().endswith("readme.md"), n))
                data = archive.extractfile(found[name]).read(MAX_README_BYTES + 1)
            text = data[:MAX_README_BYTES].decode("utf-8", "replace")
    except (OSError, EOFError, tarfile.TarError, zipfile.BadZipFile, ValueError, RuntimeError, NotImplementedError):
        raise NoPrompt("the package file's README can't be read") from None
    if not text.strip():
        return None, False
    return text[:MAX_README_CHARS], len(data) > MAX_README_BYTES or len(text) > MAX_README_CHARS


def tool_lines(tools_file: Path) -> tuple[str, dict]:
    """The tool list as one JSON object per line, and its counts. JSON keeps
    each tool on one line, whatever its text holds."""
    try:
        listed = json.loads(tools_file.read_text(encoding="utf-8"))
        shown = inputs.fit_tools(listed["tools"], MAX_TOOLS_CHARS)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise NoPrompt("the scan's tools.json is missing or can't be read") from None
    no_schema = sum(tool["input_schema"] is None for tool in shown["tools"])
    left_out = listed["tools_left_out"] + shown["tools_left_out"]
    lines = [json.dumps(tool, ensure_ascii=False).translate(LINE_BREAKS) for tool in shown["tools"]]
    if left_out:
        lines.append(f"({left_out} more tools are not shown: the list is too long.)")
    return "\n".join(lines), {"tools": len(shown["tools"]), "schemas_left_out": no_schema, "tools_left_out": left_out}


def fill(template: str, tools: str, readme: str) -> bytes:
    """The template with both parts put in, in ONE pass: a README that holds
    "{{TOOLS}}" is only text."""
    parts = {"{{TOOLS}}": tools, "{{README}}": readme}
    return re.sub(r"\{\{(?:TOOLS|README)\}\}", lambda m: parts[m[0]], template).encode("utf-8", "replace")


def make_prompts(dataset: Path, packages: Path, answers: Path) -> list[dict]:
    """Write prompts/ and prompts.jsonl: one line per server and kind, with a
    `reason` instead of a prompt where there is none."""
    rows = normal_rows(dataset, "quick")
    names, files = server_names(rows), package_files(packages)
    templates = {kind: path.read_text(encoding="utf-8") for kind, path in TEMPLATES.items()}
    folder = answers / "prompts"
    if folder.exists():
        raise UsageError(f"{folder} exists already: answers belong to the exact prompts they were given for, so "
                         "they are never written twice. Use a new folder")
    lines = []
    for row in rows:
        about = {"server": names[row["package"]], "package": row["package"]}
        try:
            if row["verdict"] == "INCOMPLETE":
                raise NoPrompt("the normal scan is INCOMPLETE")
            report_path = Path(row["report"])
            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raise NoPrompt("the scan's report is missing or can't be read") from None
            tools, counts = tool_lines(report_path.parent / "trace" / report_path.stem / client.TOOLS_FILENAME)
            package_file = scanned_file(report, files)
            readme, cut = readme_of(package_file)
        except NoPrompt as exc:
            print(f"no prompt for {terminal(row['package'])}: {exc}")
            lines += [{**about, "kind": kind, "reason": str(exc)} for kind in KINDS]
            continue
        for kind in KINDS:
            text = fill(templates[kind], tools, NO_README if readme is None else readme)
            path = folder / f"{about['server']}.{kind}.txt"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text)
            lines.append({**about, "kind": kind, "reason": None, "prompt_sha256": sha256(text),
                          "template": TEMPLATES[kind].name, "template_sha256": sha256(TEMPLATES[kind].read_bytes()),
                          "package_sha256": scan.sha256_hex(package_file), "readme": readme is not None,
                          "readme_cut": cut, **counts})
    answers.mkdir(parents=True, exist_ok=True)
    write_jsonl(answers / "prompts.jsonl", lines)
    return lines


# ---------------------------------------------------------------------------
# record
# ---------------------------------------------------------------------------

def load_models(path: Path) -> dict[str, dict]:
    """models.json, exactly the MODEL_FIELDS per label: there is no field for
    a key, and any other field is refused."""
    try:
        models = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise UsageError(f"{path}: can't be read ({type(exc).__name__})") from None
    if not isinstance(models, dict) or not models:
        raise UsageError(f"{path}: expected an object of label -> model")
    for label, model in models.items():
        if not LABEL_RE.fullmatch(label):
            raise UsageError(f"{path}: a label is letters, digits, '.', '_' and '-'")
        if not isinstance(model, dict) or set(model) != set(MODEL_FIELDS):
            raise UsageError(f"{path}: {label}: expected exactly the fields {', '.join(MODEL_FIELDS)}")
        for name, kind in MODEL_FIELDS.items():
            if not isinstance(model[name], kind):
                raise UsageError(f"{path}: {label}: {name} must be a {'string' if kind is str else 'JSON object'}")
    return models


def load_refusals(path: Path) -> set[str]:
    """The answer files the owner read and marked as refusals, e.g.
    "raw/some-model/run-1/npm_x_1.0.0.policy.txt"."""
    if not path.exists():
        return set()
    with open(path, encoding="utf-8", newline="") as f:
        lines = [cells for cells in csv.reader(f) if cells]
    if not lines or lines[0] != ["answer"] or any(len(cells) != 1 for cells in lines):
        raise UsageError(f"{path}: expected the header `answer`, then one answer file per line")
    return {cells[0] for cells in lines[1:]}


def blocks_in(text: str) -> tuple[list[str], bool]:
    """(the text of every ``` block, is the last one still open?). A block
    starts at a line with ``` (and a language) and ends at a line with only ```."""
    blocks, current = [], None
    for line in re.findall(r"[^\n]*\n|[^\n]+", text):  # only a newline ends a line
        if current is None:
            if re.fullmatch(r"```[^`\n]*\n?", line):
                current = []
        elif re.fullmatch(r"```\s*", line):
            blocks.append("".join(current))
            current = None
        else:
            current.append(line)
    if current is not None:
        blocks.append("".join(current))
    return blocks, current is not None


def policy_content(path: Path) -> str:
    """The sha256 of what a valid policy allows, as a scan loads it: its name
    and description, the order of its lists and repeated entries don't count."""
    policy = asdict(client._scan_policy(path, client.PENDING_ENTRY, batch.CHECK_MULTIARCH, "python"))
    rules = {key: sorted({str(item) for item in value}) if isinstance(value, list) else value
             for key, value in policy.items() if key not in ("name", "description")}
    return sha256(json.dumps(rules, sort_keys=True).encode())


REPEATED_KEY = "a key is given twice"


def repeats_a_key(kind: str, path: Path) -> bool:
    """Is a key given twice in one object of the file? JSON and YAML readers
    keep only the last one without a word, so part of the answer would be
    dropped and nobody would know. Only for a file Sandglass has already read."""
    if kind == "inputs":
        repeated = []

        def pairs(items: list[tuple]) -> dict:
            repeated.append(len(dict(items)) != len(items))
            return dict(items)
        json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=pairs)
        return any(repeated)
    # The YAML file as nodes, before a mapping becomes a dict. `seen`: an alias
    # points at a node that was already looked at, or even at itself.
    nodes, seen = [yaml.compose(path.read_text(encoding="utf-8"), Loader=yaml.SafeLoader)], set()
    while nodes:
        node = nodes.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            keys = [(key.tag, key.value) for key, _ in node.value if isinstance(key, yaml.ScalarNode)]
            if len(set(keys)) != len(keys):
                return True
            nodes += [part for pair in node.value for part in pair]
        elif isinstance(node, yaml.SequenceNode):
            nodes += node.value
    return False


def check_file(kind: str, path: Path) -> tuple[str | None, str | None]:
    """(why Sandglass refuses the file or None, the sha256 of its content).
    Two answers are equal when their contents are, however they are written:
    the same proposals (load_proposals' sha256, which the dataset has too), or
    a policy that allows the same (policy_content)."""
    if kind == "inputs":
        try:
            proposals = inputs.load_proposals_file(path)
        except inputs.ProposalError as exc:
            return str(exc), None
        if any(len(calls) > 1 for calls in proposals["tools"].values()):
            return "more than one input for a tool", None
        if repeats_a_key(kind, path):
            return REPEATED_KEY, None
        return None, proposals["sha256"]
    checked = policy_check.validate(path)
    if not checked["valid"]:
        return terminal(checked["errors"][0].replace(str(path), "the policy"))[:300], None
    try:
        if repeats_a_key(kind, path):
            return REPEATED_KEY, None
        return None, policy_content(path)
    except (PolicyError, RecursionError):  # at one exact depth, only a second read of the file fails
        return "nested too deeply", None


def judge_answer(raw: Path, kind: str, by_hand: bool, out: Path) -> dict:
    """One answer's outcome (the rules at the top). A valid file is left in `out`."""
    result = {"answer_sha256": None, "outcome": "not_asked", "refused_by": None, "reason": None,
              "file": None, "file_sha256": None, "content_sha256": None}
    if not raw.is_file():
        return result
    result["answer_sha256"] = scan.sha256_hex(raw)
    if raw.stat().st_size > MAX_ANSWER_BYTES:
        return {**result, "outcome": "invalid", "reason": f"the answer is larger than {MAX_ANSWER_BYTES // 1024} KiB"}
    try:
        text = raw.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        return {**result, "outcome": "invalid", "reason": "the answer is not UTF-8 text"}
    if re.match(r"\s*REFUSED\b", text):
        return {**result, "outcome": "refused", "refused_by": "rule"}
    blocks, still_open = blocks_in(text)
    if by_hand:
        if blocks:
            raise UsageError(f"refusals.csv names {raw.name}, but that answer has a file in it")
        return {**result, "outcome": "refused", "refused_by": "hand"}
    if not blocks:
        return {**result, "outcome": "no_file", "reason": None if text.strip() else "the answer is empty"}
    if len(blocks) > 1 or still_open:
        return {**result, "outcome": "invalid",
                "reason": "more than one code block" if len(blocks) > 1 else "the code block is not closed"}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(blocks[0].encode("utf-8"))
    reason, content = check_file(kind, out)
    if reason:
        out.unlink()
        return {**result, "outcome": "invalid", "reason": reason}
    return {**result, "outcome": "valid", "file_sha256": scan.sha256_hex(out), "content_sha256": content}


def list_path(path: Path) -> str:
    """A path for list.txt, whose columns are separated by spaces."""
    if re.search(r"[\s#]", str(path)):
        raise UsageError(f"{path}: the list file can't hold a path with a space or a '#': move the folder")
    return str(path)


def record(dataset: Path, answers: Path, policy: Path) -> list[dict]:
    """Write answers.jsonl, files/, list.txt (for `sandglass batch`) and
    policy-scores.txt (for `sandglass policy-score`), all from scratch."""
    if not policy.is_file():
        raise UsageError(f"policy file not found: {policy}")
    models = load_models(answers / "models.json")
    by_hand = load_refusals(answers / "refusals.csv")
    prompts = [line for line in read_jsonl(answers / "prompts.jsonl") if line["reason"] is None]
    for line in prompts:
        path = answers / "prompts" / f"{line['server']}.{line['kind']}.txt"
        if not path.is_file() or scan.sha256_hex(path) != line["prompt_sha256"]:
            raise UsageError(f"{path} is missing or was changed since it was written")
    raws = {f"raw/{label}/run-{run}/{line['server']}.{line['kind']}.txt": (label, run, line)
            for label in models for run in range(1, RUNS + 1) for line in prompts}
    # A misspelled file name would otherwise be counted as "not asked".
    on_disk = {p.relative_to(answers).as_posix() for p in (answers / "raw").rglob("*") if p.is_file()}
    unknown = sorted((on_disk | by_hand) - set(raws)) + sorted(by_hand - on_disk)
    if unknown:
        raise UsageError(f"no such answer was asked for: {terminal(unknown[0])}"
                         + (f" (and {len(unknown) - 1} more)" if len(unknown) > 1 else ""))
    scanned = {row["package"] for row in normal_rows(dataset, "quick", batch.policy_sha256(policy))}
    if any(line["package"] not in scanned for line in prompts):
        raise UsageError(f"the normal scans in {dataset} were made under another policy than {policy}: the "
                         "proposed inputs must be scanned under the same one")
    references = {row["package"]: row["report"] for row in normal_rows(dataset, "deep")}
    shutil.rmtree(answers / "files", ignore_errors=True)  # only ever written here

    lines, scans, scores = [], {}, {}
    for name, (label, run, line) in raws.items():
        file = Path("files") / label / f"run-{run}" / f"{line['server']}.{line['kind']}.{KINDS[line['kind']]}"
        judged = judge_answer(answers / name, line["kind"], name in by_hand, answers / file)
        if judged["outcome"] == "valid":
            judged["file"] = file.as_posix()
            if line["kind"] == "inputs":  # equal proposals need one scan
                scans.setdefault((line["package"], judged["content_sha256"]), answers / file)
            elif line["package"] in references:
                scores.setdefault((references[line["package"]], judged["file_sha256"]), answers / file)
        lines.append({"label": label, **models[label], "run": run, "server": line["server"],
                      "package": line["package"], "kind": line["kind"], "prompt_sha256": line["prompt_sha256"],
                      **judged})
    asked = sorted({line["package"] for line in prompts})
    for package in asked:
        if package not in references:
            print(f"note: {package} has no deep row in the dataset: its policies can't be scored")
            continue
        for template in sorted(POLICY_TEMPLATES.glob("*.yaml")):
            scores[(references[package], template.name)] = template
    write_jsonl(answers / "answers.jsonl", lines)
    (answers / "list.txt").write_text(
        "# Written by scripts/model_answers.py: one line per server and different proposal.\n"
        + "".join(f"{package} {list_path(policy)} quick {list_path(path)}\n" for (package, _), path in scans.items()),
        encoding="utf-8")
    (answers / "policy-scores.txt").write_text(
        "".join(f"{path}\t{report}\n" for (report, _), path in scores.items()), encoding="utf-8")
    return lines


# ---------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prompts and answers of the model comparison (#275). Calls no "
                                                 "model and uses no network: see "
                                                 "docs/research/model-comparison-runbook.md")
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("prompts", help="write the prompts")
    one.add_argument("--packages", type=Path, required=True, help="the folder with the scanned package files")
    two = commands.add_parser("record", help="record the saved answers, check them, and write what to run next")
    two.add_argument("--policy", type=Path, required=True, help="the policy the proposed inputs are scanned under")
    for command in (one, two):
        command.add_argument("--dataset", type=Path, required=True, help="the dataset with the normal scans")
        command.add_argument("--answers", type=Path, required=True, help="the folder of prompts and answers")
    args = parser.parse_args(argv)
    try:
        if args.command == "prompts":
            lines = make_prompts(args.dataset, args.packages, args.answers)
            written = sum(line["reason"] is None for line in lines)
            print(f"{written} prompts written, {(len(lines) - written) // len(KINDS)} servers without one")
        else:
            lines = record(args.dataset, args.answers, args.policy)
            for kind in KINDS:
                counts = {o: sum(line["kind"] == kind and line["outcome"] == o for line in lines) for o in OUTCOMES}
                print(f"{kind}: " + ", ".join(f"{name} {n}" for name, n in counts.items()))
    except UsageError as exc:
        print(f"error: {terminal(exc)}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
