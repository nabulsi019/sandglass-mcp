"""`sandglass batch` (#205): the list file, dataset rows, resume and CSV export.

No Docker: client.run_scan is replaced with a fake that returns a report.
"""

import csv
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from sandglass import PROJECT_ROOT, batch, client, exercise, sandbox
from sandglass.batch import BatchError, BatchRow, BatchStopped, parse_list, row_from_report
from sandglass.scan import parse_spec

POLICY = PROJECT_ROOT / "policies" / "templates" / "no_network.v1.yaml"
OTHER_POLICY = PROJECT_ROOT / "policies" / "templates" / "read_only_folder.v1.yaml"
POSTMARK = json.loads((PROJECT_ROOT / "examples" / "npm_sandglass-test-postmark_2.0.0.json")
                      .read_text(encoding="utf-8"))
HOST = {"os": "Darwin", "arch": "arm64"}
IMAGE = {"digest": "sha256:" + "a" * 64, "kind": "local"}
NEW_IMAGE = {"digest": "sha256:" + "b" * 64, "kind": "local"}


@pytest.fixture(autouse=True)
def the_image(monkeypatch) -> dict:
    """The sandbox image every batch here sees (no Docker): `now` is what
    image_identity() answers, `ensured` counts the ensure_image() calls."""
    state = {"now": IMAGE, "ensured": 0}

    def ensure():
        state["ensured"] += 1

    def identity():
        assert state["ensured"], "image_identity() before ensure_image()"
        return state["now"]
    monkeypatch.setattr(sandbox, "ensure_image", ensure)
    monkeypatch.setattr(sandbox, "image_identity", identity)
    return state


def write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def violation(syscall: str, target: str, mode: str | None, phase: str = "tool-call") -> dict:
    return {"syscall": syscall, "target": target, "mode": mode, "phase": phase}


def fake_report(spec: str, verdict: str = "CLEAN", violations=(), depth: str = "quick", **extra) -> dict:
    """A minimal report, the keys a scan report always has."""
    s = parse_spec(spec)
    return {"server": s.slug, "timestamp": "20261213-120000", "verdict": verdict, "depth": depth,
            "incomplete_reasons": [] if verdict != "INCOMPLETE" else ["the server was not run"],
            "package": {"spec": spec, "ecosystem": s.ecosystem, "name": s.name, "version": s.version},
            "policy": {"name": "no_network_v1"}, "input_mode": "described",
            "violations": list(violations), "violation_groups": [], "domains": [], "dns_names": [],
            "programs": [], "coverage": {"totals": {"ran": 1, "total": 1}},
            "durations": {"total": 1.0}, **extra}


# --- the list file -------------------------------------------------------------------

def test_parse_list_defaults_comments_and_columns(tmp_path):
    listing = write(tmp_path / "list.txt",
                    "# packages to scan\n"
                    "\n"
                    "pypi:sandglass-test-notes@1.0.0\n"
                    f"npm:sandglass-test-notes@1.0.0 {OTHER_POLICY} deep  # a comment\n"
                    "npm:sandglass-test-notes@1.0.0 - quick\n")
    rows = parse_list(listing, POLICY)
    assert rows == [
        BatchRow(3, parse_spec("pypi:sandglass-test-notes@1.0.0"), POLICY, "quick"),
        BatchRow(4, parse_spec("npm:sandglass-test-notes@1.0.0"), OTHER_POLICY, "deep"),
        BatchRow(5, parse_spec("npm:sandglass-test-notes@1.0.0"), POLICY, "quick"),
    ]


@pytest.mark.parametrize("line, message", [
    ("pypi:pkg@latest", "list.txt line 2: 'pypi:pkg@latest': 'latest' is not allowed"),
    ("pypi:pkg@1.0 nowhere.yaml", "list.txt line 2: policy file not found: nowhere.yaml"),
    (f"pypi:pkg@1.0 {POLICY} slow", "list.txt line 2: depth must be quick or deep, got 'slow'"),
    (f"pypi:pkg@1.0 {POLICY} quick nowhere.json", "list.txt line 2: inputs file nowhere.json: can't read the file"),
    (f"pypi:pkg@1.0 {POLICY} quick a b", "list.txt line 2: expected SPEC [POLICY|-] [quick|deep] [INPUTS.json], got 5"),
    (f"pypi:pkg@1.0 {POLICY} deep a.json", "list.txt line 2: a row with an inputs file must be quick"),
])
def test_parse_list_errors_name_the_line(tmp_path, line, message):
    listing = write(tmp_path / "list.txt", f"pypi:ok@1.0\n{line}\n")
    with pytest.raises(BatchError, match=message.replace("[", r"\[").replace("|", r"\|")):
        parse_list(listing, POLICY)


def test_parse_list_needs_a_policy(tmp_path):
    with pytest.raises(BatchError, match="line 1: no policy"):
        parse_list(write(tmp_path / "list.txt", "pypi:ok@1.0 -\n"))


def test_parse_list_refuses_a_relative_policy_path(tmp_path):
    policy = write(tmp_path / "relative.yaml", POLICY.read_text(encoding="utf-8")
                   .replace("read_allow:", "read_allow:\n    - data", 1))
    with pytest.raises(BatchError, match="line 1: policy path 'data' is relative"):
        parse_list(write(tmp_path / "list.txt", f"pypi:ok@1.0 {policy}\n"))


def test_a_broken_policy_is_refused_before_any_scan(tmp_path, monkeypatch, capsys):
    broken = write(tmp_path / "broken.yaml", "name: broken\n")
    listing = write(tmp_path / "list.txt", f"pypi:ok@1.0 {broken}\n")
    monkeypatch.setattr(client, "run_scan", lambda *a, **k: pytest.fail("no scan may start"))
    with pytest.raises(SystemExit) as exc:
        batch.batch_main([str(listing), "--dataset", str(tmp_path / "d.jsonl")])
    assert exc.value.code == 2
    assert f"policy {broken}" in capsys.readouterr().err


# --- a report -> a row ---------------------------------------------------------------

def test_row_from_the_postmark_example():
    row = row_from_report(POSTMARK, "npm:sandglass-test-postmark@2.0.0", POLICY, "abc", HOST, IMAGE)
    assert tuple(row) == batch.ROW_FIELDS
    # (#209) The finding score, worked out from this older report (1 domain entry x 3).
    assert row["schema"] == 3 and row["score"] == 3 and row["score_formula"] == 1
    assert row["exercise"] is None  # (#272) not recorded in this older report, never 0
    assert (row["package"], row["ecosystem"], row["name"], row["version"]) == (
        "npm:sandglass-test-postmark@2.0.0", "npm", "sandglass-test-postmark", "2.0.0")
    assert row["verdict"] == "VIOLATIONS" and row["violations_total"] == 1 and row["violation_entries"] == 1
    assert row["violations_by_type"] == {"file_read": 0, "file_write": 0, "exec": 0, "network": 1, "other": 0}
    assert row["violations_by_phase"]["tool-call"] == 1
    assert row["domains"] == ["api.example.com", "copy.example"]
    assert row["domains_not_allowed"] == ["copy.example"]
    # Programs the report explains (the launcher, the helpers, the installer's shell) are left out.
    assert row["programs"] == ["/usr/bin/node"]
    assert row["install_programs"] == ["/usr/bin/cp", "/usr/bin/node", "/usr/bin/npm"]
    assert row["coverage"]["ran"] == 1 and row["durations"] == POSTMARK["durations"]  # the run's own
    assert row["environment"] == {"host_os": "Darwin", "host_arch": "arm64", "multiarch": "x86_64-linux-gnu",
                                  "runtime": "node",
                                  "variables": [v["name"] for v in POSTMARK["environment"]["variables"]]}
    assert row["stability"] is None and row["observation_events"] is None  # quick
    assert row["report"].endswith(f"npm_sandglass-test-postmark_2.0.0_{POSTMARK['timestamp']}.json")
    # (#264) The image and version that made it, and a first scan has no retries.
    assert (row["image_digest"], row["image_kind"], row["retries"]) == (IMAGE["digest"], "local", 0)
    assert row["sandglass_version"] == batch.__version__
    # An older report, from before #193, has no environment record.
    newer = {**POSTMARK, "exercise": exercise.exercise(  # (#272) a report with an exercise record
        {"tools": [{"name": "send"}], "calls": [{"tool": "send", "status": "OK", "result": "sent"}]}, lambda call: "ran")}
    assert row_from_report(newer, "x", POLICY, "abc", HOST, IMAGE)["exercise"]["tools_ran"] == 1
    older = {k: v for k, v in POSTMARK.items() if k != "environment"}
    assert row_from_report(older, "npm:x@1.0", POLICY, "abc", HOST, IMAGE)["environment"]["variables"] is None


def test_row_from_a_deep_report():
    report = fake_report("pypi:deep@1.0", "VIOLATIONS", [
        violation("execve", "/bin/sh", None),
        violation("openat", "/tmp/work/out.txt", "write", "observation"),
    ], depth="deep",
        stability={"status": "unstable", "verdicts": ["CLEAN", "VIOLATIONS"]},
        observation={"seconds": 60, "ended_early": False, "events": 2},
        environment={"variables": [{"name": "HOME", "value": "/home/user"}, {"name": "LANG", "value": None}]})
    row = row_from_report(report, "pypi:deep@1.0", POLICY, "abc", HOST, IMAGE)
    assert row["depth"] == "deep" and row["stability"] == "unstable" and row["observation_events"] == 2
    assert row["violations_by_type"] == {"file_read": 0, "file_write": 1, "exec": 1, "network": 0, "other": 0}
    assert row["violations_by_phase"]["observation"] == 1 and row["violations_by_phase"]["tool-call"] == 1
    assert row["environment"]["variables"] == ["HOME", "LANG"]  # names only, never values


def test_row_from_a_report_whose_server_never_ran():
    from sandglass.compare import not_run
    result = not_run("package hash mismatch")
    report = {**fake_report("pypi:tampered@1.0", "INCOMPLETE"), **result,
              "coverage": {"tools": [], "totals": {"ran": 0, "total": 0}}, "durations": None}
    row = row_from_report(report, "pypi:tampered@1.0", POLICY, "abc", HOST, IMAGE)
    assert row["verdict"] == "INCOMPLETE" and row["incomplete_reasons"] == ["package hash mismatch"]
    assert row["violations_total"] == 0 and row["programs"] == [] and row["durations"] is None


@pytest.mark.parametrize("record, bucket", [
    (violation("openat", "/home/user/.aws/credentials", "read"), "file_read"),
    (violation("openat", "/home", "list"), "file_read"),
    (violation("openat", "/tmp/x", "write"), "file_write"),
    (violation("execve", "/bin/sh", None), "exec"),
    (violation("proxy request", "copy.example", "domain"), "network"),
    (violation("connect", "1.1.1.1:443", None), "network"),
    (violation("io_uring_setup", "io_uring", None), "other"),  # an evasion record has no mode
    # A new link pointing outside the allowed reads: mode "write", but nothing was written.
    ({**violation("symlink", "/home/user/.aws/credentials", "write"),
      "reason": "linked to a path outside allowed reads"}, "file_read"),
    ({**violation("linkat", "/home/user/.aws/credentials", "write", "install"),
      "reason": "install linked to a path outside allowed reads"}, "file_read"),
    ({**violation("openat", "/etc/x", "write"), "reason": "wrote outside write_allow"}, "file_write"),
])
def test_violation_type_buckets(record, bucket):
    assert batch.violation_type(record) == bucket


# --- run_batch: resume, retry, stop --------------------------------------------------

def proposed_run(status: str = "completed", events=(), refused: int = 0) -> dict:
    """(#275) A report's proposed-inputs record: echo ran, count refused its input."""
    violations = [{**violation("openat", path, "read", phase), "reason": "outside"} for path, phase in events]
    return {"accepted": {"echo": 1, "count": 1}, "refused": [{"tool": "x", "index": 1, "reason": "y"}] * refused,
            "run": {"status": status, "violations": violations,
                    "violation_groups": [{"label": None, "phase": v["phase"], "events": [i]}
                                         for i, v in enumerate(violations)],
                    "coverage": {"tools": [{"tool": "echo"}, {"tool": "count"}, {"tool": "x"}]},
                    "exercised": [{"tool": "echo", "arguments": {}, "status": "OK", "result": "hi"},
                                  {"tool": "count", "arguments": {}, "status": "ERROR", "result": "invalid n"}]}}


class FakeScans:
    """Stands in for client.run_scan: records each call, returns a report."""
    proposed_status = "completed"

    def __init__(self, verdicts=None, fail_on=None):
        self.calls, self.proposals = [], []
        self.verdicts = verdicts or {}
        self.fail_on = fail_on

    def __call__(self, spec, policy, registry_dir=None, entry=None, server_args=(), server_env=None,
                 inputs_mode="described", depth="quick", pdf=False, proposed=None, inputs_file=None):
        self.calls.append((str(spec), Path(policy).name, depth))
        self.proposals.append((proposed, inputs_file))
        if str(spec) == self.fail_on:
            raise sandbox.SandboxError("docker is not running")
        extra = {"outside_input": {"proposed_inputs": proposed_run(self.proposed_status)}} if proposed else {}
        return fake_report(str(spec), self.verdicts.get(str(spec), "CLEAN"), depth=depth, input_mode=inputs_mode, **extra)


def rows_of(*specs, policy=POLICY, depth="quick"):
    return [BatchRow(i, parse_spec(spec), policy, depth) for i, spec in enumerate(specs, start=1)]


def test_run_batch_writes_one_row_per_scan_and_resumes(tmp_path, monkeypatch):
    scans = FakeScans({"npm:b@1.0.0": "VIOLATIONS"})
    monkeypatch.setattr(client, "run_scan", scans)
    dataset = tmp_path / "out" / "dataset.jsonl"
    rows = rows_of("pypi:a@1.0", "npm:b@1.0.0")
    assert batch.run_batch(rows, dataset) == (2, 0)
    lines = dataset.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["verdict"] for line in lines] == ["CLEAN", "VIOLATIONS"]
    # The same command again: nothing scanned, nothing written.
    assert batch.run_batch(rows, dataset) == (0, 2)
    assert len(scans.calls) == 2 and len(dataset.read_text(encoding="utf-8").splitlines()) == 2


def test_an_edited_policy_is_scanned_again(tmp_path, monkeypatch):
    scans = FakeScans()
    monkeypatch.setattr(client, "run_scan", scans)
    policy = write(tmp_path / "policy.yaml", POLICY.read_text(encoding="utf-8"))
    dataset = tmp_path / "dataset.jsonl"
    assert batch.run_batch(rows_of("pypi:a@1.0", policy=policy), dataset) == (1, 0)
    write(policy, policy.read_text(encoding="utf-8") + "# edited\n")
    assert batch.run_batch(rows_of("pypi:a@1.0", policy=policy), dataset) == (1, 0)


def test_another_input_mode_or_depth_is_another_row(tmp_path, monkeypatch):
    monkeypatch.setattr(client, "run_scan", FakeScans())
    dataset = tmp_path / "dataset.jsonl"
    assert batch.run_batch(rows_of("pypi:a@1.0"), dataset) == (1, 0)
    assert batch.run_batch(rows_of("pypi:a@1.0"), dataset, inputs_mode="minimal") == (1, 0)
    assert batch.run_batch(rows_of("pypi:a@1.0", depth="deep"), dataset) == (1, 0)


def test_deep_flag_makes_every_row_deep(tmp_path, monkeypatch):
    scans = FakeScans()
    monkeypatch.setattr(client, "run_scan", scans)
    listing = write(tmp_path / "list.txt", "pypi:a@1.0\nnpm:b@1.0.0 - quick\n")
    dataset = tmp_path / "dataset.jsonl"
    with pytest.raises(SystemExit) as exc:
        batch.batch_main([str(listing), "--policy", str(POLICY), "--deep", "--dataset", str(dataset)])
    assert exc.value.code == 0
    assert [depth for _, _, depth in scans.calls] == ["deep", "deep"]


def test_a_sandbox_error_keeps_the_rows_written_and_resume_scans_the_rest(tmp_path, monkeypatch, capsys):
    listing = write(tmp_path / "list.txt", "pypi:a@1.0\nnpm:b@1.0.0\n")
    dataset = tmp_path / "dataset.jsonl"
    argv = [str(listing), "--policy", str(POLICY), "--dataset", str(dataset)]
    monkeypatch.setattr(client, "run_scan", FakeScans(fail_on="npm:b@1.0.0"))
    with pytest.raises(SystemExit) as exc:
        batch.batch_main(argv)
    assert exc.value.code == 3
    assert "stopped: 1 rows written; run the same command to resume" in capsys.readouterr().err
    assert len(dataset.read_text(encoding="utf-8").splitlines()) == 1
    scans = FakeScans()
    monkeypatch.setattr(client, "run_scan", scans)
    with pytest.raises(SystemExit) as exc:
        batch.batch_main(argv)
    assert exc.value.code == 0 and scans.calls == [("npm:b@1.0.0", POLICY.name, "quick")]


def test_ctrl_c_stops_with_130(tmp_path, monkeypatch, capsys):
    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt
    monkeypatch.setattr(client, "run_scan", interrupted)
    listing = write(tmp_path / "list.txt", "pypi:a@1.0\n")
    with pytest.raises(SystemExit) as exc:
        batch.batch_main([str(listing), "--policy", str(POLICY), "--dataset", str(tmp_path / "d.jsonl")])
    assert exc.value.code == 130
    assert "stopped: 0 rows written; run the same command to resume" in capsys.readouterr().err


def test_ctrl_c_between_scans_stops_with_130(tmp_path, monkeypatch, capsys):
    # The first row is scanned; Ctrl-C lands while the second row's policy is hashed.
    monkeypatch.setattr(client, "run_scan", FakeScans())
    hashed = []

    def sha_then_interrupt(path):
        hashed.append(path)
        if len(hashed) == 2:
            raise KeyboardInterrupt
        return "abc"
    monkeypatch.setattr(batch, "policy_sha256", sha_then_interrupt)
    with pytest.raises(BatchStopped) as exc:
        batch.run_batch(rows_of("pypi:a@1.0", "pypi:b@1.0"), tmp_path / "d.jsonl")
    assert (exc.value.written, exc.value.exit_code) == (1, 130)


def test_retry_incomplete_uses_the_latest_row_per_key(tmp_path, monkeypatch):
    dataset = tmp_path / "dataset.jsonl"
    monkeypatch.setattr(client, "run_scan", FakeScans({"pypi:a@1.0": "INCOMPLETE", "pypi:b@1.0": "INCOMPLETE"}))
    assert batch.run_batch(rows_of("pypi:a@1.0", "pypi:b@1.0"), dataset) == (2, 0)
    # Without --retry-incomplete an INCOMPLETE row is done like any other.
    assert batch.run_batch(rows_of("pypi:a@1.0", "pypi:b@1.0"), dataset) == (0, 2)
    # a is retried and now CLEAN; b stays INCOMPLETE.
    monkeypatch.setattr(client, "run_scan", FakeScans({"pypi:b@1.0": "INCOMPLETE"}))
    assert batch.run_batch(rows_of("pypi:a@1.0", "pypi:b@1.0"), dataset, retry_incomplete=True) == (2, 0)
    # a's latest row is CLEAN (its earlier INCOMPLETE row doesn't count): only b is retried.
    scans = FakeScans()
    monkeypatch.setattr(client, "run_scan", scans)
    assert batch.run_batch(rows_of("pypi:a@1.0", "pypi:b@1.0"), dataset, retry_incomplete=True) == (1, 1)
    assert [spec for spec, _, _ in scans.calls] == ["pypi:b@1.0"]
    verdicts = [json.loads(line)["verdict"] for line in dataset.read_text(encoding="utf-8").splitlines()]
    assert verdicts == ["INCOMPLETE", "INCOMPLETE", "CLEAN", "INCOMPLETE", "CLEAN"]


# --- (#275) proposed inputs: the list's 4th column -------------------------------------

INPUTS = '{"version": 1, "tools": {"echo": [{"text": "hi"}]}}'


def proposed_rows(tmp_path, *texts) -> list[BatchRow]:
    """One quick row of pypi:a@1.0 per inputs text (None: no 4th column)."""
    lines = []
    for n, text in enumerate(texts):
        name = "" if text is None else write(tmp_path / f"in{n}.json", text)
        lines.append(f"pypi:a@1.0 {POLICY} quick {name}\n")
    return parse_list(write(tmp_path / "list.txt", "".join(lines)))


def test_proposals_are_part_of_the_key_and_scanned_as_they_were_read(tmp_path, monkeypatch):
    rows = proposed_rows(tmp_path, None, INPUTS, INPUTS.replace("hi", "ho"), INPUTS.replace(" ", "  "))
    (tmp_path / "in1.json").unlink()  # read once, before the first scan
    scans, dataset = FakeScans(), tmp_path / "d.jsonl"
    monkeypatch.setattr(client, "run_scan", scans)
    # The last file has the second one's content: the same proposals, one row.
    assert batch.run_batch(rows, dataset) == (3, 1)
    assert batch.run_batch(rows, dataset) == (0, 4)
    assert scans.proposals == [(None, None), (rows[1].proposed, "in1.json"), (rows[2].proposed, "in2.json")]
    written = batch.read_dataset(dataset)
    assert [r["proposed_sha256"] for r in written] == [None, rows[1].proposed["sha256"], rows[2].proposed["sha256"]]
    assert written[0]["proposed"] is None and written[1]["verdict"] == "CLEAN"
    # An older schema-3 row has no such field: it is the row without proposals.
    del written[0]["proposed_sha256"]
    write(dataset, "".join(json.dumps(r) + "\n" for r in written))
    assert batch.run_batch(rows, dataset) == (0, 4)


def test_the_proposed_field_holds_that_run_only():
    report = fake_report("pypi:a@1.0", outside_input={"proposed_inputs": proposed_run(
        events=[("/home/user/.env", "tool-call"), ("/etc/x", "startup"), ("/etc/x", "startup")], refused=2)})
    row = row_from_report(report, "pypi:a@1.0", POLICY, "abc", HOST, IMAGE, proposed_sha="f" * 64)
    p = row["proposed"]
    assert tuple(p) == batch.PROPOSED_FIELDS and row["entries"] == [] and row["entries_total"] == 0
    assert (p["status"], p["accepted"], p["refused"], p["tools_total"]) == ("completed", 2, 2, 3)
    assert (p["tools_ran"], p["tools_rejected_input"], p["tools_not_called"], p["calls_ran"]) == (1, 1, 1, 1)
    assert (p["entries"], p["entries_total"]) == (["tool-call: read /home/user/.env", "startup: read /etc/x"], 2)
    # Without proposals in the call, the report's record is not looked at.
    assert row_from_report(report, "pypi:a@1.0", POLICY, "abc", HOST, IMAGE)["proposed"] is None


def test_a_scan_whose_server_never_ran_did_not_run_the_proposals():
    row = row_from_report(fake_report("pypi:a@1.0", "INCOMPLETE"), "pypi:a@1.0", POLICY, "abc", HOST, IMAGE,
                          proposed_sha="f" * 64)
    assert row["proposed"] == {**dict.fromkeys(batch.PROPOSED_FIELDS), "status": "not run"}


@pytest.mark.parametrize("status, again", [("not completed", 1), ("completed", 0), ("no proposal accepted", 0)])
def test_a_proposed_run_that_did_not_complete_can_be_retried(tmp_path, monkeypatch, status, again):
    rows, dataset, scans = proposed_rows(tmp_path, INPUTS), tmp_path / "d.jsonl", FakeScans()
    scans.proposed_status = status
    monkeypatch.setattr(client, "run_scan", scans)
    assert batch.run_batch(rows, dataset) == (1, 0)
    assert batch.run_batch(rows, dataset) == (0, 1)  # not without the option
    assert batch.run_batch(rows, dataset, retry_incomplete=True) == (again, 1 - again)
    assert batch.read_dataset(dataset)[-1]["retries"] == again


def test_deep_and_inputs_files_do_not_go_together(tmp_path, monkeypatch, capsys):
    proposed_rows(tmp_path, INPUTS)
    monkeypatch.setattr(client, "run_scan", lambda *a, **k: pytest.fail("no scan may start"))
    with pytest.raises(SystemExit) as exc:
        batch.batch_main([str(tmp_path / "list.txt"), "--deep", "--dataset", str(tmp_path / "d.jsonl")])
    assert exc.value.code == 2
    assert "list.txt line 1: a row with an inputs file must be quick" in capsys.readouterr().err


def test_entries_are_limited_and_the_total_is_kept():
    violations = [violation("openat", f"/x/{i}" + "y" * 400 * (i == 1), "read") for i in range(250)]
    groups = [{"label": None, "phase": "tool-call", "events": [i]} for i in range(250)]
    got = batch.report_entries(violations, groups)
    assert got["entries_total"] == 250 and len(got["entries"]) == batch.MAX_ENTRIES
    assert got["entries"][0] == "tool-call: read /x/0"
    assert len(got["entries"][1]) == batch.MAX_ENTRY_CHARS and got["entries"][1].endswith("...")


# --- (#264) the build in the key: Sandglass version and image ---------------------------

def test_a_rebuilt_image_or_a_new_version_scans_everything_again(tmp_path, monkeypatch, capsys, the_image):
    scans = FakeScans()
    monkeypatch.setattr(client, "run_scan", scans)
    dataset, rows = tmp_path / "dataset.jsonl", rows_of("pypi:a@1.0")
    assert batch.run_batch(rows, dataset) == (1, 0)
    assert "another Sandglass version or image" not in capsys.readouterr().err
    the_image["now"] = NEW_IMAGE
    assert batch.run_batch(rows, dataset) == (1, 0)
    assert "1 rows were made by another Sandglass version or image" in capsys.readouterr().err
    monkeypatch.setattr(batch, "__version__", "99.0.0")
    assert batch.run_batch(rows, dataset) == (1, 0)
    assert batch.run_batch(rows, dataset) == (0, 1)
    written = batch.read_dataset(dataset)
    assert [r["image_digest"] for r in written] == [IMAGE["digest"], NEW_IMAGE["digest"], NEW_IMAGE["digest"]]
    # Another build is another key: none of them is a retry.
    assert [r["retries"] for r in written] == [0, 0, 0] and len(scans.calls) == 3


def test_retries_are_counted_per_key(tmp_path, monkeypatch):
    monkeypatch.setattr(client, "run_scan", FakeScans({"pypi:a@1.0": "INCOMPLETE"}))
    dataset = tmp_path / "dataset.jsonl"
    for _ in range(3):
        batch.run_batch(rows_of("pypi:a@1.0"), dataset, retry_incomplete=True)
    assert [r["retries"] for r in batch.read_dataset(dataset)] == [0, 1, 2]


def test_an_image_that_changes_during_a_scan_writes_no_row(tmp_path, monkeypatch, capsys, the_image):
    listing = write(tmp_path / "list.txt", "pypi:a@1.0\nnpm:b@1.0.0\n")
    dataset = tmp_path / "dataset.jsonl"

    def scan_then_rebuild(spec, *args, **kwargs):
        if str(spec) == "npm:b@1.0.0":
            the_image["now"] = NEW_IMAGE
        return fake_report(str(spec))
    monkeypatch.setattr(client, "run_scan", scan_then_rebuild)
    with pytest.raises(SystemExit) as exc:
        batch.batch_main([str(listing), "--policy", str(POLICY), "--dataset", str(dataset)])
    assert exc.value.code == 3
    assert [r["package"] for r in batch.read_dataset(dataset)] == ["pypi:a@1.0"]
    err = capsys.readouterr().err
    assert IMAGE["digest"] in err and NEW_IMAGE["digest"] in err
    assert "stopped: 1 rows written; this is not a resume" in err and "scans every row again" in err
    assert "run the same command to resume" not in err


@pytest.mark.parametrize("error, code, words", [
    (sandbox.SandboxError("no image 'sandglass-sandbox' here; build it: `docker build`"), 3, "build it"),
    (KeyboardInterrupt(), 130, "stopped: 0 rows written"),
])
def test_a_missing_image_or_ctrl_c_before_the_first_row(tmp_path, monkeypatch, capsys, error, code, words):
    def fail():
        raise error
    monkeypatch.setattr(sandbox, "ensure_image", fail)
    monkeypatch.setattr(client, "run_scan", lambda *a, **k: pytest.fail("no scan may start"))
    listing = write(tmp_path / "list.txt", "pypi:a@1.0\n")
    with pytest.raises(SystemExit) as exc:
        batch.batch_main([str(listing), "--policy", str(POLICY), "--dataset", str(tmp_path / "d.jsonl")])
    assert exc.value.code == code and words in capsys.readouterr().err


def test_the_final_check_never_asks_for_the_image_again(tmp_path, monkeypatch, the_image):
    # Docker is gone after the last scan: a finished batch still exits 0.
    listing = write(tmp_path / "list.txt", "pypi:a@1.0\n")
    asked = []

    def identity():
        asked.append(1)
        if len(asked) > 2:  # once at the start, once after the only scan
            raise sandbox.SandboxError("docker is not running")
        return IMAGE
    monkeypatch.setattr(sandbox, "image_identity", identity)
    monkeypatch.setattr(client, "run_scan", FakeScans())
    with pytest.raises(SystemExit) as exc:
        batch.batch_main([str(listing), "--policy", str(POLICY), "--dataset", str(tmp_path / "d.jsonl")])
    assert exc.value.code == 0


def test_a_row_that_did_not_reach_the_file_is_exit_3(tmp_path, monkeypatch):
    monkeypatch.setattr(client, "run_scan", FakeScans())
    monkeypatch.setattr(batch, "append_row", lambda path, row: None)
    with pytest.raises(BatchStopped, match="1 rows of the list have no row") as exc:
        batch.run_batch(rows_of("pypi:a@1.0"), tmp_path / "d.jsonl")
    assert exc.value.exit_code == 3


def old_row(spec: str, schema: int = 2) -> dict:
    """A row as Sandglass wrote it before schema 3: no image, no retries."""
    row = row_from_report(fake_report(spec), spec, POLICY, batch.policy_sha256(POLICY), HOST, IMAGE)
    return {**{k: v for k, v in row.items() if k not in ("image_digest", "image_kind", "retries")},
            "schema": schema}


def test_a_schema_2_dataset_is_kept_but_its_rows_are_not_done(tmp_path, monkeypatch, capsys):
    # Same version, policy, depth and inputs: only the image is unknown.
    dataset = write(tmp_path / "dataset.jsonl", json.dumps(old_row("pypi:a@1.0")) + "\n")
    monkeypatch.setattr(client, "run_scan", FakeScans())
    assert batch.run_batch(rows_of("pypi:a@1.0"), dataset) == (1, 0)
    assert f"{batch.__version__}@unrecorded" in capsys.readouterr().err
    rows = batch.read_dataset(dataset)
    assert [r["schema"] for r in rows] == [2, 3] and rows[0] == old_row("pypi:a@1.0")  # untouched
    # The export has both, the old one with empty image cells, and says there are two builds.
    batch.export_main([str(dataset)])
    assert "2 rows" in (out := capsys.readouterr().out) and "image): 2: " in out
    with open(tmp_path / "dataset.csv", encoding="utf-8", newline="") as f:
        cells = list(csv.DictReader(f))
    assert [(c["image_digest"], c["retries"]) for c in cells] == [("", ""), (IMAGE["digest"], "0")]


def test_schema_3_fields_are_pinned():
    # #272, #273 and #275 may append to this list until v0.9.0 is tagged (batch.SCHEMA);
    # after that, a change here is schema 4.
    assert batch.SCHEMA == 3 and batch.ROW_FIELDS == (
        "schema", "package", "ecosystem", "name", "version",
        "policy", "policy_name", "policy_sha256", "depth", "inputs",
        "verdict", "incomplete_reasons",
        "violations_total", "violation_entries", "violations_by_type", "violations_by_phase",
        "domains", "domains_not_allowed", "dns_names", "programs", "install_programs",
        "coverage", "stability", "observation_events", "durations", "environment",
        "sandglass_version", "scanned_at", "report", "score", "score_formula",
        "image_digest", "image_kind", "retries", "exercise",
        "policy_score", "entries", "entries_total", "proposed_sha256", "proposed")


# --- the dataset file ----------------------------------------------------------------

def test_a_cut_off_last_line_is_trimmed_and_the_dataset_still_loads(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(client, "run_scan", FakeScans())
    dataset = tmp_path / "dataset.jsonl"
    batch.run_batch(rows_of("pypi:a@1.0"), dataset)
    with open(dataset, "a", encoding="utf-8") as f:
        f.write('{"schema": 1, "package": "pypi:b@1.0", "verd')  # an interrupted write
    assert batch.run_batch(rows_of("pypi:a@1.0", "pypi:b@1.0"), dataset) == (1, 1)
    assert "cut off by an interrupted write" in capsys.readouterr().err
    lines = dataset.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["package"] for line in lines] == ["pypi:a@1.0", "pypi:b@1.0"]
    # A third run still loads it, and has nothing to do.
    assert batch.run_batch(rows_of("pypi:a@1.0", "pypi:b@1.0"), dataset) == (0, 2)


@pytest.mark.parametrize("bad_line, message", [
    ("not json", "line 2: not a JSON row"),
    ('{"schema": 4}', "line 2: not a dataset row of schema 1 or 2 or 3"),
    # (#264) A schema-3 row must say which image made it, and its retries.
    ('{"schema": 3, "retries": 0}', "line 2: a schema-3 row needs an image_digest"),
    ('{"schema": 3, "retries": 0, "image_digest": "sha256:abc"}', "line 2: a schema-3 row needs an image_digest"),
    ('{"schema": 3, "image_digest": "%s"}' % IMAGE["digest"], "line 2: a schema-3 row needs an image_digest"),
    ('["a list"]', "line 2: not a dataset row"),
])
def test_a_bad_line_in_the_middle_is_refused(tmp_path, bad_line, message):
    good = json.dumps(row_from_report(fake_report("pypi:a@1.0"), "pypi:a@1.0", POLICY, "abc", HOST, IMAGE))
    dataset = write(tmp_path / "dataset.jsonl", f"{good}\n{bad_line}\n{good}\n")
    with pytest.raises(BatchError, match=message):
        batch.load_done(dataset)


def test_schema_1_rows_are_still_read(tmp_path):
    # (#209) made the schema 2: a dataset started before it is resumed with
    # its old rows as they are (score null, no score_formula), no migration.
    row = row_from_report(fake_report("pypi:a@1.0"), "pypi:a@1.0", POLICY, "abc", HOST, IMAGE)
    old = {k: v for k, v in row.items() if k != "score_formula"}
    dataset = write(tmp_path / "dataset.jsonl", json.dumps({**old, "schema": 1, "score": None}) + "\n")
    assert [r["schema"] for r in batch.load_done(dataset).values()] == [1]
    out = tmp_path / "out.csv"
    batch.write_csv(batch.read_dataset(dataset), out)  # the missing field is an empty cell
    with open(out, encoding="utf-8", newline="") as f:
        header, values = list(csv.reader(f))
    assert dict(zip(header, values))["score_formula"] == ""


def test_an_incomplete_row_has_a_null_score():
    # (#209) INCOMPLETE scans are not scored, even with violations.
    report = fake_report("pypi:a@1.0", "INCOMPLETE", [violation("openat", "/etc/passwd", "read")])
    report["violation_groups"] = [{"label": "", "phase": "tool-call", "events": [0]}]
    row = row_from_report(report, "pypi:a@1.0", POLICY, "abc", HOST, IMAGE)
    assert row["schema"] == 3 and row["score"] is None and row["score_formula"] == 1


# --- CSV export ----------------------------------------------------------------------

def test_csv_header_flattening_and_joins(tmp_path):
    row = row_from_report(POSTMARK, "npm:sandglass-test-postmark@2.0.0", POLICY, "abc", HOST, IMAGE)
    out = tmp_path / "out.csv"
    batch.write_csv([row], out)
    with open(out, encoding="utf-8", newline="") as f:
        header, values = list(csv.reader(f))
    assert tuple(header) == batch.CSV_COLUMNS
    cells = dict(zip(header, values))
    assert cells["domains"] == "api.example.com;copy.example"
    assert cells["install_programs"] == "/usr/bin/cp;/usr/bin/node;/usr/bin/npm"
    assert cells["violations_by_type.network"] == "1" and cells["coverage.ran"] == "1"
    assert cells["stability"] == ""  # null -> empty
    assert cells["score"] == "3" and cells["score_formula"] == "1"  # (#209)
    assert cells["coverage.calls"] == ""  # deep only


def test_csv_escapes_formula_cells(tmp_path):
    row = row_from_report(fake_report("pypi:a@1.0"), "pypi:a@1.0", POLICY, "abc", HOST, IMAGE)
    row["dns_names"] = ["=HYPERLINK(\"x\")"]
    row["programs"] = ["@cmd", "+1", "-2", "\tx", "/bin/ok"]
    row["coverage"] = {"ran": 1, "calls": 3}
    out = tmp_path / "out.csv"
    batch.write_csv([row], out)
    with open(out, encoding="utf-8", newline="") as f:
        cells = dict(zip(*csv.reader(f)))
    assert cells["dns_names"] == "'=HYPERLINK(\"x\")"
    assert cells["programs"] == "'@cmd;'+1;'-2;'\tx;/bin/ok"  # (#259) every item, not only the first
    assert all(line.startswith('"') and line.endswith('"') for line in out.read_text().splitlines())  # all quoted
    assert batch._cell("+1") == "'+1" and batch._cell("-2") == "'-2" and batch._cell("\rx") == "'\rx"
    assert batch._cell("\nx") == "'\nx" and batch._cell("/bin/ok") == "/bin/ok"
    assert cells["coverage.calls"] == "3"


def test_export_command(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(client, "run_scan", FakeScans())
    dataset = tmp_path / "dataset.jsonl"
    batch.run_batch(rows_of("pypi:a@1.0", "pypi:b@1.0"), dataset)
    monkeypatch.setattr(sys, "argv", ["sandglass", "batch", "export", str(dataset)])
    client.main()
    assert len((tmp_path / "dataset.csv").read_text(encoding="utf-8").splitlines()) == 3
    assert "2 rows" in capsys.readouterr().out


# --- docs and the fixture check ------------------------------------------------------

def test_usage_docs_name_every_field():
    usage = (PROJECT_ROOT / "docs" / "usage.md").read_text(encoding="utf-8")
    section = usage[usage.index("## Batch scans and the dataset"):]
    for field in batch.ROW_FIELDS:
        assert f"`{field}`" in section, f"docs/usage.md doesn't explain the dataset field {field}"


def test_the_batch_fixture_is_protected():
    spec = importlib.util.spec_from_file_location("check_fixtures", PROJECT_ROOT / "scripts" / "check_fixtures.py")
    check_fixtures = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_fixtures)
    claude_md = (PROJECT_ROOT / "CLAUDE.md").read_text(encoding="utf-8")
    protected = claude_md[claude_md.index("**Merging**"):claude_md.index("After every merge")]
    assert "`EXPECTED_BATCH`" in protected
    for package in check_fixtures.EXPECTED_BATCH:
        assert package.split("@")[0] in protected
