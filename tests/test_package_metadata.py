"""Malformed package metadata (#258), script names (#240) and exact specs
(#245): INCOMPLETE with a report, never a crash. No Docker, no network."""

import io
import json
import tarfile
import zipfile

import pytest

from sandglass import batch, client, sandbox, scan, serve
from sandglass.scan import ScanError, SpecError, parse_spec
from tests.test_scan import POLICY


def npm_registry(tmp_path, package_json: bytes, name="x"):
    """A local registry with one hand-made npm tarball."""
    folder = tmp_path / "registry" / "npm"
    folder.mkdir(parents=True, exist_ok=True)
    with tarfile.open(folder / f"{name}-1.0.0.tgz", "w:gz") as tar:
        info = tarfile.TarInfo("package/package.json")
        info.size = len(package_json)
        tar.addfile(info, io.BytesIO(package_json))
    return tmp_path / "registry"


@pytest.fixture
def no_docker(monkeypatch, tmp_path):
    monkeypatch.setattr(client, "REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr(sandbox, "detect_multiarch", lambda: "x86_64-linux-gnu")


UNREADABLE = "the package's metadata can't be read ({}); not installed"


@pytest.mark.parametrize("package_json, reason", [
    (b"[]", UNREADABLE.format("AttributeError")),
    (b"[" * 200_000, UNREADABLE.format("RecursionError")),
    (b'{"name": "x", "version": "1.0.0", "bin": ["a.js"]}',
     "package.json's bin is not a string or an object; not installed"),
])
def test_a_malformed_package_json_is_incomplete_with_a_report(no_docker, tmp_path, package_json, reason):
    report = client.run_scan(parse_spec("npm:x@1.0.0"), POLICY, npm_registry(tmp_path, package_json))
    assert report["verdict"] == "INCOMPLETE" and report["incomplete_reasons"] == [reason]
    assert client.report_path(report).is_file()
    assert serve.trusted_reason(reason) == reason


def test_a_batch_writes_the_row_and_goes_on(no_docker, monkeypatch, tmp_path):
    # (#264) A batch asks Docker which image it runs with: no Docker here.
    monkeypatch.setattr(sandbox, "ensure_image", lambda: None)
    monkeypatch.setattr(sandbox, "image_identity", lambda: {"digest": "sha256:" + "a" * 64, "kind": "local"})
    npm_registry(tmp_path, b"[]", "bad")
    registry = npm_registry(tmp_path, b'{"name": "other", "version": "1.0.0"}', "x")
    dataset = tmp_path / "dataset.jsonl"
    rows = [batch.BatchRow(i, parse_spec(spec), POLICY, "quick")
            for i, spec in enumerate(["npm:bad@1.0.0", "npm:x@1.0.0"], start=1)]
    assert batch.run_batch(rows, dataset, registry) == (2, 0)
    reasons = [json.loads(line)["incomplete_reasons"][0] for line in dataset.read_text().splitlines()]
    assert reasons[0] == UNREADABLE.format("AttributeError") and "says other@1.0.0" in reasons[1]


def wheel(tmp_path, entry_points: bytes):
    path = tmp_path / "x.whl"
    with zipfile.ZipFile(path, "w") as whl:
        whl.writestr("x-1.dist-info/entry_points.txt", entry_points)
    return path


@pytest.mark.parametrize("entry_points", [
    b"no section", b"[console_scripts]\na=b\na=c\n", b"\xff\xfe"])
def test_a_bad_entry_points_file_is_a_scan_error(tmp_path, entry_points):
    with pytest.raises(ScanError, match="the package's metadata can't be read"), scan.only_scan_errors():
        scan._console_scripts(wheel(tmp_path, entry_points))


@pytest.mark.parametrize("project", [{"dependencies": 5}, {"dynamic": 5}, {"scripts": 5}])
def test_wrong_types_in_pyproject_are_a_scan_error(project):
    pyproject = {"project": {"name": "x", **project}, "build-system": {"requires": ["x"]}}
    with pytest.raises(ScanError, match="the package's metadata can't be read"), scan.only_scan_errors():
        scan.python_requirements(pyproject)
        scan.python_scripts(pyproject)


@pytest.mark.parametrize("fault, text", [
    (OSError(28, "No space left on device"), r"\(OSError: No space left on device\)"),
    (MemoryError(), r"\(MemoryError\)"),
])
def test_a_host_fault_is_a_sandbox_error_and_stops_a_batch(no_docker, tmp_path, monkeypatch, fault, text):
    # Not the package's fault: no report blames it, and a batch writes no row for it.
    def fail(*args):
        raise fault
    monkeypatch.setattr(scan, "download", fail)
    with pytest.raises(sandbox.SandboxError, match="the host failed during the download " + text):
        client.run_scan(parse_spec("npm:x@1.0.0"), POLICY)
    dataset = tmp_path / "dataset.jsonl"
    with pytest.raises(batch.BatchStopped) as stopped:
        batch.run_batch([batch.BatchRow(1, parse_spec("npm:x@1.0.0"), POLICY, "quick")], dataset)
    assert stopped.value.exit_code == 3 and not dataset.exists()


# --- script names (#240) -------------------------------------------------------------

BAD_NAMES = [".", "..", "a/b", "../x", "/x", "x y", "", "\x1b[31mred", "x\n", "@scope/a/b", "@/x", "@../x",
             "@scope/..", "@scope/x\n", "scope/x"]


@pytest.mark.parametrize("name", BAD_NAMES)
def test_an_npm_package_with_an_odd_bin_name_is_refused(tmp_path, name):
    registry = npm_registry(tmp_path, json.dumps(
        {"name": "x", "version": "1.0.0", "bin": {name: "a.js"}}).encode())
    (tmp_path / "download").mkdir()
    with pytest.raises(ScanError, match="refused bin name in package.json") as error:
        scan.download(parse_spec("npm:x@1.0.0"), tmp_path / "download", "x86_64-linux-gnu", registry)
    assert "\n" not in str(error.value) and "\x1b" not in str(error.value)


def test_a_scoped_bin_name_is_shortened_as_npm_does():
    assert scan._package_bins("x", {"bin": {"@scope/tool": "a.js", "b.c-d_e": "b.js"}}) == {
        "tool": "a.js", "b.c-d_e": "b.js"}


def test_two_bins_with_one_name_after_shortening_are_refused():
    with pytest.raises(ScanError, match="is the same command as another one"):
        scan._package_bins("x", {"bin": {"tool": "a.js", "@scope/tool": "b.js"}})


@pytest.mark.parametrize("name", ["../../../usr/bin/env", "a/b", "x y", ".."])
def test_a_wheels_script_names_must_be_plain_file_names(tmp_path, name):
    with pytest.raises(ScanError, match="refused script name in entry_points.txt") as error:
        scan._console_scripts(wheel(tmp_path, f"[console_scripts]\n{name} = x:y\n".encode()))
    assert serve.trusted_reason(str(error.value)).startswith("refused script name in entry_points.txt")
    assert scan._console_scripts(wheel(tmp_path, b"[console_scripts]\nx-y.z = x:y\n")) == ["x-y.z"]


def test_a_pyproject_script_name_with_a_trailing_newline_is_refused():
    with pytest.raises(ScanError, match="is not a plain file name"):
        scan.python_scripts({"project": {"scripts": {"x\n": "a:b"}}})


# --- exact specs (#245) --------------------------------------------------------------

@pytest.mark.parametrize("spec", [
    "pypi:x@1.0.0\n", "pypi:x\n@1.0.0", "npm:x@1.0.0\n", "npm:x\n@1.0.0", "npm:@s/x\n@1.0.0",
    f"github:a/b@{'a' * 40}\n", f"github:a/b\n@{'a' * 40}", f"github:a\n/b@{'a' * 40}",
    "pypi:x@1.\u0662", "npm:x@1.0.1\u0662",  # an Arabic digit is a digit to \d, not to a registry
])
def test_a_spec_must_be_exact_to_the_last_character(spec):
    with pytest.raises(SpecError):
        parse_spec(spec)
