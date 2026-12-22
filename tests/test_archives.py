"""Archives on the host (#133): checked member by member, never unpacked.

`sandglass scan` downloads packages on the owner's machine before anything is
sandboxed, so an archive built to escape its folder (a "../" or absolute
member, a symlink out, a device, a zip bomb) must stop the scan there:
INCOMPLETE with the reason, and nothing written outside the scan's temp folder.
No Docker, no network.
"""

import gzip
import io
import os
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

from sandglass import PROJECT_ROOT, scan
from sandglass.scan import ScanError, check_archive, parse_spec
from tests.test_scan import build_test_packages


def make_tar(path: Path, members: list[tarfile.TarInfo]) -> Path:
    with tarfile.open(path, "w:gz") as tar:
        for info in members:
            data = b"x" * info.size if info.isfile() else None
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    return path


def member(name: str, kind=tarfile.REGTYPE, linkname: str = "", size: int = 1) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type, info.linkname = kind, linkname
    info.size = size if kind == tarfile.REGTYPE else 0
    return info


def make_zip(path: Path, members: list[tuple[str, int, bytes]]) -> Path:
    """(name, unix mode with file type, content) per member."""
    with zipfile.ZipFile(path, "w") as z:
        for name, mode, data in members:
            info = zipfile.ZipInfo(name)
            info.external_attr = mode << 16
            z.writestr(info, data)
    return path


# --- check_archive: what is refused ---------------------------------------------

@pytest.mark.parametrize("bad, why", [
    (member("package/../../evil.txt"), 'a ".." component'),
    (member("/tmp/evil.txt"), "an absolute path"),
    (member("package/link", tarfile.SYMTYPE, "../../home/user/.aws/credentials"), "symlink leading outside"),
    (member("package/link", tarfile.SYMTYPE, "/etc/passwd"), "symlink leading outside"),
    (member("package/hard", tarfile.LNKTYPE, "../outside"), "hardlink leading outside"),
    (member("package/hard", tarfile.LNKTYPE, "/etc/passwd"), "hardlink leading outside"),
    (member("package/dev", tarfile.CHRTYPE), "a device or fifo"),
    (member("package/dev", tarfile.BLKTYPE), "a device or fifo"),
    (member("package/fifo", tarfile.FIFOTYPE), "a device or fifo"),
])
def test_unsafe_tar_members_are_refused(tmp_path, bad, why):
    archive = make_tar(tmp_path / "x.tgz", [member("package/package.json"), bad])
    with pytest.raises(ScanError, match="unsafe archive x.tgz") as exc:
        check_archive(archive)
    assert why in str(exc.value)


def test_links_inside_the_archive_are_fine(tmp_path):
    archive = make_tar(tmp_path / "ok.tgz", [
        member("package/a.txt"),
        member("package/lib/link", tarfile.SYMTYPE, "../a.txt"),     # stays in package/
        member("package/hard", tarfile.LNKTYPE, "package/a.txt"),    # a path inside the archive
    ])
    check_archive(archive)


@pytest.mark.parametrize("name, mode, data, why", [
    ("pkg/../../evil.py", 0o100644, b"", 'a ".." component'),
    ("/abs/evil.py", 0o100644, b"", "an absolute path"),
    ("C:/evil.py", 0o100644, b"", "an absolute path"),
    ("pkg\\..\\..\\evil.py", 0o100644, b"", 'a ".." component'),
    ("pkg/creds", 0o120777, b"../../home/user/.aws/credentials", "symlink leading outside"),
    ("pkg/fifo", 0o010644, b"", "a device, fifo or socket"),
])
def test_unsafe_zip_members_are_refused(tmp_path, name, mode, data, why):
    archive = make_zip(tmp_path / "x.whl", [("pkg/__init__.py", 0o100644, b""), (name, mode, data)])
    with pytest.raises(ScanError, match="unsafe archive x.whl") as exc:
        check_archive(archive)
    assert why in str(exc.value)


def test_too_many_files_or_bytes_are_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(scan, "MAX_ARCHIVE_FILES", 3)
    many = make_tar(tmp_path / "many.tgz", [member(f"package/{i}") for i in range(4)])
    with pytest.raises(ScanError, match="more than 3 files"):
        check_archive(many)
    monkeypatch.setattr(scan, "MAX_ARCHIVE_BYTES", 100)
    big = make_tar(tmp_path / "big.tgz", [member("package/a", size=60), member("package/b", size=60)])
    with pytest.raises(ScanError, match="uncompressed"):
        check_archive(big)
    big_zip = make_zip(tmp_path / "big.whl", [("a", 0o100644, b"0" * 101)])
    with pytest.raises(ScanError, match="uncompressed"):
        check_archive(big_zip)


def test_a_file_that_is_not_an_archive_is_refused(tmp_path):
    junk = tmp_path / "junk.tgz"
    junk.write_bytes(b"not an archive at all")
    with pytest.raises(ScanError, match="can't be read"):
        check_archive(junk)


# --- (#261) the format by file kind ---------------------------------------------------

def test_the_file_kind_decides_how_it_is_read(tmp_path):
    # A .whl must be a zip, everything else a tar, whatever the content is.
    a_zip = make_zip(tmp_path / "x.whl", [("a", 0o100644, b"x")])
    check_archive(a_zip)
    a_tar = make_tar(tmp_path / "x.tgz", [member("package/a")])
    check_archive(a_tar)
    with pytest.raises(ScanError, match="unsafe archive a.whl: can't be read"):
        check_archive(a_tar.rename(tmp_path / "a.whl"))
    for name in ("b.tgz", "source.tar", "0f3c"):  # the npm cache's files have no suffix
        (tmp_path / name).write_bytes(a_zip.read_bytes())
        with pytest.raises(ScanError, match=f"unsafe archive {name}: "):
            check_archive(tmp_path / name)


def zip_bytes(comment: bytes = b"") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("hello.txt", "hi")
        z.comment = comment
    return buffer.getvalue()


def plain_tar(path: Path, files: list[tuple[str, bytes]]) -> Path:
    with tarfile.open(path, "w") as tar:
        for name, content in files:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return path


@pytest.mark.parametrize("after, refused", [
    (b"", True),                          # the zip is the last file
    (b"x" * 50_000, True),                # not the last, but near enough to the end
    (b"x" * 70_000, False),               # far from the end: an ordinary file in the tar
])
def test_a_tar_that_ends_like_a_zip_is_refused(tmp_path, after, refused):
    files = [("src/a", b"x"), ("src/b.zip", zip_bytes())] + ([("src/z", after)] if after else [])
    tar = plain_tar(tmp_path / "source.tar", files)
    if refused:
        with pytest.raises(ScanError, match="source.tar: it can also be read as a zip file.*not installed"):
            check_archive(tar)
    else:
        check_archive(tar)


def test_the_zip_search_covers_the_longest_comment(tmp_path):
    # The end record is 65,557 bytes before the end of the file: the furthest it can be.
    path = tmp_path / "source.tar"
    path.write_bytes(bytes(1000) + zip_bytes(comment=b"c" * 65_535))
    with pytest.raises(ScanError, match="also be read as a zip"):
        check_archive(path)


# --- (#261) tars built by hand: what no archive program would write -------------------------

def header(name: str, kind: bytes = b"0", size: int = 0, linkname: str = "", prefix: str = "",
           magic: bytes = b"ustar\x0000") -> bytes:
    """One 512-byte tar header with a right checksum."""
    fields = {0: name, 100: "0000644", 108: "0000000", 116: "0000000", 124: f"{size:011o}",
              136: "00000000000", 157: linkname, 345: prefix}
    block = bytearray(512)
    for start, text in fields.items():
        block[start:start + len(text)] = text.encode()
    block[156:157], block[257:265] = kind, magic
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\0 " % sum(block)
    return bytes(block)


def content(data: bytes) -> bytes:
    return data + bytes(-len(data) % 512)


def pax(kind: bytes = b"x", **records: str) -> bytes:
    """A PAX header with its records ("<length> <key>=<value>")."""
    lines = []
    for key, value in records.items():
        text = f" {key.replace('__', '.')}={value}\n".encode()
        length = len(text)
        while len(str(length)) + len(text) != length:
            length = len(str(length)) + len(text)
        lines.append(str(length).encode() + text)
    data = b"".join(lines)
    return header("pax", kind, len(data)) + content(data)


def gnu_long(kind: bytes, name: str) -> bytes:
    return header("././@LongLink", kind, len(name) + 1) + content(name.encode() + b"\0")


FIRST = header("package/package.json", size=2) + content(b"{}")
END = bytes(1024)


def refused(tmp_path, data: bytes, why: str, packed: bool = True) -> None:
    path = tmp_path / "x.tgz"
    path.write_bytes(gzip.compress(data) if packed else data)
    with pytest.raises(ScanError) as error:
        check_archive(path)
    assert str(error.value).startswith("unsafe archive x.tgz: ") and why in str(error.value), str(error.value)


@pytest.mark.parametrize("data", [
    FIRST + END,
    FIRST + header("package/dir/", b"5") + header("package/dir/a", size=3) + content(b"abc") + END,
    FIRST + pax(path="package/" + "n" * 200) + header("n", size=1) + content(b"x") + END,
    FIRST + gnu_long(b"L", "package/" + "n" * 200) + header("n") + END,
    pax(b"g", comment="a" * 40) + FIRST + END,                                  # as `git archive` writes
    pax(b"g", comment="a") + pax(path="package/" + "n" * 200, mtime="1.5") + header("n") + FIRST + END,
    FIRST + gnu_long(b"K", "t" * 200) + gnu_long(b"L", "package/" + "n" * 200) + header("n", b"2", linkname="t") + END,
    # git's own way to store a long name: split over the prefix and name fields, here of a link.
    FIRST + header("l", b"2", linkname="../../a", prefix="package/x/y") + END,
    FIRST + bytes(10_240),                                                      # more padding
    FIRST,                                                                      # none at all
], ids=["plain", "folder", "pax name", "gnu name", "global comment",
        "global and own", "gnu link", "prefix", "padding", "no end"])
@pytest.mark.parametrize("packed", [True, False])
def test_ordinary_tars_pass(tmp_path, data, packed):
    path = tmp_path / "x.tgz"
    path.write_bytes(gzip.compress(data) if packed else data)
    check_archive(path)


UP = "package/../../x"
EXTRA = "described by extra headers that programs read differently"


def raw_extra(kind: bytes, data: bytes, size: int | None = None) -> bytes:
    """An extra header with exactly this data, whatever size it says."""
    return header("extra", kind, len(data) if size is None else size) + content(data)


def record(text: str) -> bytes:
    """One PAX record of this "key=value", with its right length."""
    return pax(**dict([text.split("=", 1)]))[512:].rstrip(b"\0")


@pytest.mark.parametrize("data, why", [
    # Anything but padding after the last member.
    (FIRST + bytes(512) + header("package/b") + END, "data after its last member"),
    (FIRST + END + b"x", "data after its last member"),
    (FIRST + b"no header".ljust(512, b"\0") + END, "data after its last member"),
    # A member whose fields don't fit its type.
    (FIRST + header("package/l", b"2", 5, "a") + content(b"hello") + END, "a link with content"),
    (FIRST + header("package/l", b"1", 5, "package/a") + content(b"hello") + END, "a link with content"),
    (FIRST + pax(size="5") + header("package/l", b"2", 0, "a") + content(b"hello") + END, "a link with content"),
    (FIRST + header("package/d/", b"0", 5) + content(b"hello") + END, 'whose name ends in "/"'),
    (FIRST + pax(path="package/d/") + header("d", b"0", 5) + content(b"hello") + END, 'whose name ends in "/"'),
    (FIRST + header("package/a", b"0", 5, "b") + content(b"hello") + END, "with a link target"),
    (FIRST + pax(linkpath="b") + header("package/a") + END, "with a link target"),
    (FIRST + pax(size="-512") + header("package/a") + END, "x.tgz: "),
    # Unusual member types.
    (FIRST + header("package/a", b"S", 0) + END, "neither a file, a folder nor a link"),
    (FIRST + header("package/a", b"N", 5) + content(b"hello") + END, "neither a file, a folder nor a link"),
    (FIRST + header("package/a", b"7") + END, "neither a file, a folder nor a link"),
    (FIRST + pax(GNU__sparse__name="package/a", path=UP) + header("package/a") + END, "x.tgz: "),
    (FIRST + pax(GNU__sparse__major="1") + header("package/a") + END, "a sparse file"),
    # Every name a member has counts, whichever one a program picks.
    (FIRST + header("x", prefix="package/../..") + END, 'a path with a ".." component'),
    (FIRST + header(UP, prefix="package", magic=b"ustar  \0") + END, 'a path with a ".." component'),
    (FIRST + header("/abs", prefix="package", magic=bytes(8)) + END, "an absolute path"),
    (FIRST + gnu_long(b"L", "package/a") + pax(path=UP) + header("package/a") + END, EXTRA),
    (FIRST + pax(path="package/a") + gnu_long(b"L", UP) + header("package/a") + END, EXTRA),
    (FIRST + gnu_long(b"L", "package/a") + gnu_long(b"L", UP) + header("package/a") + END, EXTRA),
    (FIRST + pax(path="package/a") + pax(path=UP) + header("package/a") + END, EXTRA),
    (FIRST + pax(path="package/a") + pax(b"X", path=UP) + header("package/a") + END, EXTRA),
    # Extra headers hold only whole records.
    (FIRST + pax(comment="a\n" + record("path=package/b").decode()[:-1]) + header("package/a") + END, EXTRA),
    (FIRST + raw_extra(b"x", record("comment=a") + b"\0" + record("path=package/b")) + header("package/a") + END, EXTRA),
    (FIRST + pax(path="package/a\0b") + header("package/a") + END, EXTRA),
    (FIRST + raw_extra(b"x", record("comment=a") + b"12 path") + header("package/a") + END, ""),
    (FIRST + raw_extra(b"x", b"9 comment\n") + header("package/a") + END, ""),
    (FIRST + raw_extra(b"x", record("comment=a") + b"0" + record("comment=b")) + header("package/a") + END, ""),
    (FIRST + raw_extra(b"L", b"package/a" + b"b" * 20, size=9) + header("package/a") + END, EXTRA),
    (FIRST + raw_extra(b"L", b"package/a\0\nb\0") + header("package/a") + END, EXTRA),
    (FIRST + raw_extra(b"L", b"") + header("package/a") + END, EXTRA),
    (FIRST + raw_extra(b"K", b"\0") + header("package/l", b"2", linkname="a") + END, EXTRA),
    (FIRST + raw_extra(b"K", b"a\0b") + header("package/l", b"2", linkname="a") + END, EXTRA),
    # Every member has a name.
    (FIRST + pax(path="") + header("package/d/", size=5) + content(b"hello") + END, "a member without a name"),
    (FIRST + pax(path="/") + header("package/a") + END, "a member without a name"),
    # A PAX size is plain digits.
    (FIRST + pax(size="1_0") + header("package/a") + content(b"x" * 10) + END, EXTRA),
    (FIRST + pax(size="+5") + header("package/a") + content(b"hello") + END, EXTRA),
    # Extra headers in an order that no program writes.
    (FIRST + pax(size="5") + pax(b"g", comment="a") + header("package/a") + content(b"hello") + END, EXTRA),
    (FIRST + pax(b"g", comment="a") + pax(b"g", comment="b") + header("package/a") + END, EXTRA),
    (FIRST + pax(comment="a") + gnu_long(b"L", "package/a") + header("package/a") + END, EXTRA),
    (FIRST + pax(b"X", comment="a") + header("package/a") + END, EXTRA),
    (FIRST + pax(b"g", path="package/a") + header(UP) + END, "a global header gives one name or size"),
    (FIRST + pax(b"g", size="0") + header("package/a") + END, "a global header gives one name or size"),
    (FIRST + pax(linkpath="a") + header("package/l", b"2", 0, "/etc/passwd") + pax(linkpath="/etc/passwd")
     + header("package/m", b"2", 0, "a") + END, "a symlink leading outside the archive (/etc/passwd)"),
], ids=lambda value: value if isinstance(value, str) else "tar")  # not the bytes
def test_tars_that_programs_read_differently_are_refused(tmp_path, data, why):
    refused(tmp_path, data, why)
    refused(tmp_path, data, why, packed=False)


def test_other_compressions_and_data_after_the_gzip_are_refused(tmp_path):
    import bz2
    refused(tmp_path, bz2.compress(FIRST + END), "", packed=False)
    refused(tmp_path, gzip.compress(FIRST + END) + b"more", "can't be read", packed=False)


# --- (#261) small files with big headers: refused with little memory ------------------------

TINY = {f"k{i}": "" for i in range(80_000)}
BIG_SHAPES = {
    # One large text value in every member's own header.
    "a value per member": lambda: b"".join(pax(comment="v" * 900_000) + header(f"package/{i}") for i in range(100)),
    # Global records, which count for every member after them.
    "global records": lambda: pax(b"g", **dict(list(TINY.items())[:40_000])) + b"".join(
        header(f"package/{i}") for i in range(2_000)),
    # Many tiny records per member.
    "tiny records": lambda: b"".join([pax(**TINY) + header("package/a")] * 40),
    "one header over the limit": lambda: header("pax", b"x", 400 * 1024 * 1024) + bytes(1024),
    "headers in a row": lambda: pax(comment="x") * 3_000 + header("package/a"),
}


@pytest.mark.parametrize("shape", BIG_SHAPES)
def test_big_headers_are_refused_with_little_memory(tmp_path, shape):
    path = tmp_path / "x.tgz"
    path.write_bytes(gzip.compress(BIG_SHAPES[shape]() + END))
    assert path.stat().st_size < 10 * 1024 * 1024
    done = subprocess.run([sys.executable, "-c", PEAK_SCRIPT, str(path)], cwd=PROJECT_ROOT, capture_output=True,
                          text=True, timeout=60, check=True)
    reason, peak_kb = done.stdout.splitlines()
    assert reason in ("unsafe archive x.tgz: its headers are too big; not installed",
                      "unsafe archive x.tgz: can't be read (maximum recursion depth exceeded)")
    assert int(peak_kb) < 300 * 1024


# check_archive in a process of its own, then that process's peak memory.
# (Linux: from /proc, since getrusage also counts the process that started it.)
PEAK_SCRIPT = """
import re, resource, sys
from pathlib import Path
from sandglass.scan import ScanError, check_archive
try:
    check_archive(Path(sys.argv[1]))
    print("accepted")
except ScanError as exc:
    print(exc)
if sys.platform == "linux":
    print(re.search(r"VmHWM:\\s*(\\d+) kB", Path("/proc/self/status").read_text())[1])
else:
    print(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024)  # macOS counts in bytes
"""


def test_every_byte_of_a_tar_counts(tmp_path, monkeypatch):
    # The headers, the padding and what follows the last member too, plain and packed.
    monkeypatch.setattr(scan, "MAX_ARCHIVE_BYTES", 8 * 1024)
    refused(tmp_path, FIRST + bytes(8 * 1024), "MB uncompressed")
    refused(tmp_path, FIRST * 9 + END, "MB uncompressed", packed=False)
    path = tmp_path / "ok.tgz"
    path.write_bytes(gzip.compress(FIRST + bytes(7 * 1024)))
    check_archive(path)


def test_twenty_thousand_ordinary_files_pass(tmp_path):
    # With a long name each, so every one has a PAX header: far from the limits.
    path = tmp_path / "x.tgz"
    path.write_bytes(gzip.compress(b"".join(pax(path=f"package/{'n' * 120}/{i}") + header("n")
                                            for i in range(scan.MAX_ARCHIVE_FILES)) + END, compresslevel=1))
    check_archive(path)


def test_package_json_must_be_a_plain_file_of_reasonable_size(tmp_path, monkeypatch):
    link = make_tar(tmp_path / "link.tgz", [member("package/x"),
                                            member("package/package.json", tarfile.SYMTYPE, "x")])
    with pytest.raises(ScanError, match="not a plain file"):
        scan._package_json_from_tarball(link)
    monkeypatch.setattr(scan, "MAX_METADATA_BYTES", 10)
    big = make_tar(tmp_path / "big.tgz", [member("package/package.json", size=11)])
    with pytest.raises(ScanError, match="bigger than"):
        scan._package_json_from_tarball(big)


# --- the hostile test packages, scanned from the local registry ------------------

@pytest.fixture(scope="module")
def registry():
    build_test_packages.build_all()
    return build_test_packages.DIST


@pytest.mark.parametrize("package, why", [
    ("npm:sandglass-test-traversal@1.0.0", "member '../../sandglass-escaped-traversal.txt' is a path with a \"..\" component"),
    ("pypi:sandglass-test-symlink@1.0.0", "is a symlink leading outside the archive"),
    ("pypi:sandglass-test-bomb@1.0.0", "more than 500 MB uncompressed"),
])
def test_hostile_packages_stop_on_the_host_and_write_nothing_outside(registry, tmp_path, package, why):
    # The scan's temp folder is tmp_path/"scan"; anything else under tmp_path
    # (or the targets the archives aim at) appearing means something escaped.
    folder = tmp_path / "scan"
    folder.mkdir()
    before = set(tmp_path.rglob("*"))
    with pytest.raises(ScanError, match="unsafe archive") as exc:
        scan.download(parse_spec(package), folder, "x86_64-linux-gnu", registry)
    assert why in str(exc.value) and str(exc.value).endswith("not installed")
    outside = {p for p in tmp_path.rglob("*") if not p.is_relative_to(folder)} - before
    assert outside == set()
    for target in build_test_packages.HOSTILE_ESCAPE_TARGETS:
        assert not (folder / "project" / target).exists() and not Path(target).exists()
    # Inside the temp folder: only the downloaded archive (and npm's project
    # files), never an unpacked member.
    assert not any(p.name in ("notes.txt", "zeros.bin", "server.js") for p in folder.rglob("*"))


def test_the_scan_report_is_incomplete_with_the_reason(registry, monkeypatch):
    from sandglass import client
    monkeypatch.setattr(client.sandbox, "detect_multiarch", lambda: "x86_64-linux-gnu")
    calls = []
    monkeypatch.setattr(client.sandbox, "create_volume", lambda name: calls.append(name))
    report = client.run_scan(parse_spec("pypi:sandglass-test-symlink@1.0.0"),
                             build_test_packages.PROJECT_ROOT / "policies" / "templates" / "read_only_folder.v1.yaml",
                             registry)
    assert report["verdict"] == "INCOMPLETE" and calls == []  # never installed
    assert "unsafe archive" in " ".join(report["incomplete_reasons"])


# --- npm on the host never runs install scripts ---------------------------------

def test_npm_download_command_ignores_scripts():
    command = scan.npm_download_command(parse_spec("npm:pkg@1.0.0"))
    assert "--ignore-scripts" in command and command[-1] == "pkg@1.0.0"


def test_npm_without_ignore_scripts_fails_closed(monkeypatch, tmp_path):
    ran = []
    monkeypatch.setattr(scan.subprocess, "run", lambda *a, **k: ran.append(a))
    # A future edit that drops the flag: refused before Docker (and npm) starts.
    monkeypatch.setattr(scan, "npm_download_command",
                        lambda spec: ["npm", "install", f"{spec.name}@{spec.version}"])
    with pytest.raises(ScanError, match="without --ignore-scripts"):
        scan.download(parse_spec("npm:pkg@1.0.0"), tmp_path, "x86_64-linux-gnu", None)
    assert ran == []


def test_npm_on_the_host_also_gets_ignore_scripts_in_its_environment(monkeypatch):
    seen = {}

    class Done:
        returncode, stdout, stderr = 0, "", ""

    monkeypatch.setattr(scan.subprocess, "run", lambda command, **k: seen.update(k) or Done())
    scan._run_host(["/usr/bin/npm", "install", "--ignore-scripts", "x@1.0.0"], "npm")
    assert seen["env"]["npm_config_ignore_scripts"] == "true"


def test_a_lockfile_dependency_on_a_local_path_stops_the_scan(tmp_path):
    (tmp_path / "project").mkdir()
    lock = {"packages": {"": {}, "node_modules/pkg": {"version": "1.0.0", "integrity": "sha512-AA=="},
                         "node_modules/evil": {"resolved": "file:../../home/me", "link": True}}}
    (tmp_path / "project" / "package-lock.json").write_text(__import__("json").dumps(lock))
    with pytest.raises(ScanError, match="points at a local path"):
        scan._cache_tarballs(parse_spec("npm:pkg@1.0.0"), tmp_path, "x86_64-linux-gnu")


def test_every_downloaded_wheel_is_checked(registry, tmp_path, monkeypatch):
    checked = []
    monkeypatch.setattr(scan, "check_archive", lambda path: checked.append(Path(path).name))
    scan.download(parse_spec("pypi:sandglass-test-notes@1.0.0"), tmp_path, "x86_64-linux-gnu", registry)
    assert checked == ["sandglass_test_notes-1.0.0-py3-none-any.whl"]
    assert os.path.exists(tmp_path / checked[0])
