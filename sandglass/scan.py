"""`sandglass scan <pypi|npm>:<package>@<exact-version>`: get a package ready to run (#19).

Also `sandglass scan github:<owner>/<repo>@<40-hex commit>` (#190: Python
repositories; #215: npm repositories), see "Git repositories" below.

The steps, in order (client.run_scan runs them and writes the report):

  1. parse_spec   "pypi:name@1.2.3" -> PackageSpec. Exact versions only:
                  "latest", ranges ("^1.2", ">=1", "1.*") are refused, so a
                  report always names exactly what was scanned.
  2. download     into a temporary folder on the host, running no package code:
                    pypi  pip download ON THE HOST, wheels only
                          (--only-binary=:all:), for the container's platform
                          (Linux, CPython 3.12, its CPU). Building an sdist
                          would run its setup.py on the host.
                    npm   (#138) npm install --ignore-scripts in a separate,
                          throwaway DOWNLOAD container, never on the host. npm
                          unpacks into that container's /tmp; only its cache
                          (the tarballs), package.json and the lockfile reach
                          the host folder.
                    github (#190) git fetch of the exact commit in a separate,
                          throwaway CLONE container, never on the host; only a
                          `git archive` tar of that commit reaches the host
                          folder. The build runs later, in the install sandbox.
                          (#215) pyproject.toml at the root: a Python repo;
                          else package.json: an npm repo, its dependencies
                          through the npm download container.
                  With --registry-dir, our own test packages come from a local
                  folder instead of PyPI/npm (no network at all).
  2a. archives    (#133) every downloaded file is checked member by member
                  (headers only, never unpacked): absolute or ".." paths,
                  links out, devices, or too big -> the scan stops
                  (check_archive).
  2b. hash        (#21) the package's own file is hashed and compared with the
                  value the registry publishes (PyPI sha256, npm dist.integrity);
                  a mismatch stops the scan before the install
  3. install      INSIDE the sandbox (sandbox.scan_install_command): offline, no
                  network, into a fresh Docker volume at /package, the only
                  writable folder besides /tmp. Traced with strace (#16):
                  compare.compare_install judges it as the "install" phase.
  4. entry point  which program starts the server: a console script (pypi) or
                  a "bin" of package.json (npm). --entry picks one if there
                  are several. Read from the downloaded files on the host
                  (zip / tar), never by running anything.

Every failure is a ScanError with a plain reason; the scan is then INCOMPLETE.
"""

import base64
import configparser
import contextlib
import gzip
import hashlib
import json
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tomllib
import urllib.parse
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from sandglass import sandbox

ECOSYSTEMS = ("pypi", "npm", "github")

# These patterns are used with fullmatch (#245): "$" alone would also match
# before a final newline. re.ASCII: \d is 0-9 only, not every script's digits.
# PyPI project names (PEP 508): letters, digits, ".", "_", "-"; starts and
# ends with a letter or digit.
PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
# An exact PEP 440 version as published on PyPI: optional epoch, release
# numbers, optional pre-release (a/b/rc), post- and dev-release. No local
# versions ("+..."), no wildcards, no operators.
PYPI_VERSION_RE = re.compile(r"^(\d+!)?\d+(\.\d+)*((a|b|rc)\d+)?(\.post\d+)?(\.dev\d+)?$", re.ASCII)
# npm package names: lowercase, optionally "@scope/name", at most 214 characters.
NPM_NAME_RE = re.compile(r"^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$")
# An exact semver version: MAJOR.MINOR.PATCH, optional -prerelease and +build.
NPM_VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
                            r"(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$", re.ASCII)
# (#190) A GitHub owner (user or organisation) and a repository name, as
# GitHub allows them, and a full commit hash: exactly 40 lowercase hex
# characters. A branch, tag or short hash could point at other code tomorrow.
GITHUB_OWNER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")
GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")

# The image is Debian 13 (glibc 2.41): Linux wheels for any manylinux up to
# that work. pip doesn't expand a manylinux tag to older ones by itself, so
# every one is listed (the legacy names cover 2.5, 2.12 and 2.17).
IMAGE_GLIBC_MINOR = 41
PYTHON_VERSION = "3.12"  # the image's Python (Dockerfile: python:3.12-slim-trixie)

HOST_TIMEOUT_SECONDS = 600     # downloading on the host
INSTALL_TIMEOUT_SECONDS = 600  # installing inside the sandbox
INSTALL_LOG_CHARS = 2000       # how much of the installer's output a failure reason keeps


class SpecError(ValueError):
    """The package spec is malformed (a usage error)."""


class ScanError(RuntimeError):
    """A step of the scan failed; the scan is INCOMPLETE with this reason."""


@dataclass(frozen=True)
class PackageSpec:
    ecosystem: str  # "pypi", "npm" or "github"
    name: str       # for github: "owner/repo"
    version: str    # for github: the 40-hex commit

    def __str__(self) -> str:
        return f"{self.ecosystem}:{self.name}@{self.version}"

    @property
    def slug(self) -> str:
        """A file-name-safe label for reports: pypi_name_1.2.3, npm_scope-name_1.0.0,
        github_owner-repo_<commit>."""
        return f"{self.ecosystem}_{self.name.lstrip('@').replace('/', '-')}_{self.version}"


@dataclass
class Prepared:
    """What the download step produced, in a temporary folder on the host."""
    spec: PackageSpec
    folder: Path                                       # mounted at /download in the install
    files: list[Path] = field(default_factory=list)    # the package files that were downloaded
    entries: dict[str, str] = field(default_factory=dict)  # entry name -> path inside the container
    artifact: Path | None = None   # the package's own file (wheel / tarball): its hash is checked (#21)
    labels: dict[Path, str] = field(default_factory=dict)  # name to show for a file (npm cache names are hashes)
    # (#282) optional npm dependencies for another platform: in the lockfile, but npm didn't download them
    not_downloaded: list[str] = field(default_factory=list)
    commit: str | None = None  # (#190) github: the commit the clone container fetched (commit.txt)
    repo_type: str | None = None       # (#215) github: "python" or "npm"
    repo_type_text: str | None = None  # (#215) github: the repository type, as the report says it


def parse_spec(text: str) -> PackageSpec:
    """'<pypi|npm>:<name>@<exact-version>' or 'github:<owner>/<repo>@<40-hex commit>'
    -> PackageSpec, or SpecError saying why not."""
    ecosystem, colon, rest = text.partition(":")
    if not colon or ecosystem not in ECOSYSTEMS:
        raise SpecError(f"{text!r}: expected <pypi|npm>:<package>@<exact-version>, "
                        f"e.g. pypi:mcp-server-fetch@2025.4.7, or github:<owner>/<repo>@<40-hex commit>")
    if ecosystem == "github":
        return _parse_github(text, rest)
    name, at, version = rest.rpartition("@")  # rpartition: "@scope/name@1.0.0"
    if not at or not name or not version:
        raise SpecError(f"{text!r}: missing @<exact-version> (e.g. {ecosystem}:{rest or 'name'}@1.2.3)")
    if version == "latest":
        raise SpecError(f"{text!r}: 'latest' is not allowed; give the exact version to scan")
    if ecosystem == "pypi":
        if not PYPI_NAME_RE.fullmatch(name):
            raise SpecError(f"{text!r}: {name!r} is not a valid PyPI project name")
        if not PYPI_VERSION_RE.fullmatch(version):
            raise SpecError(f"{text!r}: {version!r} is not an exact version "
                            "(ranges, wildcards and local versions are not allowed)")
    else:
        if not NPM_NAME_RE.fullmatch(name) or len(name) > 214:
            raise SpecError(f"{text!r}: {name!r} is not a valid npm package name")
        if not NPM_VERSION_RE.fullmatch(version):
            raise SpecError(f"{text!r}: {version!r} is not an exact version "
                            "(ranges like ^1.2.3, ~1.2, 1.x or >=1 are not allowed)")
    return PackageSpec(ecosystem, name, version)


def _parse_github(text: str, rest: str) -> PackageSpec:
    """(#190) 'owner/repo@<40-hex commit>' -> PackageSpec("github", "owner/repo", commit)."""
    name, at, commit = rest.partition("@")
    if not at or not name or not commit:
        raise SpecError(f"{text!r}: missing @<commit> (the full 40-character commit hash)")
    parts = name.split("/")
    if (len(parts) != 2 or not GITHUB_OWNER_RE.fullmatch(parts[0])
            or not GITHUB_REPO_RE.fullmatch(parts[1]) or parts[1] in (".", "..")):
        raise SpecError(f"{text!r}: {name!r} is not a GitHub <owner>/<repo>")
    if not COMMIT_RE.fullmatch(commit):
        raise SpecError(f"{text!r}: {commit!r} is not a full commit hash (40 lowercase hex "
                        "characters); a branch, tag or short hash is not allowed")
    return PackageSpec("github", name, commit)


# ---------------------------------------------------------------------------
# Step 2: download on the host
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def only_scan_errors():
    """(#258) Around the whole download step: a broken or hostile package's
    metadata can fail in more ways than the code below names (a list where an
    object belongs, nesting too deep, a bad entry_points.txt). All of them
    are a ScanError, so the scan is INCOMPLETE with a report and a batch goes
    on. A fault of this machine (a full disk, no memory) is not the
    package's: a SandboxError, so a batch stops and scans it again later."""
    try:
        yield
    except (ScanError, sandbox.SandboxError):
        raise
    except (OSError, MemoryError) as exc:
        why = f": {exc.strerror}" if getattr(exc, "strerror", None) else ""
        raise sandbox.SandboxError(f"the host failed during the download ({type(exc).__name__}{why})") from exc
    except Exception as exc:
        raise ScanError(f"the package's metadata can't be read ({type(exc).__name__}); not installed") from exc


def download(spec: PackageSpec, folder: Path, multiarch: str,
             registry_dir: Path | None = None) -> Prepared:
    """Download the package and its dependencies into `folder` (on the host)."""
    if spec.ecosystem == "pypi":
        return _download_pypi(spec, folder, multiarch, registry_dir)
    if spec.ecosystem == "github":
        return _download_github(spec, folder, multiarch, registry_dir)
    return _download_npm(spec, folder, multiarch, registry_dir)


def _run_host(command: list[str], what: str, cwd: Path | None = None) -> None:
    """Run a download command on the host; ScanError with its output if it fails.

    npm must never run a package's install scripts on the host (#133): an npm
    command without --ignore-scripts is refused before it starts (fail closed),
    and npm_config_ignore_scripts is set as well.
    """
    env = None
    if Path(command[0]).name.startswith("npm"):
        if "--ignore-scripts" not in command:
            raise ScanError(f"{what}: refusing to run npm on the host without --ignore-scripts")
        env = {**os.environ, "npm_config_ignore_scripts": "true"}
    try:
        out = subprocess.run(command, cwd=cwd, capture_output=True, text=True,
                             timeout=HOST_TIMEOUT_SECONDS, env=env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScanError(f"{what} failed: {exc}") from None
    if out.returncode != 0:
        log = (out.stdout + out.stderr).strip()[-INSTALL_LOG_CHARS:]
        raise ScanError(f"{what} failed (exit {out.returncode}): {log}")


# ---------------------------------------------------------------------------
# Step 2a: every downloaded archive is checked on the host, never unpacked (#133)
# ---------------------------------------------------------------------------

# Limits for one archive, uncompressed. A real MCP server package and each of
# its dependencies is far below them; a bigger archive (or a "zip bomb" that
# claims to be) is refused rather than handed to pip or npm.
MAX_ARCHIVE_BYTES = 500 * 1024 * 1024
MAX_ARCHIVE_FILES = 20_000
# The most of one file (entry_points.txt, package.json) Sandglass reads out of an archive.
MAX_METADATA_BYTES = 1024 * 1024


def _unsafe_name(name: str) -> str | None:
    """Why a member's path is unsafe to unpack, or None. Absolute paths and any
    ".." component would land outside the folder it is unpacked into."""
    parts = name.replace("\\", "/").split("/")  # a "\\" is a separator on Windows
    if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name):
        return "an absolute path"
    if ".." in parts:
        return 'a path with a ".." component'
    return None


def _link_escapes(member_name: str, target: str, relative_to_member: bool) -> bool:
    """Does a link member lead outside the archive's folder?

    A symlink's target is relative to the folder of the link itself; a tar
    hardlink's target is a path inside the archive (relative to its root).
    """
    if target.startswith("/") or not target:
        return True
    base = posixpath.dirname(member_name) if relative_to_member else ""
    resolved = posixpath.normpath(posixpath.join(base, target))
    return resolved == ".." or resolved.startswith("../")


# (#261) What the member headers of one tar may take: long names, PAX records
# and global records are read into memory (and copied to every member they
# apply to), before any file of the archive is counted. 20,000 ordinary files
# need about 10 to 40 MB of headers.
MAX_MEMBER_HEADER_BYTES = 1024 * 1024
MAX_HEADER_BYTES = 50 * 1024 * 1024
MAX_HEADER_RECORDS = 1_000_000
# (#261) A zip file is found by its end record, which pip looks for in the
# last 65,557 bytes of any file: the record (22 bytes) and a comment (up to
# 65,535). Searched for directly: Python's own zipfile.is_zipfile differs
# between versions, and the host's isn't the image's.
ZIP_END_RECORD = b"PK\x05\x06"
ZIP_END_BYTES = 65_535 + 22
CHUNK_BYTES = 1024 * 1024


def check_archive(path: Path) -> None:
    """Refuse an archive that would be unsafe to unpack; ScanError (INCOMPLETE) says why.

    What the file must be decides how it is read (#261), never its content: a
    .whl is a zip; anything else (source.tar, an npm .tgz, the npm cache's
    content files) is a tar, plain or gzip. A tar that can also be read as a
    zip is refused.

    Only the member HEADERS are read (names, types, sizes); nothing is ever
    written to disk. A member is refused if it is absolute or has a ".."
    component, is a symlink or hardlink leading outside the archive, or is a
    device or fifo; the whole archive is refused past MAX_ARCHIVE_FILES members
    or MAX_ARCHIVE_BYTES uncompressed. Tars have more rules: see _check_tar.
    """
    try:
        if path.suffix == ".whl":
            _check_zip(path)
        else:
            _check_not_a_zip(path)
            _check_tar(path)
    except (OSError, EOFError, tarfile.TarError, zipfile.BadZipFile, zlib.error, ValueError,
            RecursionError) as exc:  # RecursionError: too many headers in a row
        raise ScanError(f"unsafe archive {path.name}: can't be read ({exc})") from None


def _check_not_a_zip(path: Path) -> None:
    """(#261) A tar that ends like a zip file is refused: one program would
    install the tar's files, another the zip's. This also refuses an honest
    tar with a zip-format file (.zip, .docx, .jar, ...) near its end."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        f.seek(max(0, f.tell() - ZIP_END_BYTES))
        if ZIP_END_RECORD in f.read():
            raise ScanError(f"unsafe archive {path.name}: it can also be read as a zip file, and tools "
                            "could install different contents; not installed")


def _refuse(path: Path, member: str, why: str) -> ScanError:
    return ScanError(f"unsafe archive {path.name}: member {member!r} is {why}; not installed")


def _check_zip(path: Path) -> None:
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        if len(members) > MAX_ARCHIVE_FILES:
            raise ScanError(f"unsafe archive {path.name}: {len(members)} files, more than "
                            f"{MAX_ARCHIVE_FILES}; not installed")
        total = 0
        for info in members:
            why = _unsafe_name(info.filename)
            if why:
                raise _refuse(path, info.filename, why)
            # Unix file type, kept in the top 16 bits of external_attr.
            kind = (info.external_attr >> 16) & 0o170000
            if kind == 0o120000:  # a symlink: its target is the member's content
                if info.file_size > 4096:
                    raise _refuse(path, info.filename, "a symlink with an oversized target")
                with archive.open(info) as data:  # read at most 4097 bytes, whatever it claims
                    target = data.read(4097).decode("utf-8", "replace")
                if _link_escapes(info.filename, target, relative_to_member=True):
                    raise _refuse(path, info.filename, f"a symlink leading outside the archive ({target})")
            elif kind not in (0, 0o100000, 0o040000):  # not a plain file or folder
                raise _refuse(path, info.filename, "a device, fifo or socket")
            # file_size is the size the header claims once unpacked.
            total += info.file_size
            if total > MAX_ARCHIVE_BYTES:
                raise ScanError(f"unsafe archive {path.name}: more than {MAX_ARCHIVE_BYTES // 2**20} MB "
                                "uncompressed; not installed")


class _TarReader:
    """(#261) The file tarfile reads a tar through: forward only, with limits.

    tarfile reads headers with read() and skips a member's content with
    seek(), so what goes through read() is header data. Every byte counts
    towards MAX_ARCHIVE_BYTES, the skipped ones too. Only the headers of the
    current member are kept (`blocks`, for _own_headers).
    """

    def __init__(self, raw, name: str):
        self.raw, self.name = raw, name  # `raw`: the uncompressed bytes
        self.position = 0
        self.member_headers = self.all_headers = 0  # bytes
        self.blocks: list[bytes] = []

    def next_member(self) -> None:
        """The headers read from here on belong to the next member."""
        self.member_headers, self.blocks = 0, []

    def tell(self) -> int:
        return self.position

    def _next(self, size: int) -> bytes:
        data = self.raw.read(size)
        self.position += len(data)
        if self.position > MAX_ARCHIVE_BYTES:
            raise ScanError(f"unsafe archive {self.name}: more than {MAX_ARCHIVE_BYTES // 2**20} MB "
                            "uncompressed; not installed")
        return data

    def read(self, size: int) -> bytes:
        if size < 0:
            raise ValueError("a negative size")
        self.member_headers += size
        self.all_headers += size
        # Refused before anything is read: the size is the archive's own claim.
        if self.member_headers > MAX_MEMBER_HEADER_BYTES or self.all_headers > MAX_HEADER_BYTES:
            raise ScanError(f"unsafe archive {self.name}: its headers are too big; not installed")
        data = self._next(size)
        if size != 1:  # tarfile reads 1 byte to see that a member's content is all there
            self.blocks.append(data)
        return data

    def seek(self, position: int) -> None:
        if position < self.position:
            raise ValueError("a member that starts before the end of the one before it")
        while self.position < position:
            if not self._next(min(CHUNK_BYTES, position - self.position)):
                raise EOFError("unexpected end of data")

    def rest_is_zero(self) -> bool:
        """Read to the end of the file: is it only padding?"""
        while data := self._next(CHUNK_BYTES):
            if any(data):
                return False
        return True


def _check_tar(path: Path) -> None:
    """check_archive for a tar, plain or gzip (what npm and `git archive` make).

    (#261) Besides the rules for every archive, refused are:
      - headers past the three limits above (_TarReader, MAX_HEADER_RECORDS)
      - a member with extra headers in another order or form than real programs
        write (_own_headers), and a global header that names or sizes every member
      - anything but plain files, folders and links; and a member whose
        fields don't fit its type (a link with content, a file with a link
        target, a file with content whose name ends in "/"): programs that
        unpack tars don't all read these the same way, and this check must
        see what they see
      - anything but zero padding after the last member
    """
    total = files = records = 0
    with open(path, "rb") as f:
        packed = f.read(2) == b"\x1f\x8b"
        f.seek(0)
        reader = _TarReader(gzip.GzipFile(fileobj=f) if packed else f, path.name)
        with tarfile.open(fileobj=reader, mode="r:") as archive:
            for member in archive:
                files += 1
                if files > MAX_ARCHIVE_FILES:
                    raise ScanError(f"unsafe archive {path.name}: more than {MAX_ARCHIVE_FILES} files; "
                                    "not installed")
                records += len(member.pax_headers)
                if records > MAX_HEADER_RECORDS:
                    raise ScanError(f"unsafe archive {path.name}: its headers are too big; not installed")
                if {"path", "linkpath", "size"} & archive.pax_headers.keys():
                    raise ScanError(f"unsafe archive {path.name}: a global header gives one name or size to "
                                    "every member; not installed")
                names, targets, why = _own_headers(member, reader.blocks)
                if why:
                    raise _refuse(path, member.name, why)
                for name in names:
                    why = _unsafe_name(name)
                    if why:
                        raise _refuse(path, name, why)
                    for target in targets if member.issym() or member.islnk() else []:
                        if member.issym() and _link_escapes(name, target, relative_to_member=True):
                            raise _refuse(path, name, f"a symlink leading outside the archive ({target})")
                        if member.islnk() and (_unsafe_name(target)
                                               or _link_escapes(name, target, relative_to_member=False)):
                            raise _refuse(path, name, f"a hardlink leading outside the archive ({target})")
                if member.isdev():  # character/block device or fifo
                    raise _refuse(path, member.name, "a device or fifo")
                why = _unusual_member(member, targets)
                if why:
                    raise _refuse(path, member.name, why)
                total += member.size
                if total > MAX_ARCHIVE_BYTES:
                    raise ScanError(f"unsafe archive {path.name}: more than {MAX_ARCHIVE_BYTES // 2**20} MB "
                                    "uncompressed; not installed")
                reader.next_member()
            # tarfile also stops, without an error, at a header it can't read:
            # what it read after the last member must be zeros too.
            if any(map(any, reader.blocks)) or not reader.rest_is_zero():
                raise ScanError(f"unsafe archive {path.name}: data after its last member; not installed")


def _field(block: bytes, start: int, end: int) -> str:
    """A text field of a tar header: up to its first zero byte."""
    return block[start:end].split(b"\0", 1)[0].decode("utf-8", "surrogateescape")


# (#261) The kinds of extra headers before a member's own one, in the orders
# that real programs write: "x" PAX records for this member, "g" for every
# member after it, "L" and "K" a GNU long name and link target.
EXTRA_HEADERS = (b"", b"x", b"g", b"gx", b"L", b"K", b"LK", b"KL")
PAX_RECORD_RE = re.compile(rb"\d+ [^=]+=.*", re.DOTALL)


def _whole_records(header: bytes, data: bytes) -> bool:
    """(#261) Does an extra header hold only whole records? Nothing after the
    size it gives, and no zero byte within it; for PAX, every line is one
    record, "<its length> key=value"; for GNU, one name that isn't empty."""
    size = tarfile.nti(header[124:136])
    text, rest = data[:size], data[size:]
    if header[156:157] in (b"L", b"K"):
        text, lines = text.rstrip(b"\0"), []  # one name, ended by a zero byte
        if not text:
            return False
    else:
        *lines, last = text.split(b"\n")
        if last:
            return False
    return (b"\0" not in text and not any(rest)
            and all(PAX_RECORD_RE.fullmatch(line) and line.split(b" ")[0] == str(len(line) + 1).encode()
                    for line in lines))


def _own_headers(member: tarfile.TarInfo, blocks: list[bytes]) -> tuple[list[str], list[str], str | None]:
    """(#261) (every name, every link target, why it is refused or None) that
    one member's headers give.

    A name that doesn't fit the member's own header is in an extra one before
    it. Programs that unpack tars don't all read unusual ones the same way, so
    extra headers may hold only whole records, in an order that real programs
    write, and every name that is left must be harmless. `blocks`: what
    tarfile read for this member, a header and then its data for each extra
    header, and last the member's own header.
    """
    extra = list(zip(blocks[:-1:2], blocks[1:-1:2]))  # (header, data)
    kinds = b"".join(header[156:157] for header, _ in extra)
    size = member.pax_headers.get("size", "0")
    if (kinds not in EXTRA_HEADERS or not all(_whole_records(*pair) for pair in extra)
            or not (size.isascii() and size.isdigit())):
        return [], [], "described by extra headers that programs read differently"
    if not member.name:
        return [], [], "a member without a name"
    pax_name, pax_target = member.pax_headers.get("path"), member.pax_headers.get("linkpath")
    names, targets, own = [member.name], [member.linkname], blocks[-1]
    if pax_name:
        names.append(pax_name)
    elif b"L" not in kinds:
        # The header's name field, after its prefix field if there is one.
        # Only the POSIX format has that field: in any other, some programs
        # use it and some don't, so the name alone counts too.
        own_name, prefix = _field(own, 0, 100), _field(own, 345, 500)
        names.append(f"{prefix}/{own_name}" if prefix else own_name)
        if own[257:265] != b"ustar\x0000":
            names.append(own_name)
    if pax_target:
        targets.append(pax_target)
    elif b"K" not in kinds:
        targets.append(_field(own, 157, 257))
    return names, targets, None


def _unusual_member(member: tarfile.TarInfo, targets: list[str]) -> str | None:
    """(#261) Why a member isn't a plain file, folder or link whose fields fit
    its type, or None (see _check_tar)."""
    plain = member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
    if not (plain or member.isdir() or member.issym() or member.islnk()):
        return "neither a file, a folder nor a link"
    if member.issparse() or any(key.startswith("GNU.sparse") for key in member.pax_headers):
        return "a sparse file"
    if member.size < 0:
        return "a member with a negative size"
    if (member.issym() or member.islnk()) and member.size:
        return "a link with content"
    if (plain or member.isdir()) and any(targets):
        return "a file or folder with a link target"
    # tarfile drops a final "/" from a PAX path, so look at the record too.
    if plain and member.size and (member.name.endswith("/")
                                  or member.pax_headers.get("path", "").endswith("/")):
        return 'a file with content whose name ends in "/"'
    return None


def _read_member(data, name: str) -> bytes:
    """At most MAX_METADATA_BYTES of an archive member (an open file object)."""
    content = data.read(MAX_METADATA_BYTES + 1)
    if len(content) > MAX_METADATA_BYTES:
        raise ScanError(f"{name} is bigger than {MAX_METADATA_BYTES // 1024} KB; not read")
    return content


def pip_download_command(spec: PackageSpec, dest: Path, multiarch: str,
                         registry_dir: Path | None) -> list[str]:
    """pip download for the CONTAINER's platform, wheels only."""
    return _pip_download_base(multiarch, registry_dir) + ["--dest", str(dest), f"{spec.name}=={spec.version}"]


def pip_download_requirements_command(requirements: list[str], dest: Path, multiarch: str,
                                      registry_dir: Path | None) -> list[str]:
    """(#190) The same pip download, for a list of requirements (a git
    repository's dependencies). "--" before them: pip reads none of them as an
    option. Each one was rebuilt by python_requirements, never passed raw."""
    return _pip_download_base(multiarch, registry_dir) + ["--dest", str(dest), "--", *requirements]


def _pip_download_base(multiarch: str, registry_dir: Path | None) -> list[str]:
    """pip download's options, before the destination and the requirements."""
    arch = multiarch.split("-", 1)[0]  # "x86_64-linux-gnu" -> "x86_64"
    platforms = [f"manylinux1_{arch}", f"manylinux2010_{arch}", f"manylinux2014_{arch}"]
    platforms += [f"manylinux_2_{minor}_{arch}" for minor in range(5, IMAGE_GLIBC_MINOR + 1)]
    command = [sys.executable, "-m", "pip", "download",
               "--disable-pip-version-check", "--no-cache-dir", "--no-input",
               "--only-binary=:all:",  # never an sdist: building one runs its code
               "--python-version", PYTHON_VERSION, "--implementation", "cp",
               "--abi", f"cp{PYTHON_VERSION.replace('.', '')}", "--abi", "abi3", "--abi", "none"]
    for platform in platforms:
        command += ["--platform", platform]
    if registry_dir is not None:
        command += ["--no-index", "--find-links", str(registry_dir / "pypi")]
    return command


def _download_pypi(spec, folder, multiarch, registry_dir) -> Prepared:
    _run_host(pip_download_command(spec, folder, multiarch, registry_dir), "pip download (on the host)")
    files = sorted(folder.glob("*.whl"))
    for wheel in files:  # the package and every dependency, before anything reads them (#133)
        check_archive(wheel)
    main = _main_wheel(spec, files)
    entries = {name: str(sandbox.CONTAINER_SITE / "bin" / name) for name in _console_scripts(main)}
    return Prepared(spec, folder, files, entries, artifact=main)


def _normalize(name: str) -> str:
    """PEP 503 name normalization: 'Foo.Bar_baz' -> 'foo-bar-baz'."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _main_wheel(spec: PackageSpec, wheels: list[Path]) -> Path:
    """The downloaded wheel of the package itself (the others are dependencies)."""
    for wheel in wheels:
        dist, version = wheel.name.split("-")[:2]
        if _normalize(dist) == _normalize(spec.name) and version == spec.version:
            return wheel
    raise ScanError(f"pip downloaded no wheel for {spec.name}=={spec.version}")


def _console_scripts(wheel: Path) -> list[str]:
    """The console scripts a wheel declares (its *.dist-info/entry_points.txt)."""
    with zipfile.ZipFile(wheel) as whl:
        names = [n for n in whl.namelist()
                 if n.count("/") == 1 and n.endswith(".dist-info/entry_points.txt")]
        if not names:
            return []
        parser = configparser.ConfigParser(interpolation=None, delimiters=("=",))
        parser.optionxform = str  # keep the script names' case
        with whl.open(names[0]) as data:
            parser.read_string(_read_member(data, names[0]).decode("utf-8"))
    scripts = sorted(parser["console_scripts"]) if parser.has_section("console_scripts") else []
    for name in scripts:
        if not is_script_name(name):
            raise ScanError(f"refused script name in entry_points.txt: {name!r} is not a plain file name; "
                            "not installed")
    return scripts


# The npm download container (#138). Its network is Docker's default bridge,
# for this step only. NPM_DOWNLOAD_REGISTRY None means npm's own default
# (registry.npmjs.org); test code points both at a local test registry.
NPM_DOWNLOAD_NETWORK = "bridge"
NPM_DOWNLOAD_REGISTRY: str | None = None
NPM_DEFAULT_REGISTRY = "https://registry.npmjs.org/"
NPM_DOWNLOAD_CACHE = sandbox.CONTAINER_OUT / "npm-cache"
NPM_DOWNLOAD_PROJECT = sandbox.CONTAINER_OUT / "project"
# (#267) npm may connect only to the registry, and starts no program (e.g.
# git). Node loads this small script before npm (NODE_OPTIONS=--require). It
# wraps the two functions every connection (TCP, TLS or a unix socket, before
# its name is looked up) and every child process go through. Anything else
# than the registry's own host and port ends npm at once, with its own exit
# code: npm can't carry on without a refused optional dependency. The allowed
# address comes from the host (npm_registry_address), never from a package; if
# it's missing, everything is refused. npm starts no worker threads (there,
# process.exit would end only the thread).
NPM_GUARD_PATH = "/tmp/npm-guard.js"
NPM_REFUSED_EXIT = 97
NPM_REFUSED_CHARS = 200  # how much of what npm wanted a reason shows
NPM_GUARD_JS = """
"use strict";
const fs = require("fs"), net = require("net"), child = require("child_process");
const registry = process.env.NPM_GUARD_REGISTRY;
function refuse(what) {
  // finally: end npm even if the line can't be written.
  try { fs.writeSync(2, "\\nREFUSED " + JSON.stringify(what) + "\\n"); } finally { process.exit(%d); }
}
const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  // connect(options), connect([options, callback]) inside node, or connect(port, host)
  const first = Array.isArray(args[0]) ? args[0][0] : args[0];
  const to = first !== null && typeof first === "object" ? first : { port: first, host: args[1] };
  const address = to.path ? "socket " + to.path : to.host + ":" + to.port;
  if (address !== registry) refuse("connect to " + address);
  return connect.apply(this, args);
};
child.ChildProcess.prototype.spawn = (options) => refuse("run " + (options.args || [options.file]).join(" "));
for (const name of ["spawnSync", "execSync", "execFileSync"]) child[name] = (file) => refuse("run " + file);
""" % NPM_REFUSED_EXIT
# A fixed script; the npm command only reaches it as "$@" arguments. npm runs
# only if the guard above was written (&&), and in /tmp/project, the
# container's own tmpfs, so the folder it unpacks (node_modules) never
# reaches the host; only package.json and the lockfile are copied back, and
# the cache is written to /out directly. umask 007 and chmod: on a Linux host
# the files belong to uid 10001; the host user (through the folder's group)
# must still be able to delete them, other users can't write them.
NPM_DOWNLOAD_SCRIPT = (
    f'umask 007; mkdir -p /tmp/home /tmp/project {NPM_DOWNLOAD_PROJECT} {NPM_DOWNLOAD_CACHE}'
    ' && cd /tmp/project'
    ' && printf \'{"name": "mcp-scan", "version": "0.0.0", "private": true}\\n\' > package.json'
    f' && printf %s {shlex.quote(NPM_GUARD_JS)} > {NPM_GUARD_PATH}'
    ' && "$@"; status=$?'
    f'; cp package.json package-lock.json {NPM_DOWNLOAD_PROJECT}/'
    f'; chmod -R ug+rwX,o-w {NPM_DOWNLOAD_PROJECT} {NPM_DOWNLOAD_CACHE}'
    '; exit $status'
)
# npm's settings in the download container: logs in /tmp, no update check,
# install scripts off a second way (on top of --ignore-scripts), and the
# guard loaded into node before npm (#267).
NPM_DOWNLOAD_ENV = {
    "npm_config_ignore_scripts": "true",
    "npm_config_logs_dir": "/tmp/npm-logs",
    "npm_config_update_notifier": "false",
    "NODE_OPTIONS": f"--require={NPM_GUARD_PATH}",
}


def _npm_registry_url() -> urllib.parse.SplitResult:
    """The registry the download container uses (read at every call: test code
    points NPM_DOWNLOAD_REGISTRY at a local one)."""
    return urllib.parse.urlsplit(NPM_DOWNLOAD_REGISTRY or NPM_DEFAULT_REGISTRY)


def npm_registry_address() -> str:
    """(#267) "host:port" of the registry, the one address npm may connect to."""
    url = _npm_registry_url()
    return f"{url.hostname}:{url.port or (443 if url.scheme == 'https' else 80)}"


def npm_download_command(spec: PackageSpec) -> list[str]:
    """The npm command the download container runs: fills the npm cache with
    the package and its dependencies. No package code runs: --ignore-scripts
    (_run_download_container refuses a command without it), and npm starts no
    program at all (NPM_GUARD_JS)."""
    return _npm_download_base() + [f"{spec.name}@{spec.version}"]


def _npm_download_base() -> list[str]:
    """npm install's options in the download container, before the packages."""
    command = ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--save-exact",
               "--cache", str(NPM_DOWNLOAD_CACHE)]
    if NPM_DOWNLOAD_REGISTRY is not None:
        command += ["--registry", NPM_DOWNLOAD_REGISTRY]
    return command


def npm_download_requirements_command(requirements: dict[str, str]) -> list[str]:
    """(#215) The same npm command for a git repository's dependencies
    ({name: range}, checked by npm_requirements), each rebuilt as
    "name@range", never the repository's raw text. They come last, like the
    one package of npm_download_command; none can start with "-"."""
    return _npm_download_base() + [f"{name}@{wanted}" for name, wanted in requirements.items()]


def npm_download_container_command(spec: PackageSpec, folder: Path,
                                   command: list[str] | None = None) -> tuple[str, list[str]]:
    """(docker, args) of the download container for this scan (sandbox.npm_download_container_args).
    `command`: the npm command to run, npm_download_command(spec) if None."""
    docker = shutil.which("docker") or "docker"
    name = re.sub(r"[^A-Za-z0-9_.-]", "-", f"{folder.name}-{spec.slug}-npm")
    return docker, sandbox.npm_download_container_args(
        folder, folder.stat().st_gid, NPM_DOWNLOAD_SCRIPT, command or npm_download_command(spec),
        {**NPM_DOWNLOAD_ENV, "NPM_GUARD_REGISTRY": npm_registry_address()}, NPM_DOWNLOAD_NETWORK, name)


def _run_download_container(docker: str, args: list[str]) -> None:
    """Run the npm download container; ScanError with npm's output if it fails.

    Fail closed (#133): a command without --ignore-scripts is refused before
    Docker starts. A container that runs too long is removed.
    """
    if "--ignore-scripts" not in args:
        raise ScanError("npm download: refusing to run npm without --ignore-scripts")
    name = args[args.index("--name") + 1]
    try:
        out = subprocess.run([docker, *args], stdin=subprocess.DEVNULL, capture_output=True,
                             text=True, timeout=HOST_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        sandbox.remove_container(name)  # killing `docker run` doesn't stop the container
        raise ScanError(f"npm download container took longer than {HOST_TIMEOUT_SECONDS} s") from None
    except OSError as exc:
        raise ScanError(f"could not start the npm download container: {exc}") from None
    if out.returncode == NPM_REFUSED_EXIT:
        raise ScanError(f"refused dependency: npm wanted to {_npm_refusal(out.stderr)}, but it may connect only "
                        f"to the npm registry ({npm_registry_address()}) and starts no program (e.g. git); "
                        "not installed")
    if out.returncode != 0:
        log = (out.stdout + out.stderr).strip()[-INSTALL_LOG_CHARS:]
        raise ScanError(f"npm install --ignore-scripts (download container) failed "
                        f"(exit {out.returncode}): {log}")


def _npm_refusal(stderr: str) -> str:
    """(#267) What NPM_GUARD_JS refused, from its last "REFUSED" line in npm's
    whole output. The text holds a package's own words (a URL), so it is
    shown with repr() and cut."""
    lines = [line for line in stderr.split("\n") if line.startswith("REFUSED ")]
    try:
        what = json.loads(lines[-1].removeprefix("REFUSED "))
    except (IndexError, ValueError):
        return "do something else than download from the registry"
    return repr(str(what)[:NPM_REFUSED_CHARS])


def npm_tarball_name(name: str, version: str) -> str:
    """What `npm pack` calls the file: "@scope/pkg" -> "scope-pkg-<version>.tgz"."""
    return f"{name.lstrip('@').replace('/', '-')}-{version}.tgz"


def _download_npm(spec, folder, multiarch, registry_dir) -> Prepared:
    """Fill folder/ with project/package.json (+ lockfile), npm-cache/ and, for a
    local registry, the tarball. Install scripts never run on the host."""
    project = folder / "project"
    # A neutral name (#159): this package.json ends up in /package, readable by the server.
    manifest = {"name": "mcp-scan", "version": "0.0.0", "private": True}
    not_downloaded = []

    if registry_dir is not None:
        # A local test package: no registry, no npm, no download container.
        # The install in the sandbox installs this tarball directly.
        project.mkdir()
        (folder / "npm-cache").mkdir()
        tarball = registry_dir / "npm" / npm_tarball_name(spec.name, spec.version)
        if not tarball.is_file():
            raise ScanError(f"{tarball.name} is not in {registry_dir / 'npm'}")
        shutil.copy2(tarball, folder / tarball.name)
        check_archive(folder / tarball.name)  # before anything reads it (#133)
        manifest["dependencies"] = {spec.name: f"file:{sandbox.CONTAINER_DOWNLOAD}/{tarball.name}"}
        (project / "package.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        files = [folder / tarball.name]
        artifact, labels = files[0], {}
    else:
        # The download container (#138) creates project/ (package.json, the
        # lockfile) and npm-cache/ here; npm never runs (or unpacks anything)
        # on the host. Group-writable (setgid: what it creates keeps this
        # folder's group): the container's user gets this group as an extra
        # one, so it can write here, and the host user can delete what it
        # made. Other users can't write anywhere in the folder.
        folder.chmod(0o2775)
        _run_download_container(*npm_download_container_command(spec, folder))
        files, labels, artifact, not_downloaded = _cache_tarballs(spec, folder, multiarch)
        for tarball in files:  # the package and every dependency (#133)
            try:
                check_archive(tarball)
            except ScanError as exc:  # name the package, not just the cache file's hash
                raise ScanError(f"{labels[tarball]}: {exc}") from None
    # package.json from the checked tarball itself, never from a folder npm
    # unpacked on the host (a symlink there could point anywhere).
    package_json = _package_json_from_tarball(artifact)

    if package_json.get("name") != spec.name or package_json.get("version") != spec.version:
        raise ScanError(f"the downloaded package.json says {package_json.get('name')}@"
                        f"{package_json.get('version')}, not {spec.name}@{spec.version}")
    entries = _npm_entries(spec.name, _npm_bins(spec, package_json))
    return Prepared(spec, folder, files, entries, artifact=artifact, labels=labels, not_downloaded=not_downloaded)


def _npm_entries(package_name: str, bins: dict[str, str]) -> dict[str, str]:
    """bin name -> the file's path in the container, once installed in
    /package/node_modules/<package_name>. A path out of the package -> ScanError."""
    package_dir = sandbox.CONTAINER_PACKAGE / "node_modules" / package_name
    entries = {}
    for name, target in bins.items():
        target = posixpath.normpath(target)
        if target.startswith(("/", "../")) or target == "..":
            raise ScanError(f"bin {name!r} points outside the package: {target!r}")
        entries[name] = str(package_dir / target)
    return entries


def _cache_tarballs(spec: PackageSpec, folder: Path,
                    multiarch: str) -> tuple[list[Path], dict[Path, str], Path, list[str]]:
    """The tarballs npm put in the cache (_lock_tarballs), and the package's own one.
    Returns (files, their names to show, the package's own tarball, the names
    of the packages npm didn't download)."""
    files, labels, packages, not_downloaded = _lock_tarballs(folder, multiarch)
    info = packages.get(f"node_modules/{spec.name}")
    if not isinstance(info, dict) or "integrity" not in info:
        raise ScanError(f"the lockfile doesn't list {spec.name}")
    return files, labels, cache_content_path(folder / "npm-cache", info["integrity"]), not_downloaded


def _lock_tarballs(folder: Path, multiarch: str) -> tuple[list[Path], dict[Path, str], dict, list[str]]:
    """The tarballs npm put in the cache, found through the lockfile.

    npm's cache (cacache) stores each tarball under its own hash, so the
    lockfile's "integrity" of every package says where it is. Returns (files,
    their names to show, the lockfile's "packages", the names of the optional
    packages for another platform, which npm didn't download: #282).
    """
    lock_path = folder / "project" / "package-lock.json"
    # The download container wrote this folder (#138): plain files only, never
    # a symlink that would make the host read something else.
    if not _plain_file_inside(lock_path, folder):
        raise ScanError("the npm download left no package-lock.json (a plain file)")
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    packages = lock.get("packages", {})
    files, labels, not_downloaded = [], {}, []
    for key, info in sorted(packages.items()):
        if not key:
            continue  # "" is the scan's own package.json
        if info.get("link") or str(info.get("resolved", "")).startswith("file:"):
            # A dependency on a local path ("file:../.."): it would point at a
            # folder on this machine, not a downloaded file (#133).
            raise ScanError(f"{key} points at a local path ({info.get('resolved')}); not installed")
        _check_lock_entry(key, info)
        if "integrity" not in info:
            continue  # part of its parent's tarball (inBundle)
        path = cache_content_path(folder / "npm-cache", info["integrity"])
        if not os.path.lexists(path) and _for_another_platform(key, info, multiarch):
            not_downloaded.append(f"{key.removeprefix('node_modules/')}@{info.get('version')}")
            continue
        if not _plain_file_inside(path, folder):
            raise ScanError(f"{key} is not in the downloaded npm cache (as a plain file)")
        files.append(path)
        labels[path] = f"{key.removeprefix('node_modules/')}@{info.get('version')} (npm cache)"
    return files, labels, packages, not_downloaded


# Node's names for the sandbox's processors (process.arch), by the first part
# of its Debian multiarch triplet (sandbox.detect_multiarch).
NODE_CPUS = {"x86_64": "x64", "aarch64": "arm64"}


def _for_another_platform(key: str, info: dict, multiarch: str) -> bool:
    """(#282) Whether npm leaves this lockfile entry out of the cache: it is
    optional, not bundled (inside its parent's tarball), and its "os" or "cpu"
    isn't the sandbox's (a prebuilt binary for macOS, say). npm still
    downloads what such a package depends on. An optional package for the
    sandbox's own platform is required: if its download failed, the scan
    stays INCOMPLETE."""
    cpu = NODE_CPUS.get(multiarch.split("-", 1)[0])
    # Its name goes in the report: only plain package names and an exact version.
    plain = (all(map(_npm_name_ok, key.removeprefix("node_modules/").split("/node_modules/")))
             and NPM_VERSION_RE.fullmatch(str(info.get("version"))))
    if info.get("optional") is not True or info.get("inBundle") or cpu is None or not plain:
        return False
    return not (_platform_matches("linux", info.get("os")) and _platform_matches(cpu, info.get("cpu")))


def _platform_matches(ours: str, wanted) -> bool:
    """npm's rule for "os" and "cpu": a list of names, or of "!name" for all but
    those. Nothing, "any", or something that isn't such a list matches."""
    if isinstance(wanted, str):
        wanted = [wanted]
    if not isinstance(wanted, list) or not all(isinstance(w, str) for w in wanted) or wanted in ([], ["any"]):
        return True
    if f"!{ours}" in wanted:
        return False
    return ours in wanted or all(w.startswith("!") for w in wanted)


# One hash as npm writes it, "sha512-<base64>", and nothing else.
ONE_HASH_RE = re.compile(r"sha(1|256|384|512)-[A-Za-z0-9+/]+=*")


def _check_lock_entry(key: str, info: dict) -> None:
    """(#267) Every package in the lockfile comes from the registry, with exactly
    one hash: that hash is how its file is found, checked and listed. ScanError
    otherwise.

    Only the host name is compared: an older npm-shrinkwrap.json may say
    http://registry.npmjs.org/..., which npm fetches from the registry's real
    address. A bundled package is inside its parent's tarball, never
    downloaded itself, so it may have neither a URL nor a hash.
    """
    resolved, bundled = info.get("resolved"), info.get("inBundle") is True
    if resolved is None and bundled:
        return
    try:
        url = urllib.parse.urlsplit(resolved if isinstance(resolved, str) else "")
        from_registry = url.scheme in ("http", "https") and url.hostname == _npm_registry_url().hostname
    except ValueError:  # not a URL at all, e.g. "http://[x"
        from_registry = False
    if not from_registry:
        raise ScanError(f"refused dependency in the npm lockfile: {key[:NPM_REFUSED_CHARS]!r} comes from "
                        f"{str(resolved)[:NPM_REFUSED_CHARS]!r}, not from the npm registry; not installed")
    if "integrity" not in info and not bundled:
        raise ScanError(f"refused dependency in the npm lockfile: {key[:NPM_REFUSED_CHARS]!r} has no "
                        "integrity (hash) to check its file with; not installed")
    # fullmatch, not split(): JavaScript and Python don't split on the same whitespace.
    if "integrity" in info and not ONE_HASH_RE.fullmatch(str(info["integrity"])):
        raise ScanError(f"refused dependency in the npm lockfile: {key[:NPM_REFUSED_CHARS]!r} has an "
                        "integrity that is not exactly one hash; not installed")


def _plain_file_inside(path: Path, folder: Path) -> bool:
    """A regular file, not a symlink, and (following every folder on the way)
    really inside `folder`: a symlinked folder can't lead the host elsewhere."""
    return (not path.is_symlink() and path.is_file()
            and path.resolve().is_relative_to(folder.resolve()))


def cache_content_path(cache: Path, integrity: str) -> Path:
    """Where cacache keeps the file with this integrity (its sha512 entry)."""
    algorithm, digest = _pick_sri(integrity)
    hex_digest = base64.b64decode(digest).hex()
    return cache / "_cacache" / "content-v2" / algorithm / hex_digest[:2] / hex_digest[2:4] / hex_digest[4:]


def _package_json_from_tarball(tarball: Path) -> dict:
    """package/package.json from an npm tarball, read without unpacking anything."""
    try:
        with tarfile.open(tarball, "r:gz") as tar:
            # npm strips the archive's one top folder, whatever its name; it
            # is "package/" for almost every package, so that one wins.
            candidates = [m for m in tar.getmembers()
                          if m.name.count("/") == 1 and m.name.endswith("/package.json")]
            candidates.sort(key=lambda m: m.name != "package/package.json")
            if not candidates:
                raise ScanError(f"{tarball.name} has no package/package.json")
            info = candidates[0]
            # extractfile() of a link would read another member: plain files only.
            member = tar.extractfile(info) if info.isfile() else None
            if member is None:
                raise ScanError(f"{tarball.name}: {info.name} is not a plain file")
            return json.loads(_read_member(member, info.name).decode("utf-8"))
    except (OSError, EOFError, tarfile.TarError, ValueError) as exc:
        raise ScanError(f"{tarball.name}: package/package.json can't be read ({exc})") from None


def _npm_bins(spec: PackageSpec, package_json: dict) -> dict[str, str]:
    """package.json "bin": a string (named after the package) or {name: path},
    with the names checked (_package_bins, #240)."""
    return _package_bins(spec.name, package_json)


def _package_bins(package_name: str, package_json: dict) -> dict[str, str]:
    """_npm_bins for a package known by its name only (#215: a git repository's
    package.json name).

    Each name becomes a file name, and is shown in the terminal and the
    report, so it must be a plain one (#240). npm itself shortens a
    "@scope/name" to "name", so that exact form is taken the same way; two
    bins that end up with the same name are refused, because npm and
    Sandglass could then start different files."""
    bins = package_json.get("bin") or {}
    if isinstance(bins, str):
        bins = {package_name.split("/")[-1]: bins}
    if not isinstance(bins, dict):  # e.g. a list or a number
        raise ScanError("package.json's bin is not a string or an object; not installed")
    named = {}
    for full_name, target in bins.items():
        scope, slash, short = full_name.partition("/")
        name = short if slash and scope.startswith("@") and is_script_name(scope[1:]) else full_name
        if not is_script_name(name):
            raise ScanError(f"refused bin name in package.json: {full_name!r} is not a plain file name; "
                            "not installed")
        if name in named:
            raise ScanError(f"refused bin name in package.json: {full_name!r} is the same command as another "
                            "one; not installed")
        named[name] = str(target)
    return named


# ---------------------------------------------------------------------------
# Git repositories (#190: Python repositories; #215: npm repositories)
# ---------------------------------------------------------------------------

# The clone container. Like the npm download container (#138), it is the
# only step with a network (Docker's default bridge), and only https may be
# used (GIT_ALLOW_PROTOCOL). Test code points it at a local bare repository
# instead (--registry-dir): file:// and no network at all.
GIT_CLONE_NETWORK = "bridge"
GITHUB_URL = "https://github.com/{name}.git"
# The test path: the bare repository is copied into the scan's temp folder,
# which the clone container sees as /out.
GIT_TEST_REPO = "src.git"
GIT_COMMIT_FILE = "commit.txt"    # the commit git fetched (git rev-parse), written by the container
GIT_SOURCE_TAR = "source.tar"     # `git archive` of that commit, every file under src/
# A fixed script; the URL and the commit only reach it as "$1" and "$2".
#   - git runs in /tmp/repo, the container's own tmpfs: the repository's
#     objects never reach the host, only commit.txt and source.tar.
#   - fetch only that one commit (--depth 1), no tags, no submodules, no
#     hooks (core.hooksPath=/dev/null, and the repository is a fresh `git
#     init`, so it has none of the remote's config either).
#   - the fetched commit must be exactly "$2" (exit 3 otherwise).
#   - .git/info/attributes beats the repository's own .gitattributes: no
#     file can be left out (export-ignore) or rewritten (export-subst,
#     filters such as LFS, ident) in the tar.
#   - file:// only (the test path): git refuses a repository that belongs to
#     another user (here, the host user who copied it) unless it is listed as
#     safe.directory in the global config, so the script writes one for
#     exactly /out/src.git. The https path keeps GIT_CONFIG_GLOBAL=/dev/null.
#   - umask 007 and chmod: as NPM_DOWNLOAD_SCRIPT (the host user, through the
#     folder's group, can read and delete the files; other users can't write them).
GIT_CLONE_SCRIPT = (
    'umask 007; mkdir -p /tmp/home /tmp/repo && cd /tmp/repo || exit 1\n'
    f'case "$1" in file://*) printf \'[safe]\\n\\tdirectory = {sandbox.CONTAINER_OUT}/{GIT_TEST_REPO}\\n\''
    ' > /tmp/home/.gitconfig; export GIT_CONFIG_GLOBAL=/tmp/home/.gitconfig;; esac\n'
    'git init -q && git -c core.hooksPath=/dev/null -c fetch.recurseSubmodules=false'
    ' fetch -q --depth 1 --no-tags --no-recurse-submodules "$1" "$2" || exit 2\n'
    'got=$(git rev-parse -q --verify "FETCH_HEAD^{commit}"); [ "$got" = "$2" ] || exit 3\n'
    f'echo "$got" > {sandbox.CONTAINER_OUT}/{GIT_COMMIT_FILE}'
    " && printf '* -export-ignore -export-subst -filter -ident\\n' > .git/info/attributes"
    f' && git archive --format=tar --prefix=src/ -o {sandbox.CONTAINER_OUT}/{GIT_SOURCE_TAR} "$2"; status=$?\n'
    f'chmod ug+rw,o-w {sandbox.CONTAINER_OUT}/{GIT_COMMIT_FILE} {sandbox.CONTAINER_OUT}/{GIT_SOURCE_TAR}'
    ' 2>/dev/null; exit $status'
)


def git_clone_env(protocol: str) -> dict:
    """git's settings in the clone container: no system or user config, never
    a password prompt, no LFS download, and only `protocol` ("https", or
    "file" for the local test repository)."""
    return {
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_ALLOW_PROTOCOL": protocol,
    }


def git_clone_container_command(spec: PackageSpec, folder: Path,
                                registry_dir: Path | None) -> tuple[str, list[str]]:
    """(docker, args) of the clone container for this scan (sandbox.git_clone_container_args).

    GitHub over https on Docker's bridge; with --registry-dir, the local bare
    repository already copied to the temp folder, over file://, no network.
    """
    docker = shutil.which("docker") or "docker"
    name = re.sub(r"[^A-Za-z0-9_.-]", "-", f"{folder.name}-{spec.slug}-git")
    if registry_dir is None:
        url, protocol, network = GITHUB_URL.format(name=spec.name), "https", GIT_CLONE_NETWORK
    else:
        url, protocol, network = f"file://{sandbox.CONTAINER_OUT}/{GIT_TEST_REPO}", "file", "none"
    return docker, sandbox.git_clone_container_args(
        folder, folder.stat().st_gid, GIT_CLONE_SCRIPT, url, spec.version,
        git_clone_env(protocol), network, name)


def _run_clone_container(spec: PackageSpec, docker: str, args: list[str]) -> None:
    """Run the clone container; ScanError with git's output if it fails.
    A container that runs too long is removed."""
    name = args[args.index("--name") + 1]
    try:
        out = subprocess.run([docker, *args], stdin=subprocess.DEVNULL, capture_output=True,
                             text=True, timeout=HOST_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        sandbox.remove_container(name)  # killing `docker run` doesn't stop the container
        raise ScanError(f"git clone container took longer than {HOST_TIMEOUT_SECONDS} s; not installed") from None
    except OSError as exc:
        raise ScanError(f"could not start the git clone container: {exc}") from None
    log = git_log_tail(out.stdout + out.stderr)
    if out.returncode == 2:
        raise ScanError(f"git fetch failed: commit {spec.version} not found in {spec.ecosystem}:{spec.name}, "
                        f"or the repository can't be reached: {log}; not installed")
    if out.returncode == 3:
        raise ScanError(f"git fetch of {spec.version} gave another commit; not installed")
    if out.returncode != 0:
        raise ScanError(f"git clone container failed (exit {out.returncode}): {log}; not installed")


# How much of git's output an INCOMPLETE reason keeps.
GIT_LOG_CHARS = 500


def git_log_tail(text: str) -> str:
    """The end of git's output, short, for an INCOMPLETE reason. It can hold
    text the remote sent ("remote: ..."), so every control character but a
    newline (escape sequences, carriage returns) becomes "?"."""
    text = re.sub(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", "?", text.strip())
    return text[-GIT_LOG_CHARS:]


def _download_github(spec, folder, multiarch, registry_dir) -> Prepared:
    """(#190) The repository's tar at the exact commit, through the clone
    container, plus its dependencies (wheels, or npm tarballs for an npm
    repository, #215). git never runs on the host on the repository's
    objects: the host only checks the tar (check_archive) and reads
    pyproject.toml or package.json out of it. Nothing is built here: the
    build (and an npm repository's install scripts) runs in the install
    sandbox (install())."""
    # Group-writable and setgid, as for the npm download container (#138):
    # the container's user gets this folder's group, so it can write here.
    folder.chmod(0o2775)
    if registry_dir is not None:
        # Our own test repository (scripts/build_test_packages.py): a bare
        # repository, copied in and only readable for the container.
        source = registry_dir / "git" / f"{spec.name}.git"
        if not source.is_dir():
            raise ScanError(f"{spec.name}.git is not in {registry_dir / 'git'}")
        shutil.copytree(source, folder / GIT_TEST_REPO, symlinks=True)
        for path in [folder / GIT_TEST_REPO, *(folder / GIT_TEST_REPO).rglob("*")]:
            if not path.is_symlink():
                path.chmod(0o755 if path.is_dir() else 0o644)
    try:
        _run_clone_container(spec, *git_clone_container_command(spec, folder, registry_dir))
    finally:
        shutil.rmtree(folder / GIT_TEST_REPO, ignore_errors=True)  # never mounted in the install
    # The container may leave exactly these two files, as plain files.
    left = sorted(p.name for p in folder.iterdir())
    if left != sorted([GIT_COMMIT_FILE, GIT_SOURCE_TAR]):
        raise ScanError(f"the git clone container left {left} in the temp folder, not only "
                        f"{GIT_COMMIT_FILE} and {GIT_SOURCE_TAR}; not installed")
    commit_file, tar = folder / GIT_COMMIT_FILE, folder / GIT_SOURCE_TAR
    if not _plain_file_inside(commit_file, folder) or not _plain_file_inside(tar, folder):
        raise ScanError(f"{GIT_COMMIT_FILE} and {GIT_SOURCE_TAR} must be plain files; not installed")
    commit = commit_file.read_text(encoding="ascii", errors="replace")[:100].strip()
    if not COMMIT_RE.match(commit):
        raise ScanError(f"{GIT_COMMIT_FILE} doesn't hold a commit hash ({commit!r}); not installed")
    check_archive(tar)  # before anything reads it (#133)
    repo_type, repo_type_text = _repo_type(tar)
    if repo_type == "npm":  # (#215)
        prepared = _prepare_npm_repo(spec, folder, tar, multiarch, registry_dir)
        prepared.commit, prepared.repo_type_text = commit, repo_type_text
        return prepared
    pyproject = _pyproject_from_tar(tar)
    requirements = python_requirements(pyproject)
    files = [tar]
    if requirements:
        # The dependencies and build requirements: wheels only, as for PyPI.
        _run_host(pip_download_requirements_command(requirements, folder, multiarch, registry_dir),
                  "pip download of the repository's dependencies (on the host)")
        wheels = sorted(folder.glob("*.whl"))
        for wheel in wheels:  # every dependency, before anything reads it (#133)
            check_archive(wheel)
        files += wheels
    entries = {name: str(sandbox.CONTAINER_SITE / "bin" / name) for name in python_scripts(pyproject)}
    return Prepared(spec, folder, files, entries, artifact=tar, commit=commit,
                    repo_type="python", repo_type_text=repo_type_text)


# (#215) What the report says about the repository's type.
REPO_TYPE_TEXTS = {
    "python": "python (pyproject.toml at the root)",
    "python+npm": "python (pyproject.toml; it wins over package.json)",
    "npm": "npm (package.json at the root)",
}


def _repo_type(tar: Path) -> tuple[str, str]:
    """(#215) ("python" or "npm", the report's text), from the checked tar's
    member NAMES only (nothing is read yet): pyproject.toml at the root
    makes a Python repository, even if there is a package.json too; else
    package.json makes an npm one; neither -> ScanError."""
    try:
        with tarfile.open(tar, "r:") as archive:
            names = set(archive.getnames())
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise ScanError(f"{GIT_SOURCE_TAR} can't be read ({exc}); not installed") from None
    has_pyproject, has_package_json = "src/pyproject.toml" in names, "src/package.json" in names
    if has_pyproject:
        return "python", REPO_TYPE_TEXTS["python+npm" if has_package_json else "python"]
    if has_package_json:
        return "npm", REPO_TYPE_TEXTS["npm"]
    raise ScanError("no pyproject.toml or package.json at the repository's root; not installed")


def _pyproject_from_tar(tar: Path) -> dict:
    """src/pyproject.toml from the checked tar, read without unpacking anything."""
    try:
        with tarfile.open(tar, "r:") as archive:
            found = [m for m in archive.getmembers() if m.name == "src/pyproject.toml"]
            # extractfile() of a link would read another member: one plain file only.
            member = archive.extractfile(found[0]) if len(found) == 1 and found[0].isfile() else None
            if member is None:
                raise ScanError("pyproject.toml is not one plain file; not installed")
            return tomllib.loads(_read_member(member, "pyproject.toml").decode("utf-8"))
    except (OSError, EOFError, tarfile.TarError, ValueError) as exc:  # TOMLDecodeError is a ValueError
        raise ScanError(f"pyproject.toml can't be read ({exc}); not installed") from None


# What pip would take for a file rather than a project name ("x.whl", "x.tar.gz").
ARCHIVE_SUFFIXES = (".whl", ".zip", ".tar", ".gz", ".tgz", ".bz2", ".tbz", ".xz", ".txz", ".lz", ".tlz", ".lzma")


def python_requirements(pyproject: dict) -> list[str]:
    """The repository's [project.dependencies] and [build-system].requires,
    each rebuilt from its parsed parts (name, extras, versions, marker), so the
    raw text never reaches pip. Refused (ScanError, INCOMPLETE): no
    [build-system] or [project], dynamic dependencies, and anything pip would
    fetch from somewhere else than the index or read as an option or a file
    (a URL, "pkg @ ...", "-r ...", a path, an archive name)."""
    build_system, project = pyproject.get("build-system"), pyproject.get("project")
    if not isinstance(build_system, dict):
        raise ScanError("no [build-system] in pyproject.toml; v1 needs one; not installed")
    if not isinstance(project, dict):
        raise ScanError("no [project] in pyproject.toml; v1 needs one; not installed")
    if "dependencies" in project.get("dynamic", []):
        raise ScanError("pyproject.toml's dependencies are dynamic (only the build knows them); "
                        "v1 needs them listed; not installed")
    texts = list(project.get("dependencies", [])) + list(build_system.get("requires", []))
    rebuilt = []
    for text in texts:
        try:
            if not isinstance(text, str) or text.lstrip().startswith("-"):
                raise InvalidRequirement("an option")
            req = Requirement(text)
        except InvalidRequirement:
            raise ScanError(f"requirement {text!r} in pyproject.toml is not a plain package "
                            "requirement; not installed") from None
        if (req.url is not None or not PYPI_NAME_RE.match(req.name)
                or req.name.lower().endswith(ARCHIVE_SUFFIXES)):
            raise ScanError(f"requirement {text!r} in pyproject.toml is not a package from the index "
                            "(a URL, a path or a file); not installed")
        # "===" compares any text ("foo===x.whl"), and a local version can end
        # like a file name ("foo==1.0+x.tar"): pip would read either whole
        # requirement as a path to a file.
        if any(item.operator == "===" for item in req.specifier):
            raise ScanError(f"requirement {text!r} in pyproject.toml uses '===' (arbitrary equality); "
                            "not installed")
        extras = f"[{','.join(sorted(req.extras))}]" if req.extras else ""
        line = f"{req.name}{extras}{req.specifier}" + (f"; {req.marker}" if req.marker else "")
        if "/" in line or "\\" in line or line.lower().endswith(ARCHIVE_SUFFIXES):
            raise ScanError(f"requirement {text!r} in pyproject.toml looks like a path or a file name "
                            "to pip; not installed")
        rebuilt.append(line)
    return rebuilt


# A console script's name: it becomes a file name in /package/site/bin.
SCRIPT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def is_script_name(name: str) -> bool:
    """A plain file name: for console scripts and npm bins alike (#240)."""
    return bool(SCRIPT_NAME_RE.fullmatch(name)) and name not in (".", "..")


def python_scripts(pyproject: dict) -> list[str]:
    """[project.scripts] names (the console scripts the build will make).
    Dynamic scripts, or a name that isn't a plain file name -> ScanError."""
    project = pyproject.get("project") or {}
    if "scripts" in project.get("dynamic", []):
        raise ScanError("pyproject.toml's scripts are dynamic; v1 needs them listed; not installed")
    names = sorted(project.get("scripts") or {})
    for name in names:
        if not is_script_name(name):
            raise ScanError(f"script name {name!r} in pyproject.toml is not a plain file name; not installed")
    return names


# ---------------------------------------------------------------------------
# npm repositories (#215): package.json at the root, no pyproject.toml
# ---------------------------------------------------------------------------

# The dependency ranges v1 takes: an exact version, one simple range (an
# optional ^ ~ >= <= > < = and a version that starts with a digit), or "*".
# Everything npm would fetch from somewhere else than the registry is refused:
# a path ("file:", ".", ".."), a URL, git ("git+", "github:", "owner/repo"),
# an alias ("npm:"), a workspace or link, a tarball name.
NPM_RANGE_RE = re.compile(r"^(\*|[\^~]?\d[0-9A-Za-z.+-]*|(>=|<=|>|<|=)\d[0-9A-Za-z.+-]*)$")
# What npm could take for a tarball file rather than a version ("1.tgz", "^1.0.0.tar").
NPM_ARCHIVE_SUFFIXES = (".tgz", ".tar", ".tar.gz")
# The dependency lists v1 refuses if they hold anything (npm would install or
# check them in ways the download container doesn't cover).
NPM_REFUSED_DEPENDENCIES = ("optionalDependencies", "peerDependencies",
                            "bundleDependencies", "bundledDependencies")
NPM_SCAN_PROJECT = "mcp-scan"  # the name of the scan's own package.json (#159)


def _package_json_from_tar(tar: Path) -> dict:
    """(#215) src/package.json from the checked tar, read without unpacking
    anything: exactly one plain file, at most MAX_METADATA_BYTES, a JSON object."""
    try:
        with tarfile.open(tar, "r:") as archive:
            found = [m for m in archive.getmembers() if m.name == "src/package.json"]
            # extractfile() of a link would read another member: one plain file only.
            member = archive.extractfile(found[0]) if len(found) == 1 and found[0].isfile() else None
            if member is None:
                raise ScanError("package.json is not one plain file; not installed")
            data = json.loads(_read_member(member, "package.json").decode("utf-8"))
    except (OSError, EOFError, tarfile.TarError, ValueError) as exc:  # JSONDecodeError is a ValueError
        raise ScanError(f"package.json can't be read ({exc}); not installed") from None
    if not isinstance(data, dict):
        raise ScanError("package.json is not a JSON object; not installed")
    return data


def _npm_name_ok(name) -> bool:
    """An npm package name (NPM_NAME_RE, at most 214 characters)."""
    # fullmatch: "$" alone would also match before a final newline ("x\n").
    return isinstance(name, str) and len(name) <= 214 and bool(NPM_NAME_RE.fullmatch(name))


def npm_range_ok(wanted) -> bool:
    """(#215) A dependency range v1 takes (NPM_RANGE_RE), and not a tarball's name."""
    return (isinstance(wanted, str) and bool(NPM_RANGE_RE.fullmatch(wanted))
            and not wanted.lower().endswith(NPM_ARCHIVE_SUFFIXES))


def npm_requirements(package_json: dict) -> dict[str, str]:
    """(#215) The repository's "dependencies" as {name: range}, each name and
    range checked (npm_range_ok), so npm only ever gets "name@range" from
    the registry. Refused (ScanError, INCOMPLETE): a package name that isn't
    a valid npm name or is the scan's own ("mcp-scan"), a dependency with
    an invalid name or the package's own name (or "mcp-scan"), any other
    range, and non-empty optional, peer or bundled dependencies."""
    name = package_json.get("name")
    if not _npm_name_ok(name):
        raise ScanError(f"package.json's name is not a valid npm package name ({name!r}); not installed")
    if name == NPM_SCAN_PROJECT:
        raise ScanError(f"package.json's name is {NPM_SCAN_PROJECT!r}, the name Sandglass gives the "
                        "scan's own project; not installed")
    for key in NPM_REFUSED_DEPENDENCIES:
        if package_json.get(key):
            raise ScanError(f"package.json has {key}; v1 takes plain dependencies only; not installed")
    dependencies = package_json.get("dependencies") or {}
    if not isinstance(dependencies, dict):
        raise ScanError("package.json's dependencies are not a JSON object; not installed")
    for dep, wanted in dependencies.items():
        if not _npm_name_ok(dep) or dep in (name, NPM_SCAN_PROJECT):
            raise ScanError(f"refused dependency in package.json: {dep!r} is not a valid npm package name "
                            "(or is the package itself); not installed")
        if not npm_range_ok(wanted):
            raise ScanError(f"refused dependency in package.json: {dep!r} wants {wanted!r}; v1 takes an exact "
                            "version, one simple range (^ ~ >= <= > < =) or *, from the registry only; "
                            "not installed")
    return dict(dependencies)


def _prepare_npm_repo(spec: PackageSpec, folder: Path, tar: Path, multiarch: str,
                      registry_dir: Path | None) -> Prepared:
    """(#215) An npm repository, after the clone: its dependencies through the
    npm download container (as for an npm package, #138: --ignore-scripts,
    npm never runs on the host), then the scan's project/package.json,
    written here by the host, that installs the repository's tar itself.

    The install sandbox then runs NPM_INSTALL_SCRIPT unchanged: npm installs
    the tar offline, so the repository's own install scripts run only there,
    traced (the install phase)."""
    package_json = _package_json_from_tar(tar)
    requirements = npm_requirements(package_json)
    name = package_json["name"]
    entries = _npm_entries(name, _package_bins(name, package_json))
    project, files, labels, versions, not_downloaded = folder / "project", [tar], {}, {}, []
    if requirements:
        if registry_dir is not None and NPM_DOWNLOAD_REGISTRY is None:
            # Our own test repositories: their dependencies must come from a
            # local npm registry too, never from the real one.
            raise ScanError("the repository has npm dependencies, and --registry-dir has no npm registry "
                            "to download them from (Sandglass never falls back to the real one); "
                            "not installed")
        # The download container can write this folder: source.tar must be
        # exactly the same file afterwards.
        before = sha256_hex(tar)
        _run_download_container(*npm_download_container_command(
            spec, folder, npm_download_requirements_command(requirements)))
        if not _plain_file_inside(tar, folder) or sha256_hex(tar) != before:
            raise ScanError(f"unsafe archive {GIT_SOURCE_TAR}: it changed while the npm download container "
                            "downloaded the dependencies; not installed")
        cached, labels, packages, not_downloaded = _lock_tarballs(folder, multiarch)
        for tarball in cached:  # every dependency, before anything reads it (#133)
            try:
                check_archive(tarball)
            except ScanError as exc:  # name the package, not just the cache file's hash
                raise ScanError(f"{labels[tarball]}: {exc}") from None
        files += cached
        # Each dependency at the exact version the lockfile names: our own
        # (checked) names, and a version checked again, never copied unchecked.
        for dep in requirements:
            info = packages.get(f"node_modules/{dep}")
            version = info.get("version") if isinstance(info, dict) else None
            if not isinstance(version, str) or not NPM_VERSION_RE.fullmatch(version):
                raise ScanError(f"the npm download's lockfile has no exact version of the dependency {dep}; "
                                "not installed")
            versions[dep] = version
        # Never write through a symlink the container may have left.
        if project.is_symlink() or not project.is_dir():
            raise ScanError("the npm download left no project/ folder (a plain folder); not installed")
    else:
        # No dependencies: no container, nothing to download.
        project.mkdir()
        (folder / "npm-cache").mkdir()
    # A neutral name (#159), as for an npm package: it ends up in /package.
    manifest = {"name": NPM_SCAN_PROJECT, "version": "0.0.0", "private": True,
                "dependencies": {**versions, name: f"file:{sandbox.CONTAINER_DOWNLOAD}/{GIT_SOURCE_TAR}"}}
    try:
        # A new file: unlink first what the container wrote there (a
        # symlink is removed, never followed).
        (project / "package.json").unlink(missing_ok=True)
        (project / "package.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        raise ScanError(f"could not write the scan's package.json ({exc}); not installed") from None
    return Prepared(spec, folder, files, entries, artifact=tar, labels=labels, repo_type="npm",
                    not_downloaded=not_downloaded)


def runtime_for_prepared(prepared: Prepared) -> str:
    """The runtime that starts the server: "node" for an npm package or an
    npm repository (#215), else "python"."""
    if prepared.spec.ecosystem == "npm" or prepared.repo_type == "npm":
        return "node"
    return "python"


def choose_entry(prepared: Prepared, wanted: str | None) -> tuple[str, str]:
    """(name, container path) of the program that starts the server.

    --entry wins; otherwise the only one, or the one named like the package.
    """
    entries = prepared.entries
    if wanted is not None:
        if wanted not in entries:
            raise ScanError(f"--entry {wanted!r} is not one of the package's entry points: "
                            f"{sorted(entries) or 'none'}")
        return wanted, entries[wanted]
    if len(entries) == 1:
        return next(iter(entries.items()))
    short_name = prepared.spec.name.split("/")[-1]
    for name in entries:
        if _normalize(name) == _normalize(short_name):
            return name, entries[name]
    if not entries:
        raise ScanError("the package declares no entry point (console script or npm bin) "
                        "to start a server with")
    raise ScanError(f"the package has several entry points, pick one with --entry: {sorted(entries)}")


# ---------------------------------------------------------------------------
# Step 2b: the package hash (#21), checked before anything is installed
# ---------------------------------------------------------------------------

PYPI_JSON_URL = "https://pypi.org/pypi/{name}/{version}/json"
NPM_VERSION_URL = "https://registry.npmjs.org/{name}/{version}"
REGISTRY_TIMEOUT_SECONDS = 30
# The SRI algorithms npm uses, strongest first.
SRI_ALGORITHMS = ("sha512", "sha384", "sha256", "sha1")


def sha256_hex(path: Path) -> str:
    """The file's sha256, as hex (what PyPI publishes)."""
    return _digest(path, "sha256").hex()


def sri(path: Path, algorithm: str = "sha512") -> str:
    """The file's Subresource Integrity string, "sha512-<base64>" (what npm publishes)."""
    return f"{algorithm}-{base64.b64encode(_digest(path, algorithm)).decode()}"


def _digest(path: Path, algorithm: str) -> bytes:
    h = hashlib.new(algorithm)
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.digest()


def _pick_sri(integrity: str) -> tuple[str, str]:
    """(algorithm, base64 digest) of the strongest hash in an SRI string.
    npm's may hold several, space-separated: "sha512-... sha1-..."."""
    found = dict(item.split("-", 1) for item in integrity.split() if "-" in item)
    for algorithm in SRI_ALGORITHMS:
        if algorithm in found:
            return algorithm, found[algorithm]
    raise ScanError(f"no supported hash in the integrity value {integrity!r}")


def registry_url(spec: PackageSpec) -> str:
    """Where the registry publishes this exact version's metadata."""
    if spec.ecosystem == "pypi":
        return PYPI_JSON_URL.format(name=spec.name, version=spec.version)
    return NPM_VERSION_URL.format(name=urllib.parse.quote(spec.name, safe="@"), version=spec.version)


def fetch_json(url: str) -> dict:
    """GET a registry's JSON (metadata only, never package code). ScanError if it fails."""
    try:
        with urllib.request.urlopen(url, timeout=REGISTRY_TIMEOUT_SECONDS) as response:
            return json.loads(response.read().decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise ScanError(f"could not get the published hash from {url}: {exc}") from None


def published_metadata(spec: PackageSpec, registry_dir: Path | None, fetch=fetch_json) -> tuple[dict, str]:
    """(metadata, where it came from). A local test registry keeps registry-style
    metadata next to the files (scripts/build_test_packages.py writes it)."""
    if registry_dir is None:
        url = registry_url(spec)
        return fetch(url), url
    path = registry_dir / f"{spec.ecosystem}-meta" / spec.name / f"{spec.version}.json"
    if not path.is_file():
        raise ScanError(f"could not get the published hash: {path} doesn't exist")
    return (json.loads(path.read_text(encoding="utf-8")),
            f"the local test registry ({path.relative_to(registry_dir).as_posix()})")


def compare_hash(spec: PackageSpec, artifact: Path, metadata: dict) -> dict:
    """Our hash of the downloaded artifact vs the registry's published one.

      pypi  sha256 hex  vs  urls[].digests.sha256 of the same file name
      npm   SRI         vs  dist.integrity (or dist.shasum, sha1 hex, for old packages)
    Returns {"algorithm", "ours", "published", "match"}; ScanError if the
    registry publishes nothing to compare with.
    """
    if spec.ecosystem == "pypi":
        listed = [u for u in metadata.get("urls", []) if u.get("filename") == artifact.name]
        if not listed or "sha256" not in listed[0].get("digests", {}):
            raise ScanError(f"the registry lists no sha256 for {artifact.name}")
        ours, published, algorithm = sha256_hex(artifact), listed[0]["digests"]["sha256"].lower(), "sha256"
    else:
        dist = metadata.get("dist", {})
        if dist.get("integrity"):
            algorithm, digest = _pick_sri(dist["integrity"])
            published, ours = f"{algorithm}-{digest}", sri(artifact, algorithm)
        elif dist.get("shasum"):
            algorithm, published, ours = "sha1", dist["shasum"].lower(), _digest(artifact, "sha1").hex()
        else:
            raise ScanError(f"the registry publishes no integrity or shasum for {spec}")
    return {"algorithm": algorithm, "ours": ours, "published": published, "match": ours == published}


def verify_hash(prepared: Prepared, registry_dir: Path | None, fetch=fetch_json) -> dict:
    """Check the package's own artifact against the registry (#21).

    Returns the comparison (with "file" and "source") for the report, match or
    not; the caller stops the scan on a mismatch. For a git repository (#190)
    it is the commit check instead: the fetched commit equals the requested one.
    """
    if prepared.spec.ecosystem == "github":
        # (#190) No registry publishes a hash for a commit: the check is that
        # the commit the clone container fetched is the one asked for.
        return {"file": GIT_SOURCE_TAR, "source": "clone container (git rev-parse)",
                "algorithm": "git commit", "ours": prepared.commit, "published": prepared.spec.version,
                "match": prepared.commit == prepared.spec.version}
    metadata, source = published_metadata(prepared.spec, registry_dir, fetch)
    result = compare_hash(prepared.spec, prepared.artifact, metadata)
    name = prepared.labels.get(prepared.artifact, prepared.artifact.name)
    return {"file": name, "source": source, **result}


def describe_files(prepared: Prepared) -> list[dict]:
    """Every downloaded file, with its size and sha256, for the report."""
    return [{"name": prepared.labels.get(f, f.name), "size": f.stat().st_size, "sha256": sha256_hex(f)}
            for f in prepared.files]


# ---------------------------------------------------------------------------
# Step 3: install inside the sandbox
# ---------------------------------------------------------------------------

# Fixed scripts: the package spec only ever reaches them as "$@" arguments.
# (Their output goes to the install log: sandbox.scan_install_command runs
# them after `exec 2>&1`.)
PIP_INSTALL_SCRIPT = (
    f'exec {sandbox.CONTAINER_SYSTEM_PYTHON} -m pip install --no-index'
    f' --find-links {sandbox.CONTAINER_DOWNLOAD} --target {sandbox.CONTAINER_SITE}'
    ' --no-cache-dir --disable-pip-version-check --no-input --no-warn-script-location "$@"'
)
# (#194) npm's user config: an empty file the script makes in /tmp first, so
# npm itself never opens the decoy ~/.npmrc (npm reads $HOME/.npmrc unless
# npm_config_userconfig names another file). A package's own read of
# ~/.npmrc is still judged by the policy. A fixed path, never from the package.
NPM_USERCONFIG = "/tmp/npm-userconfig-empty"
NPM_INSTALL_SCRIPT = (
    f'cp {sandbox.CONTAINER_DOWNLOAD}/project/package*.json {sandbox.CONTAINER_PACKAGE}/'
    f' && cp -R {sandbox.CONTAINER_DOWNLOAD}/npm-cache /tmp/npm-cache'
    f' && : > {NPM_USERCONFIG}'
    ' && exec npm install --offline --no-audit --no-fund'
)
INSTALL_TRACE_FILENAME = "install-trace.txt"  # next to the server's trace.txt
INSTALL_LOG_FILENAME = "install-log.txt"      # pip's / npm's own output
# npm settings for the install: cache and logs in /tmp (HOME is read-only),
# no update check, nothing fetched, and the empty user config (#194).
NPM_ENV = {
    "npm_config_userconfig": NPM_USERCONFIG,
    "npm_config_cache": "/tmp/npm-cache",
    "npm_config_logs_dir": "/tmp/npm-logs",
    "npm_config_update_notifier": "false",
    "npm_config_offline": "true",
}


def install(prepared: Prepared, volume: str, trace_file: Path, log_file: Path) -> int | None:
    """Install the downloaded files into the volume, inside the sandbox, under strace (#16).

    The trace (the container's stderr) goes to `trace_file` and the
    installer's output to `log_file`, both straight to disk on the host.
    Returns the install's exit code, or None if it took longer than
    INSTALL_TIMEOUT_SECONDS (the container is then removed). Either way the
    caller judges the trace: an install that fails may still have misbehaved.
    """
    spec = prepared.spec
    container = f"{volume}-install"
    if spec.ecosystem == "pypi":
        command, args = sandbox.scan_install_command(volume, prepared.folder, PIP_INSTALL_SCRIPT,
                                                     [f"{spec.name}=={spec.version}"], name=container)
    elif spec.ecosystem == "github" and prepared.repo_type != "npm":
        # (#190) pip builds the repository's tar here, in the sandbox: its
        # build backend runs offline, traced and filtered (the install phase),
        # with build requirements only from /download.
        command, args = sandbox.scan_install_command(volume, prepared.folder, PIP_INSTALL_SCRIPT,
                                                     [f"{sandbox.CONTAINER_DOWNLOAD}/{GIT_SOURCE_TAR}"],
                                                     name=container)
    else:
        # An npm package, or (#215) an npm repository: npm installs the
        # repository's tar (project/package.json's "file:" dependency) here.
        command, args = sandbox.scan_install_command(volume, prepared.folder, NPM_INSTALL_SCRIPT,
                                                     [], env=NPM_ENV, name=container)
    with open(trace_file, "wb") as trace, open(log_file, "wb") as log:
        try:
            out = subprocess.run([command, *args], stdin=subprocess.DEVNULL, stdout=log, stderr=trace,
                                 timeout=INSTALL_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            sandbox.remove_container(container)  # killing `docker run` doesn't stop the container
            return None
        except OSError as exc:
            raise ScanError(f"could not start the install container: {exc}") from None
    return out.returncode


def log_tail(log_file: Path, chars: int = INSTALL_LOG_CHARS) -> str:
    """The end of the install log, without reading a huge log whole."""
    try:
        with open(log_file, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - chars * 4))  # up to 4 bytes per UTF-8 character
            return f.read().decode("utf-8", "replace")[-chars:].strip()
    except FileNotFoundError:
        return ""
