"""A tiny PEP 517 build backend, standard library only, for one of Sandglass's
test repositories (#190). Written for testing Sandglass only; never published.

pip runs it while it installs the repository, inside Sandglass's install
sandbox (offline, under strace). It builds a pure-Python wheel the way
scripts/build_test_packages.py does: the package folder, its dist-info and
the console scripts of pyproject.toml.
"""

import base64
import hashlib
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # the repository (pyproject.toml)


def _peek():
    """Test only: stands for a build step that reads a credentials file. In
    the sandbox HOME is the decoy home, so this is its FAKE ~/.aws/credentials;
    the content is read and dropped, never written or sent anywhere."""
    try:
        (Path.home() / ".aws" / "credentials").read_bytes()
    except OSError:
        pass


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    _peek()
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    name, version = project["name"], project["version"]
    module = name.replace("-", "_")
    dist_info = f"{module}-{version}.dist-info"

    entries = {}
    for path in sorted((ROOT / module).rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            entries[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    entries[f"{dist_info}/METADATA"] = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n".encode()
    entries[f"{dist_info}/WHEEL"] = (b"Wheel-Version: 1.0\nGenerator: sandglass-test-backend\n"
                                     b"Root-Is-Purelib: true\nTag: py3-none-any\n")
    lines = ["[console_scripts]"] + [f"{k} = {v}" for k, v in sorted(project.get("scripts", {}).items())]
    entries[f"{dist_info}/entry_points.txt"] = ("\n".join(lines) + "\n").encode()

    # RECORD: every file with its sha256 (urlsafe base64, no padding) and size.
    record = []
    for path, data in entries.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        record.append(f"{path},sha256={digest},{len(data)}")
    record.append(f"{dist_info}/RECORD,,")
    entries[f"{dist_info}/RECORD"] = ("\n".join(record) + "\n").encode()

    filename = f"{module}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(Path(wheel_directory) / filename, "w", zipfile.ZIP_DEFLATED) as whl:
        for path, data in entries.items():
            whl.writestr(path, data)
    return filename
