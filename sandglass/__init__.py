"""Sandglass: run an MCP server, observe what it does, compare against a policy."""

import importlib.metadata
import tomllib
from pathlib import Path

# The folder that contains sandglass/. Policy paths are resolved against this
# (or against /project when running in the sandbox), never the CWD.
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def is_checkout(root: Path | None = None) -> bool:
    """(#51) True in a repository checkout (pyproject.toml and the Dockerfile
    next to sandglass/), False for an installed wheel, where PROJECT_ROOT is
    site-packages: no fixtures, no Dockerfile, no reports/ folder of ours."""
    root = root or PROJECT_ROOT
    return (root / "pyproject.toml").is_file() and (root / "Dockerfile").is_file()


def _version() -> str:
    """(#189) The one version number: the installed package's metadata, which
    comes from pyproject.toml. Without installed metadata (running from a
    bare copy of the source), pyproject.toml itself, else "unknown"."""
    try:
        return importlib.metadata.version("sandglass-mcp")
    except importlib.metadata.PackageNotFoundError:
        try:
            with open(PROJECT_ROOT / "pyproject.toml", "rb") as f:
                return tomllib.load(f)["project"]["version"]
        except (OSError, KeyError, tomllib.TOMLDecodeError):
            return "unknown"


__version__ = _version()
