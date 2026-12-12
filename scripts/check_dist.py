"""Check what `uv build` made, before anything is installed or published (#51).

    uv build
    python3 scripts/check_dist.py dist                    # on a PR (package.yml)
    python3 scripts/check_dist.py dist --require-digest   # on a tag (pypi.yml)

Standard library only, so it runs on the runner's own Python. Checks:
- exactly one wheel and one sdist, both of pyproject.toml's version;
- the wheel has what an installed `sandglass scan` needs: every policy
  template (as sandglass/policy_templates/), every runtime baseline, the four
  helpers the image's copies are compared with (launcher, sink, relay, DNS
  recorder) and image_digests.json;
- the sdist has none of the test servers or the decoy home (fake keys);
- with --require-digest: the wheel's image_digests.json has an entry for
  this version, so no wheel ships without its image digest. On PRs it is
  skipped: digests are added only at release time (docs/release.md).
Prints every problem and exits 1 if there is any, else exits 0.
"""

import argparse
import json
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# What the wheel must contain besides the templates and baselines.
HELPERS = ("launcher.py", "netsink.py", "stdin_relay.py", "dnssink.py")
# Parts of a path that must never be in the sdist.
SDIST_FORBIDDEN = ("test_servers/", "decoy_home", "test_packages/", "tests/")


def project_version() -> str:
    with open(ROOT / "pyproject.toml", "rb") as f:
        return tomllib.load(f)["project"]["version"]


def problems(dist: Path, version: str, require_digest: bool) -> list[str]:
    """Every problem found in dist/ (empty: all good)."""
    wheels = sorted(dist.glob("*.whl"))
    sdists = sorted(dist.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        return [f"expected one wheel and one sdist in {dist}, found {len(wheels)} and {len(sdists)}"]
    found = []
    stem = f"sandglass_mcp-{version}"
    if not wheels[0].name.startswith(f"{stem}-"):
        found.append(f"wheel {wheels[0].name} isn't version {version}")
    if sdists[0].name != f"{stem}.tar.gz":
        found.append(f"sdist {sdists[0].name} isn't version {version}")

    # The wheel: what an installed `sandglass scan` reads.
    with zipfile.ZipFile(wheels[0]) as wheel:
        names = set(wheel.namelist())
        wanted = [f"sandglass/policy_templates/{p.name}" for p in sorted((ROOT / "policies/templates").glob("*.yaml"))]
        wanted += [f"sandglass/baselines/{p.name}" for p in sorted((ROOT / "sandglass/baselines").glob("*.yaml"))]
        wanted += [f"sandglass/{name}" for name in HELPERS] + ["sandglass/image_digests.json"]
        found += [f"the wheel has no {name}" for name in wanted if name not in names]
        if require_digest and "sandglass/image_digests.json" in names:
            digests = json.loads(wheel.read("sandglass/image_digests.json"))
            if not digests.get(version):
                found.append(f"the wheel's image_digests.json has no digest for {version} "
                             "(record it first, docs/release.md step 3)")

    # The sdist: nothing but the package's own source.
    with tarfile.open(sdists[0]) as sdist:
        for member in sdist.getnames():
            found += [f"the sdist contains {member}" for part in SDIST_FORBIDDEN if part in member]
    return found


def main() -> None:
    parser = argparse.ArgumentParser(description="Check the wheel and sdist that `uv build` made.")
    parser.add_argument("dist", type=Path, help="the folder uv build wrote (dist)")
    parser.add_argument("--require-digest", action="store_true",
                        help="fail unless image_digests.json has this version (release only)")
    args = parser.parse_args()
    version = project_version()
    found = problems(args.dist, version, args.require_digest)
    for problem in found:
        print(f"::error::{problem}")
    if found:
        sys.exit(1)
    print(f"dist/ OK for {version}" + (" (with its image digest)" if args.require_digest else ""))


if __name__ == "__main__":
    main()
