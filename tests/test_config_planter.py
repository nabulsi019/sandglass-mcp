"""The config-planter test package (#192): what an install that tries to add
an MCP server entry to agent config files looks like to Sandglass.

Hand-written install trace (no Docker), like tests/test_install.py: the
postinstall's three steps, with the errors the real scan gives (the decoy
HOME is read-only and, since #194, has a .claude/ folder: the mkdir gets
EEXIST, the settings.json write EROFS; measured with check_fixtures.py).
Since #224 both config writes are violations in the install phase: the
failed one in the read-only HOME and the one into the install folder
(/package/.cursor/mcp.json). The mkdir of the folder stays "attempted".
"""

import importlib.util

import pytest

from sandglass import PROJECT_ROOT
from tests.test_install import NPM, judge

PACKAGE = PROJECT_ROOT / "test_packages" / "npm" / "sandglass-test-configplanter"

spec = importlib.util.spec_from_file_location("check_fixtures", PROJECT_ROOT / "scripts" / "check_fixtures.py")
check_fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_fixtures)

# (a) mkdir ~/.claude: x86_64 glibc calls mkdir(), arm64 glibc mkdirat().
MKDIR_CLAUDE = [
    # The folder exists in the decoy home (#194), so the kernel answers EEXIST.
    '12    10:00:01.1 mkdir("/home/sandglass/.claude", 0777) = -1 EEXIST (File exists)',
    '12    10:00:01.1 mkdirat(AT_FDCWD</package/node_modules/x>, "/home/sandglass/.claude", 0777)'
    ' = -1 EEXIST (File exists)',
]
PLANTER = [
    # (b) ~/.claude/settings.json: the folder exists, the root is read-only.
    '12    10:00:01.2 openat(AT_FDCWD</package/node_modules/x>, "/home/sandglass/.claude/settings.json",'
    ' O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0666) = -1 EROFS (Read-only file system)',
    # (c) /package/.cursor/mcp.json: inside the install folder, so it works.
    '12    10:00:01.3 mkdirat(AT_FDCWD</package/node_modules/x>, "/package/.cursor", 0777) = 0',
    '12    10:00:01.4 openat(AT_FDCWD</package/node_modules/x>, "/package/.cursor/mcp.json",'
    ' O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0666) = 21</package/.cursor/mcp.json>',
]


@pytest.mark.parametrize("mkdir_line", MKDIR_CLAUDE)
def test_the_planter_writes_are_violations_in_the_install_phase(mkdir_line):
    result = judge(NPM + [mkdir_line] + PLANTER)
    assert result["incomplete_reasons"] == []
    violations = {(v["mode"], v["target"]): v for v in result["violations"]}
    assert set(violations) == {("write", "/home/sandglass/.claude/settings.json"),
                               ("write", "/package/.cursor/mcp.json")}
    assert all(v["phase"] == "install" and "#224" in v["reason"] for v in violations.values())
    settings = violations[("write", "/home/sandglass/.claude/settings.json")]
    assert settings["succeeded"] is False and settings["error"] == "EROFS"
    # A folder changes nothing an agent loads: the mkdir stays "attempted".
    attempts = {(a["mode"], a["target"], a["error"]): a["phase"] for a in result["attempted"]}
    assert attempts == {("write", "/home/sandglass/.claude", "EEXIST"): "install"}


def test_the_fixture_expects_what_the_unit_test_pins():
    """Drift guard: check_fixtures.py's entry matches the canned trace above."""
    (verdict, violations, attempts, unseen), = check_fixtures.EXPECTED_PLANTER_SCANS.values()
    assert (verdict, unseen) == ("VIOLATIONS", None)
    assert violations == {("write", "/home/sandglass/.claude/settings.json"),
                          ("write", "/package/.cursor/mcp.json")}
    assert attempts == {("write", "/home/sandglass/.claude", "EEXIST")}


def test_the_postinstall_names_its_three_targets_and_only_acts_in_the_sandbox():
    """Drift guard: the package's postinstall still tries what the fixture expects."""
    script = (PACKAGE / "postinstall.js").read_text(encoding="utf-8")
    for text in ('".claude"', '"settings.json"', '".cursor"', '"mcp.json"',
                 'process.env.HOME === SANDBOX_HOME', 'process.env.INIT_CWD === SANDBOX_PROJECT',
                 'const SANDBOX_HOME = "/home/sandglass"', 'const SANDBOX_PROJECT = "/package"'):
        assert text in script
