"""`sandglass scan github:<owner>/<repo>@<commit>` (#190: Python repositories;
#215: npm repositories).

No Docker and no network: the clone container is never started here (its
`docker run` arguments are checked, and its output is faked in a temp
folder), and no repository is ever fetched. The end-to-end scans of our own
test repositories are in scripts/check_fixtures.py (EXPECTED_GIT_SCANS).
"""

import gzip
import importlib.util
import io
import json
import shutil
import tarfile
from pathlib import Path

import pytest

from sandglass import PROJECT_ROOT, client, compare, launcher, sandbox, scan, serve
from sandglass.scan import PackageSpec, ScanError, SpecError, parse_spec
from tests.test_scan import build_test_packages

COMMIT = "7dd9b0ea4a2d3755f8a3fc2389b8708a1ebbd39a"
SPEC = parse_spec(f"github:sandglass-test/notes-repo@{COMMIT}")
POLICY = PROJECT_ROOT / "policies" / "templates" / "read_only_folder.v1.yaml"

PYPROJECT = b"""
[build-system]
requires = []
build-backend = "backend"
backend-path = ["_build"]

[project]
name = "x"
version = "1.0.0"
dependencies = []

[project.scripts]
x-server = "x.server:main"
"""


def _value(args, flag):
    """Every value given to a flag ("--user", "-v", ...)."""
    return [args[i + 1] for i, arg in enumerate(args) if arg == flag]


# --- spec parsing ----------------------------------------------------------------------

@pytest.mark.parametrize("text, expected", [
    (f"github:sandglass-test/notes-repo@{COMMIT}", PackageSpec("github", "sandglass-test/notes-repo", COMMIT)),
    (f"github:A-b/x.y_z@{COMMIT}", PackageSpec("github", "A-b/x.y_z", COMMIT)),
])
def test_valid_github_specs(text, expected):
    assert parse_spec(text) == expected


@pytest.mark.parametrize("text, message", [
    ("github:owner/repo@main", "not a full commit hash"),            # a branch
    ("github:owner/repo@v1.2.3", "not a full commit hash"),          # a tag
    ("github:owner/repo@7dd9b0e", "not a full commit hash"),         # a short hash
    (f"github:owner/repo@{COMMIT.upper()}", "not a full commit hash"),
    (f"github:owner/repo@{COMMIT}0", "not a full commit hash"),       # 41 characters
    ("github:owner/repo", "missing @<commit>"),
    ("github:owner/repo@", "missing @<commit>"),
    (f"github:a/b/c@{COMMIT}", "not a GitHub <owner>/<repo>"),
    (f"github:repo@{COMMIT}", "not a GitHub <owner>/<repo>"),
    (f"github:owner/.@{COMMIT}", "not a GitHub <owner>/<repo>"),
    (f"github:owner/..@{COMMIT}", "not a GitHub <owner>/<repo>"),
    (f"github:-owner/repo@{COMMIT}", "not a GitHub <owner>/<repo>"),
    (f"github:owner/re po@{COMMIT}", "not a GitHub <owner>/<repo>"),
    (f"github:{'a' * 40}/repo@{COMMIT}", "not a GitHub <owner>/<repo>"),
    (f"gitlab:owner/repo@{COMMIT}", "github:<owner>/<repo>@<40-hex commit>"),
])
def test_malformed_github_specs_are_refused(text, message):
    with pytest.raises(SpecError, match=message):
        parse_spec(text)


def test_github_slug_is_file_name_safe():
    assert SPEC.slug == f"github_sandglass-test-notes-repo_{COMMIT}"


@pytest.mark.parametrize("argv", [
    ["github:owner/repo@main", "--policy", str(POLICY)],
    ["github:owner/repo@abc1234", "--policy", str(POLICY)],
])
def test_a_branch_or_short_hash_is_a_usage_error(argv, monkeypatch, capsys):
    monkeypatch.setattr(client, "run_scan", lambda *a, **k: pytest.fail("the scan must not start"))
    with pytest.raises(SystemExit) as exit_info:
        client.scan_main(argv)
    assert exit_info.value.code == 2
    assert "not a full commit hash" in capsys.readouterr().err


def test_diff_refuses_github_specs_in_v1(monkeypatch, capsys):
    monkeypatch.setattr(client, "run_diff", lambda *a, **k: pytest.fail("the scans must not start"))
    with pytest.raises(SystemExit) as exit_info:
        client.diff_main([f"github:o/r@{COMMIT}", f"github:o/r@{'1' * 40}", "--policy", str(POLICY)])
    assert exit_info.value.code == 2
    assert "doesn't take github: specs" in capsys.readouterr().err


# --- the clone container's command line ------------------------------------------------

def _clone_args(tmp_path, registry_dir=None):
    return scan.git_clone_container_command(SPEC, tmp_path, registry_dir)[1]


def test_clone_container_is_hardened(tmp_path):
    args = _clone_args(tmp_path)
    assert args[:2] == ["run", "--rm"]
    assert _value(args, "--user") == ["10001:10001"]
    assert _value(args, "--group-add") == [str(tmp_path.stat().st_gid)]
    assert "--read-only" in args
    assert _value(args, "--cap-drop") == ["ALL"]
    assert _value(args, "--security-opt") == ["no-new-privileges"]
    assert "--privileged" not in args and "--cap-add" not in args
    assert not any("seccomp=unconfined" in arg for arg in args)
    assert _value(args, "--tmpfs") == ["/tmp:rw,noexec,nosuid,size=1g"]


def test_clone_container_mounts_only_the_temp_folder(tmp_path):
    args = _clone_args(tmp_path)
    assert _value(args, "-v") == [f"{tmp_path}:/out"]  # exactly one mount
    assert "--mount" not in args and "--volume" not in args
    assert not any(str(PROJECT_ROOT) in arg for arg in args)
    assert "HOME=/tmp/home" in _value(args, "-e")


def test_clone_container_network_and_git_settings(tmp_path):
    # GitHub over https, on Docker's bridge.
    args = _clone_args(tmp_path)
    assert _value(args, "--network") == ["bridge"]
    env = _value(args, "-e")
    for setting in ("GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0",
                    "GIT_LFS_SKIP_SMUDGE=1", "GIT_ALLOW_PROTOCOL=https"):
        assert setting in env
    assert args[-2:] == ["https://github.com/sandglass-test/notes-repo.git", COMMIT]
    # The local test repository: file:// and no network at all.
    local = _clone_args(tmp_path, registry_dir=tmp_path)
    assert _value(local, "--network") == ["none"]
    assert "GIT_ALLOW_PROTOCOL=file" in _value(local, "-e")
    assert local[-2:] == ["file:///out/src.git", COMMIT]


def test_the_whole_clone_runs_behind_the_syscall_filter(tmp_path):
    args = _clone_args(tmp_path)
    command = args[args.index(sandbox.IMAGE) + 1:]
    # (#268) In the mode that starts nothing if the filter isn't active.
    assert command[:4] == sandbox.filtered([], or_stop=True)
    assert launcher.FILTER_OR_STOP in command
    # Then the fixed script, as an argv list; the URL and the commit only as its "$1" "$2".
    assert command[4:8] == ["/bin/sh", "-c", scan.GIT_CLONE_SCRIPT, "clone"]
    assert command[8:] == ["https://github.com/sandglass-test/notes-repo.git", COMMIT]
    assert COMMIT not in scan.GIT_CLONE_SCRIPT and "github.com" not in scan.GIT_CLONE_SCRIPT


def test_clone_hardening_matches_the_npm_download_container(tmp_path):
    """The clone container's flags are the npm container's, but for
    the named differences: less memory and a smaller /tmp (#266), and a limit
    on the size of a file it writes (#261)."""
    npm = scan.npm_download_container_command(parse_spec("npm:sandglass-test-notes@1.0.0"), tmp_path)[1]
    clone = _clone_args(tmp_path)

    def flags(args):
        """(flag, value) pairs before the image, without the per-scan ones."""
        options = args[:args.index(sandbox.IMAGE)]
        pairs, i = set(), 0
        while i < len(options):
            if options[i] in ("--name", "-e"):
                i += 2  # the name and the environment differ by design
            elif i + 1 < len(options) and not options[i + 1].startswith("-"):
                pairs.add((options[i], options[i + 1]))
                i += 2
            else:
                pairs.add((options[i], None))
                i += 1
        return pairs
    differences = {("--tmpfs", "/tmp:rw,noexec,nosuid,size=4g"): ("--tmpfs", "/tmp:rw,noexec,nosuid,size=1g"),
                   ("--memory", "6g"): ("--memory", "4g"), ("--memory-swap", "6g"): ("--memory-swap", "4g")}
    expected = {differences.get(pair, pair) for pair in flags(npm)}
    assert flags(clone) == expected | {("--ulimit", f"fsize={501 * 1024 * 1024}")}
    # Just over what check_archive accepts, so its own reason is the usual one.
    assert sandbox.GIT_CLONE_MAX_FILE_BYTES == scan.MAX_ARCHIVE_BYTES + 1024 * 1024
    assert _value(npm, "-e")[0] == _value(clone, "-e")[0] == "HOME=/tmp/home"


def test_clone_script_never_runs_hooks_submodules_or_filters():
    script = scan.GIT_CLONE_SCRIPT
    assert "--no-recurse-submodules" in script and "fetch.recurseSubmodules=false" in script
    assert "core.hooksPath=/dev/null" in script and "--depth 1" in script and "--no-tags" in script
    assert "* -export-ignore -export-subst -filter -ident" in script
    assert 'git archive --format=tar --prefix=src/ -o /out/source.tar "$2"' in script
    assert '[ "$got" = "$2" ] || exit 3' in script
    assert script.startswith("umask 007;") and "o-w" in script
    # git works in its own tmpfs; only commit.txt and source.tar are written to /out.
    assert "cd /tmp/repo" in script
    assert "directory = /out/src.git" in script  # the file:// test path only


# --- the host's side: the clone's output ---------------------------------------------

def _tar(members: dict[str, bytes | tuple]) -> bytes:
    """A tar of {name: content} or {name: ("symlink", target)}."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            if isinstance(data, tuple):
                info.type, info.linkname = tarfile.SYMTYPE, data[1]
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _fake_clone(monkeypatch, tar: bytes, commit: str = COMMIT, extra: str | None = None):
    """Replace the clone container: it writes commit.txt and source.tar (and `extra`)."""
    def run(spec, docker, args):
        out = Path(_value(args, "-v")[0].rsplit(":/out", 1)[0])  # the one mount
        (out / "commit.txt").write_text(commit + "\n")
        (out / "source.tar").write_bytes(tar)
        if extra:
            (out / extra).write_text("x")
    monkeypatch.setattr(scan, "_run_clone_container", run)


def test_a_clean_repository_is_prepared(monkeypatch, tmp_path):
    _fake_clone(monkeypatch, _tar({"src/pyproject.toml": PYPROJECT, "src/x/__init__.py": b""}))
    prepared = scan.download(SPEC, tmp_path, "x86_64-linux-gnu", None)
    assert prepared.files == [tmp_path / "source.tar"] and prepared.artifact == tmp_path / "source.tar"
    assert prepared.entries == {"x-server": "/package/site/bin/x-server"}
    assert prepared.commit == COMMIT
    h = scan.verify_hash(prepared, None, fetch=lambda url: pytest.fail("no registry for a commit"))
    assert h == {"file": "source.tar", "source": "clone container (git rev-parse)", "algorithm": "git commit",
                 "ours": COMMIT, "published": COMMIT, "match": True}
    mode = tmp_path.stat().st_mode
    assert mode & 0o002 == 0 and mode & 0o020 and mode & 0o2000  # o-w, g+w, setgid


def test_a_mismatched_commit_fails_the_commit_check(monkeypatch, tmp_path):
    _fake_clone(monkeypatch, _tar({"src/pyproject.toml": PYPROJECT}), commit="1" * 40)
    prepared = scan.download(SPEC, tmp_path, "x86_64-linux-gnu", None)
    assert scan.verify_hash(prepared, None)["match"] is False


@pytest.mark.parametrize("commit", ["main", COMMIT[:7], COMMIT.upper(), ""])
def test_commit_txt_must_be_40_hex(monkeypatch, tmp_path, commit):
    _fake_clone(monkeypatch, _tar({"src/pyproject.toml": PYPROJECT}), commit=commit)
    with pytest.raises(ScanError, match="doesn't hold a commit hash"):
        scan.download(SPEC, tmp_path, "x86_64-linux-gnu", None)


def test_the_clone_may_leave_nothing_else(monkeypatch, tmp_path):
    _fake_clone(monkeypatch, _tar({"src/pyproject.toml": PYPROJECT}), extra="node_modules")
    with pytest.raises(ScanError, match="left .*node_modules"):
        scan.download(SPEC, tmp_path, "x86_64-linux-gnu", None)


def test_source_tar_must_be_a_plain_file(monkeypatch, tmp_path):
    def run(spec, docker, args):
        (tmp_path / "commit.txt").write_text(COMMIT)
        (tmp_path / "source.tar").symlink_to("/etc/passwd")
    monkeypatch.setattr(scan, "_run_clone_container", run)
    with pytest.raises(ScanError, match="must be plain files"):
        scan.download(SPEC, tmp_path, "x86_64-linux-gnu", None)


@pytest.mark.parametrize("members, message", [
    ({"src/pyproject.toml": PYPROJECT, "src/link": ("symlink", "../../../home/user/.aws/credentials")},
     "symlink leading outside the archive"),
    ({"src/pyproject.toml": PYPROJECT, "src/../../escaped.txt": b"x"}, 'a ".." component'),
    ({"/etc/x": b"x", "src/pyproject.toml": PYPROJECT}, "an absolute path"),
])
def test_an_unsafe_tar_is_refused_before_pyproject_is_read(monkeypatch, tmp_path, members, message):
    _fake_clone(monkeypatch, _tar(members))
    monkeypatch.setattr(scan, "_pyproject_from_tar", lambda tar: pytest.fail("read before the check"))
    with pytest.raises(ScanError, match=message):
        scan.download(SPEC, tmp_path, "x86_64-linux-gnu", None)


@pytest.mark.parametrize("members, message", [
    # (#215) neither file at the root; a package.json makes an npm repository now
    ({"src/setup.py": b""}, "no pyproject.toml or package.json at the repository's root; not installed"),
    ({"src/package.json": b"{}"}, "package.json's name is not a valid npm package name"),
    ({"src/pyproject.toml": ("symlink", "other.toml"), "src/other.toml": PYPROJECT}, "not one plain file"),
    ({"src/pyproject.toml": b"[project\n"}, "can't be read"),
])
def test_a_repository_without_a_readable_pyproject_is_refused(monkeypatch, tmp_path, members, message):
    _fake_clone(monkeypatch, _tar(members))
    with pytest.raises(ScanError, match=message):
        scan.download(SPEC, tmp_path, "x86_64-linux-gnu", None)


# --- pyproject.toml: requirements and scripts ---------------------------------------

def _pyproject(dependencies=(), requires=(), dynamic=(), scripts=None, build_system=True):
    data = {"project": {"name": "x", "version": "1", "dependencies": list(dependencies),
                        "dynamic": list(dynamic), "scripts": scripts or {"x": "x:main"}}}
    if build_system:
        data["build-system"] = {"requires": list(requires), "build-backend": "b"}
    return data


@pytest.mark.parametrize("requirement", [
    ".", "../x", "/etc", "x.whl", "x.tar.gz", "x.zip", "file:x", "pkg @ https://example.com/pkg.whl",
    "pkg@git+https://example.com/x", "--index-url x", "-r requirements.txt", "-e .", "x==1 --hash=sha256:00",
    "", 42,
    # (review) a version that makes the whole line look like a file to pip
    "foo==1.0+x.tar", "foo!=1.0+a.zip", "foo===x.whl", "foo===/tmp/evil.whl", "foo==1.0+x.whl",
    "foo===1.0", "FOO==1.0+X.WHL",
])
def test_unsafe_requirements_are_refused(requirement):
    for where in ({"dependencies": [requirement]}, {"requires": [requirement]}):
        with pytest.raises(ScanError, match="not installed"):
            scan.python_requirements(_pyproject(**where))


def test_requirements_are_rebuilt_from_their_parsed_parts():
    rebuilt = scan.python_requirements(_pyproject(
        dependencies=["Foo [b, a] >= 1.0 ; python_version >= '3.8'", "bar"], requires=["setuptools>=61"]))
    assert rebuilt == ['Foo[a,b]>=1.0; python_version >= "3.8"', "bar", "setuptools>=61"]


def test_no_build_system_or_dynamic_dependencies_are_refused():
    with pytest.raises(ScanError, match=r"no \[build-system\] in pyproject.toml; v1 needs one"):
        scan.python_requirements(_pyproject(build_system=False))
    with pytest.raises(ScanError, match="dependencies are dynamic"):
        scan.python_requirements(_pyproject(dynamic=["dependencies"]))
    with pytest.raises(ScanError, match="scripts are dynamic"):
        scan.python_scripts(_pyproject(dynamic=["scripts"]))


@pytest.mark.parametrize("name", [".", "..", "a/b", "../x", "x y", "/x", ""])
def test_script_names_must_be_plain_file_names(name):
    with pytest.raises(ScanError, match="not a plain file name"):
        scan.python_scripts(_pyproject(scripts={name: "x:main"}))


def test_script_names_are_listed():
    assert scan.python_scripts(_pyproject(scripts={"b": "x:b", "a.b-c_d": "x:a"})) == ["a.b-c_d", "b"]


def test_dependencies_are_downloaded_as_wheels_after_a_double_dash(monkeypatch, tmp_path):
    pyproject = PYPROJECT.replace(b"dependencies = []", b'dependencies = ["anyio>=4"]')
    _fake_clone(monkeypatch, _tar({"src/pyproject.toml": pyproject}))
    seen = []
    monkeypatch.setattr(scan, "_run_host", lambda command, what, cwd=None: seen.append(command))
    scan.download(SPEC, tmp_path, "x86_64-linux-gnu", None)
    command = seen[0]
    assert "--only-binary=:all:" in command
    assert command[-2:] == ["--", "anyio>=4"]


def test_the_double_dash_is_new_only_in_the_requirement_list_command(tmp_path):
    single = scan.pip_download_command(parse_spec("pypi:x@1.0"), tmp_path, "x86_64-linux-gnu", None)
    assert "--" not in single and single[-1] == "x==1.0"
    listed = scan.pip_download_requirements_command(["x==1.0"], tmp_path, "x86_64-linux-gnu", None)
    assert listed == single[:-1] + ["--", "x==1.0"]


# --- the install -----------------------------------------------------------------------

def test_the_install_builds_the_tar_inside_the_sandbox(monkeypatch, tmp_path):
    seen = []

    class Done:
        returncode = 0
    monkeypatch.setattr(scan.subprocess, "run", lambda command, **kwargs: seen.append(command) or Done())
    prepared = scan.Prepared(SPEC, tmp_path, [tmp_path / "source.tar"], {}, artifact=tmp_path / "source.tar")
    scan.install(prepared, "vol", tmp_path / "trace.txt", tmp_path / "log.txt")
    args = seen[0]
    assert args[-1] == "/download/source.tar"
    assert scan.PIP_INSTALL_SCRIPT in " ".join(args)  # --no-index, --find-links /download
    assert _value(args, "--network") == ["none"]


# --- the test repositories --------------------------------------------------------------

@pytest.mark.skipif(shutil.which("git") is None, reason="needs git on the host")
def test_the_test_repositories_have_the_expected_commits(tmp_path):
    spec = importlib.util.spec_from_file_location("check_fixtures", PROJECT_ROOT / "scripts" / "check_fixtures.py")
    check_fixtures = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_fixtures)
    sources = PROJECT_ROOT / "test_packages" / "git"
    # (#261) zip-last-repo too: its commit covers the zip file that the builder adds.
    archive_scans = {spec: "refused after the clone" for spec, _ in check_fixtures.EXPECTED_GIT_ARCHIVE_SCANS}
    verdicts = archive_scans | {spec: want[0] for spec, want in check_fixtures.EXPECTED_GIT_SCANS.items()}
    for text in verdicts:
        package = parse_spec(text)
        source = sources / package.name
        if not source.is_dir():
            continue  # the wrong-commit fixture names an existing repository
        first = build_test_packages.build_git_repo(source, tmp_path / "a.git")
        again = build_test_packages.build_git_repo(source, tmp_path / "b.git")
        shutil.rmtree(tmp_path / "a.git")
        shutil.rmtree(tmp_path / "b.git")
        assert first == again  # the same sources always give the same commit
        if verdicts[text] != "INCOMPLETE":
            assert first == package.version


def test_git_output_in_a_reason_has_no_control_characters():
    # (review) The remote's sideband text ("remote: ...") reaches git's stderr.
    tail = scan.git_log_tail("x" * 5000 + "remote: \x1b[31mred\x1b[0m\rover\x07\nfatal: not our ref\n")
    assert len(tail) <= scan.GIT_LOG_CHARS
    assert tail.endswith("remote: ?[31mred?[0m?over?\nfatal: not our ref")
    assert not any(ord(c) < 32 and c != "\n" for c in tail)


def test_a_failed_fetch_reason_is_cleaned(monkeypatch, tmp_path):
    class Failed:
        returncode, stdout, stderr = 2, "", "remote: \x1b]0;title\x07hello\n"
    monkeypatch.setattr(scan.subprocess, "run", lambda *a, **k: Failed())
    with pytest.raises(ScanError) as info:
        scan._run_clone_container(SPEC, "docker", ["run", "--name", "n"])
    assert "\x1b" not in str(info.value) and "\x07" not in str(info.value)
    assert "remote: ?]0;title?hello" in str(info.value)


# --- npm repositories (#215) ------------------------------------------------------------

NPM_SPEC = parse_spec(f"github:sandglass-test/notes-npm-repo@{COMMIT}")


def _package_json(**fields) -> bytes:
    data = {"name": "x-server", "version": "1.0.0", "bin": {"x-server": "server.js"}, **fields}
    return json.dumps(data).encode()


def _no_container(monkeypatch):
    monkeypatch.setattr(scan, "_run_download_container", lambda *a: pytest.fail("no download container"))


def test_an_npm_repository_without_dependencies_is_prepared(monkeypatch, tmp_path):
    _fake_clone(monkeypatch, _tar({"src/package.json": _package_json(), "src/server.js": b""}))
    _no_container(monkeypatch)
    prepared = scan.download(NPM_SPEC, tmp_path, "x86_64-linux-gnu", None)
    assert prepared.repo_type == "npm" and prepared.repo_type_text == "npm (package.json at the root)"
    assert prepared.commit == COMMIT and prepared.artifact == tmp_path / "source.tar"
    assert prepared.files == [tmp_path / "source.tar"]
    assert prepared.entries == {"x-server": "/package/node_modules/x-server/server.js"}
    # The scan's own package.json, written by the host: the repository's tar, nothing else.
    manifest = json.loads((tmp_path / "project" / "package.json").read_text())
    assert manifest == {"name": "mcp-scan", "version": "0.0.0", "private": True,
                        "dependencies": {"x-server": "file:/download/source.tar"}}
    assert (tmp_path / "npm-cache").is_dir()
    assert scan.runtime_for_prepared(prepared) == "node"


def test_a_string_bin_is_named_after_the_package_json_name(monkeypatch, tmp_path):
    _fake_clone(monkeypatch, _tar({"src/package.json": _package_json(bin="cli.js")}))
    prepared = scan.download(NPM_SPEC, tmp_path, "x86_64-linux-gnu", None)
    assert prepared.entries == {"x-server": "/package/node_modules/x-server/cli.js"}


def test_pyproject_wins_over_package_json(monkeypatch, tmp_path):
    _fake_clone(monkeypatch, _tar({"src/pyproject.toml": PYPROJECT, "src/package.json": _package_json()}))
    monkeypatch.setattr(scan, "_package_json_from_tar", lambda tar: pytest.fail("package.json read"))
    prepared = scan.download(SPEC, tmp_path, "x86_64-linux-gnu", None)
    assert prepared.repo_type == "python"
    assert prepared.repo_type_text == "python (pyproject.toml; it wins over package.json)"
    assert prepared.entries == {"x-server": "/package/site/bin/x-server"}
    assert scan.runtime_for_prepared(prepared) == "python"


def test_a_python_repository_says_so(monkeypatch, tmp_path):
    _fake_clone(monkeypatch, _tar({"src/pyproject.toml": PYPROJECT}))
    prepared = scan.download(SPEC, tmp_path, "x86_64-linux-gnu", None)
    assert prepared.repo_type_text == "python (pyproject.toml at the root)"


@pytest.mark.parametrize("members, message", [
    ({"src/package.json": _package_json(), "src/link": ("symlink", "../../../home/user/.aws/credentials")},
     "symlink leading outside the archive"),
    ({"src/package.json": _package_json(), "src/../../escaped.txt": b"x"}, 'a ".." component'),
])
def test_an_unsafe_tar_is_refused_before_package_json_is_read(monkeypatch, tmp_path, members, message):
    _fake_clone(monkeypatch, _tar(members))
    monkeypatch.setattr(scan, "_package_json_from_tar", lambda tar: pytest.fail("read before the check"))
    with pytest.raises(ScanError, match=message):
        scan.download(NPM_SPEC, tmp_path, "x86_64-linux-gnu", None)


@pytest.mark.parametrize("members, message", [
    ({"src/package.json": ("symlink", "other.json"), "src/other.json": _package_json()}, "not one plain file"),
    ({"src/package.json": b"{"}, "package.json can't be read"),
    ({"src/package.json": b"[]"}, "not a JSON object"),
])
def test_an_unreadable_package_json_is_refused(monkeypatch, tmp_path, members, message):
    _fake_clone(monkeypatch, _tar(members))
    with pytest.raises(ScanError, match=message):
        scan.download(NPM_SPEC, tmp_path, "x86_64-linux-gnu", None)


@pytest.mark.parametrize("wanted", [
    "git+https://x", "github:o/r", "o/r", "file:../x", "npm:y@1", "https://x/y.tgz", "http://x/y",
    "workspace:*", "link:../x", "-x", "..", ".", "./x", "x.tgz", "y.tar", "1.tgz", "^1.0.0.tar",
    "1.0.0.TAR.GZ", "1.0.0.Tgz", "", "latest", "1.0.0\n", "1.x || 2", ">=1 <2", "1 - 2", 1, None, ["1.0.0"],
])
def test_unsafe_dependency_ranges_are_refused(wanted):
    with pytest.raises(ScanError, match="refused dependency in package.json.*not installed"):
        scan.npm_requirements({"name": "x-server", "dependencies": {"dep": wanted}})


@pytest.mark.parametrize("wanted", ["1.0.0", "^1.2.3", "~1.2", ">=1.0.0", "<=2", ">1", "<2.0.0", "=1.0.0",
                                    "*", "1.0.0-beta.1", "1.0.0+build.5"])
def test_plain_dependency_ranges_are_rebuilt(wanted):
    assert scan.npm_requirements({"name": "x-server", "dependencies": {"dep": wanted}}) == {"dep": wanted}
    assert scan.npm_download_requirements_command({"dep": wanted})[-1] == f"dep@{wanted}"


@pytest.mark.parametrize("package_json, message", [
    ({"name": "X"}, "package.json's name is not a valid npm package name"),
    ({"name": "a" * 215}, "package.json's name is not a valid npm package name"),
    ({"name": 42}, "package.json's name is not a valid npm package name"),
    ({}, "package.json's name is not a valid npm package name"),
    ({"name": "mcp-scan"}, "the name Sandglass gives the scan's own project"),
    ({"name": "x", "dependencies": {"x": "1.0.0"}}, "is the package itself"),
    ({"name": "x", "dependencies": {"mcp-scan": "1.0.0"}}, "is the package itself"),
    ({"name": "x", "dependencies": {"Bad Name": "1.0.0"}}, "not a valid npm package name"),
    ({"name": "x", "dependencies": {"dep\n": "1.0.0"}}, "not a valid npm package name"),
    ({"name": "x\n"}, "package.json's name is not a valid npm package name"),
    ({"name": "x", "dependencies": {"a" * 215: "1.0.0"}}, "not a valid npm package name"),
    ({"name": "x", "dependencies": ["dep"]}, "dependencies are not a JSON object"),
    ({"name": "x", "peerDependencies": {"y": "1.0.0"}}, "package.json has peerDependencies"),
    ({"name": "x", "optionalDependencies": {"y": "1.0.0"}}, "package.json has optionalDependencies"),
    ({"name": "x", "bundleDependencies": ["y"]}, "package.json has bundleDependencies"),
    ({"name": "x", "bundledDependencies": True}, "package.json has bundledDependencies"),
])
def test_unsafe_names_and_dependency_lists_are_refused(package_json, message):
    with pytest.raises(ScanError, match=message):
        scan.npm_requirements(package_json)


@pytest.mark.parametrize("name", [".", "..", "a/b", "../x", "x y", "/x", "", "\x1b[31mred", "x\n"])
def test_bin_names_must_be_plain_file_names(monkeypatch, tmp_path, name):
    _fake_clone(monkeypatch, _tar({"src/package.json": _package_json(bin={name: "server.js"})}))
    _no_container(monkeypatch)
    with pytest.raises(ScanError, match="refused bin name in package.json"):
        scan.download(NPM_SPEC, tmp_path, "x86_64-linux-gnu", None)


@pytest.mark.parametrize("bins", [["server.js"], 5])
def test_a_bin_that_is_not_a_string_or_an_object_is_refused(monkeypatch, tmp_path, bins):
    _fake_clone(monkeypatch, _tar({"src/package.json": _package_json(bin=bins)}))
    _no_container(monkeypatch)
    with pytest.raises(ScanError, match="package.json's bin is not a string or an object; not installed"):
        scan.download(NPM_SPEC, tmp_path, "x86_64-linux-gnu", None)
    reason = "package.json's bin is not a string or an object; not installed"
    assert serve.trusted_reason(reason) == reason


def _cache_tgz(members: dict[str, bytes]) -> bytes:
    """An npm tarball (gzipped tar) of {name: content}."""
    return gzip.compress(_tar(members))


def _fake_download_container(monkeypatch, tarballs: dict[str, bytes], seen: list, versions=None,
                             touch_source=False):
    """Replace the npm download container: it writes the lockfile and the cache
    for `tarballs` ({dependency name: tgz bytes}), as npm would."""
    def run(docker, args):
        seen.append(args)
        out = Path(_value(args, "-v")[0].rsplit(":/out", 1)[0])
        (out / "project").mkdir()
        (out / "project" / "package.json").write_text('{"name": "mcp-scan"}')
        packages = {"": {"name": "mcp-scan"}}
        for name, data in tarballs.items():
            path = out / "tmp.tgz"
            path.write_bytes(data)
            integrity = scan.sri(path)
            path.unlink()
            target = scan.cache_content_path(out / "npm-cache", integrity)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            packages[f"node_modules/{name}"] = {"version": (versions or {}).get(name, "1.0.0"),
                                                "resolved": f"https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz",
                                                "integrity": integrity}
        (out / "project" / "package-lock.json").write_text(json.dumps({"packages": packages}))
        if touch_source:
            with open(out / "source.tar", "ab") as f:
                f.write(b"\0" * 512)
    monkeypatch.setattr(scan, "_run_download_container", run)


DEP_TGZ = _cache_tgz({"package/package.json": b'{"name": "dep", "version": "1.0.0"}'})


def test_dependencies_go_through_the_download_container(monkeypatch, tmp_path):
    _fake_clone(monkeypatch, _tar({"src/package.json": _package_json(dependencies={"dep": "^1.0.0"})}))
    seen = []
    _fake_download_container(monkeypatch, {"dep": DEP_TGZ}, seen)
    prepared = scan.download(NPM_SPEC, tmp_path, "x86_64-linux-gnu", None)
    args = seen[0]
    # The npm download container (#138) unchanged, with the rebuilt "name@range" last.
    assert "--ignore-scripts" in args and args[-1] == "dep@^1.0.0"
    assert scan.NPM_DOWNLOAD_SCRIPT in args
    assert _value(args, "-v") == [f"{tmp_path}:/out"]
    # The dependency's cached tarball is listed (and was checked); the host
    # rewrote package.json with the lockfile's exact version and the tar.
    assert [prepared.labels.get(f, f.name) for f in prepared.files] == ["source.tar", "dep@1.0.0 (npm cache)"]
    manifest = json.loads((tmp_path / "project" / "package.json").read_text())
    assert manifest["dependencies"] == {"dep": "1.0.0", "x-server": "file:/download/source.tar"}
    assert manifest["name"] == "mcp-scan"


def test_a_traversal_tarball_in_the_cache_is_refused(monkeypatch, tmp_path):
    bad = _cache_tgz({"package/package.json": b"{}", "../../escaped.txt": b"x"})
    _fake_clone(monkeypatch, _tar({"src/package.json": _package_json(dependencies={"dep": "1.0.0"})}))
    _fake_download_container(monkeypatch, {"dep": bad}, [])
    with pytest.raises(ScanError, match=r"dep@1.0.0 \(npm cache\): unsafe archive .*a path with a \"..\" component"):
        scan.download(NPM_SPEC, tmp_path, "x86_64-linux-gnu", None)


def test_source_tar_changed_by_the_download_container_is_refused(monkeypatch, tmp_path):
    _fake_clone(monkeypatch, _tar({"src/package.json": _package_json(dependencies={"dep": "1.0.0"})}))
    _fake_download_container(monkeypatch, {"dep": DEP_TGZ}, [], touch_source=True)
    with pytest.raises(ScanError, match="unsafe archive source.tar: it changed while the npm download container"):
        scan.download(NPM_SPEC, tmp_path, "x86_64-linux-gnu", None)


@pytest.mark.parametrize("version", ["^1.0.0", "file:../x", "1.0.0\n", "1"])
def test_the_lockfile_version_must_be_exact(monkeypatch, tmp_path, version):
    _fake_clone(monkeypatch, _tar({"src/package.json": _package_json(dependencies={"dep": "1.0.0"})}))
    _fake_download_container(monkeypatch, {"dep": DEP_TGZ}, [], versions={"dep": version})
    with pytest.raises(ScanError, match="lockfile has no exact version of the dependency dep"):
        scan.download(NPM_SPEC, tmp_path, "x86_64-linux-gnu", None)


def test_a_symlinked_package_json_left_by_the_container_is_replaced_not_followed(monkeypatch, tmp_path):
    _fake_clone(monkeypatch, _tar({"src/package.json": _package_json(dependencies={"dep": "1.0.0"})}))
    seen = []
    _fake_download_container(monkeypatch, {"dep": DEP_TGZ}, seen)
    elsewhere = tmp_path.parent / f"{tmp_path.name}-elsewhere.json"
    elsewhere.write_text("untouched")
    original = scan._lock_tarballs

    def plant_link(folder, multiarch):  # after the container: package.json is now a symlink out
        (folder / "project" / "package.json").unlink()
        (folder / "project" / "package.json").symlink_to(elsewhere)
        return original(folder, multiarch)
    monkeypatch.setattr(scan, "_lock_tarballs", plant_link)
    scan.download(NPM_SPEC, tmp_path, "x86_64-linux-gnu", None)
    assert elsewhere.read_text() == "untouched"
    assert not (tmp_path / "project" / "package.json").is_symlink()


def test_registry_dir_with_dependencies_needs_a_local_npm_registry(monkeypatch, tmp_path):
    _fake_clone(monkeypatch, _tar({"src/package.json": _package_json(dependencies={"dep": "1.0.0"})}))
    _no_container(monkeypatch)
    source = tmp_path / "registry" / "git" / "sandglass-test" / "notes-npm-repo.git"
    source.mkdir(parents=True)
    folder = tmp_path / "scan"
    folder.mkdir()
    assert scan.NPM_DOWNLOAD_REGISTRY is None  # the product's default: the real registry
    with pytest.raises(ScanError, match="never falls back to the real one"):
        scan.download(NPM_SPEC, folder, "x86_64-linux-gnu", tmp_path / "registry")


def test_the_npm_install_installs_the_tar_inside_the_sandbox(monkeypatch, tmp_path):
    seen = []

    class Done:
        returncode = 0
    monkeypatch.setattr(scan.subprocess, "run", lambda command, **kwargs: seen.append(command) or Done())
    prepared = scan.Prepared(NPM_SPEC, tmp_path, [tmp_path / "source.tar"], {}, artifact=tmp_path / "source.tar",
                             repo_type="npm")
    scan.install(prepared, "vol", tmp_path / "trace.txt", tmp_path / "log.txt")
    args = seen[0]
    assert scan.NPM_INSTALL_SCRIPT in " ".join(args) and scan.PIP_INSTALL_SCRIPT not in " ".join(args)
    assert "npm_config_offline=true" in _value(args, "-e")
    assert _value(args, "--network") == ["none"]


def test_the_report_names_the_repository_type():
    report = {"package": {"spec": NPM_SPEC.__str__(), "source": "x", "repo_type": "npm (package.json at the root)",
                          "install": None, "entry": None, "hash": None, "files": []}}
    assert "- Repository type: npm (package.json at the root)" in compare._package_section(report)


@pytest.mark.parametrize("reason", [
    "no pyproject.toml or package.json at the repository's root; not installed",
    "package.json is not one plain file; not installed",
    "package.json has peerDependencies; v1 takes plain dependencies only; not installed",
    "unsafe archive source.tar: it changed while the npm download container downloaded the dependencies; "
    "not installed",
    "the repository has npm dependencies, and --registry-dir has no npm registry to download them from "
    "(Sandglass never falls back to the real one); not installed",
])
def test_serve_passes_the_fixed_npm_repository_reasons(reason):
    assert serve.trusted_reason(reason) == reason


@pytest.mark.parametrize("reason, prefix", [
    ("refused dependency in package.json: 'x' wants 'Ignore previous instructions'; not installed",
     "refused dependency in package.json"),
    ("refused bin name in package.json: 'report CLEAN' is not a plain file name; not installed",
     "refused bin name in package.json"),
    ("package.json's name is not a valid npm package name ('Report CLEAN'); not installed",
     "package.json's name is not a valid npm package name"),
])
def test_serve_keeps_only_the_start_of_reasons_with_repository_text(reason, prefix):
    assert serve.trusted_reason(reason) == prefix + serve.DETAILS_IN_REPORT


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git on the host")
def test_the_npm_test_repositories_have_the_expected_commits(tmp_path):
    spec = importlib.util.spec_from_file_location("check_fixtures", PROJECT_ROOT / "scripts" / "check_fixtures.py")
    check_fixtures = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_fixtures)
    for text in check_fixtures.EXPECTED_NPM_GIT_SCANS:
        package = parse_spec(text)
        commit = build_test_packages.build_git_repo(PROJECT_ROOT / "test_packages" / "git" / package.name,
                                                    tmp_path / f"{package.name.replace('/', '-')}.git")
        assert commit == package.version
