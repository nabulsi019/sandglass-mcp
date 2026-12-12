"""`sandglass scan github:<owner>/<repo>@<commit>` (#190, v1: Python repositories).

No Docker and no network: the clone container is never started here (its
`docker run` arguments are checked, and its output is faked in a temp
folder), and no repository is ever fetched. The end-to-end scans of our own
test repositories are in scripts/check_fixtures.py (EXPECTED_GIT_SCANS).
"""

import importlib.util
import io
import shutil
import tarfile
from pathlib import Path

import pytest

from sandglass import PROJECT_ROOT, client, launcher, sandbox, scan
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
    assert command[:4] == sandbox.filtered([])
    assert launcher.FILTER_THEN_EXEC in command
    # Then the fixed script, as an argv list; the URL and the commit only as its "$1" "$2".
    assert command[4:8] == ["/bin/sh", "-c", scan.GIT_CLONE_SCRIPT, "clone"]
    assert command[8:] == ["https://github.com/sandglass-test/notes-repo.git", COMMIT]
    assert COMMIT not in scan.GIT_CLONE_SCRIPT and "github.com" not in scan.GIT_CLONE_SCRIPT


def test_clone_hardening_matches_the_npm_download_container(tmp_path):
    """The clone container's flags are the npm container's, plus nothing but
    the one named difference: a size limit on /tmp."""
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
    differences = {("--tmpfs", "/tmp:rw,noexec,nosuid"): ("--tmpfs", "/tmp:rw,noexec,nosuid,size=1g")}
    expected = {differences.get(pair, pair) for pair in flags(npm)}
    assert flags(clone) == expected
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
    ({"src/pyproject.toml": PYPROJECT, "src/link": ("symlink", "../../../home/sandglass/.aws/credentials")},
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
    ({"src/setup.py": b""}, r"v1 scans Python repos \(pyproject.toml at the root\) only"),
    ({"src/package.json": b"{}"}, "v1 scans Python repos"),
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
    for text in check_fixtures.EXPECTED_GIT_SCANS:
        package = parse_spec(text)
        source = sources / package.name
        if not source.is_dir():
            continue  # the wrong-commit fixture names an existing repository
        first = build_test_packages.build_git_repo(source, tmp_path / "a.git")
        again = build_test_packages.build_git_repo(source, tmp_path / "b.git")
        shutil.rmtree(tmp_path / "a.git")
        shutil.rmtree(tmp_path / "b.git")
        assert first == again  # the same sources always give the same commit
        if check_fixtures.EXPECTED_GIT_SCANS[text][0] != "INCOMPLETE":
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
