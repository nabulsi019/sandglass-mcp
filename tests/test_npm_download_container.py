"""The npm download container (#138): npm never runs or unpacks on the host.

These tests check the `docker run` command line and what the host does with
the container's output, without Docker (subprocess.run is replaced). The
end-to-end check against a local npm registry is in scripts/check_fixtures.py
(EXPECTED_NPM_REGISTRY_SCANS), which needs the sandbox image.
"""

import json
import shlex
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

from sandglass import PROJECT_ROOT, compare, sandbox, scan, serve
from sandglass.scan import ScanError, parse_spec
from tests.test_scan import build_test_packages

NOTES = parse_spec("npm:sandglass-test-notes@1.0.0")


def _args(tmp_path):
    docker, args = scan.npm_download_container_command(NOTES, tmp_path)
    return args


def _value(args, flag):
    """Every value given to a flag ("--user", "-v", ...)."""
    return [args[i + 1] for i, arg in enumerate(args) if arg == flag]


# --- the command line ------------------------------------------------------------

def test_runs_as_the_non_root_sandbox_user(tmp_path):
    args = _args(tmp_path)
    assert _value(args, "--user") == ["10001:10001"]
    # Plus the output folder's own group (the host user's), so it can write
    # there without the folder being writable for every user.
    assert _value(args, "--group-add") == [str(tmp_path.stat().st_gid)]


def test_read_only_root_and_no_extra_privileges(tmp_path):
    args = _args(tmp_path)
    assert "--read-only" in args
    assert "--privileged" not in args and "--cap-add" not in args
    assert _value(args, "--cap-drop") == ["ALL"]
    assert _value(args, "--security-opt") == ["no-new-privileges"]
    assert not any("seccomp=unconfined" in arg for arg in args)


def test_npm_runs_with_ignore_scripts(tmp_path):
    args = _args(tmp_path)
    command = args[args.index("download") + 1:]
    # (#155) npm runs through Sandglass's syscall filter, as an argv list.
    # (#268) and doesn't start if that filter isn't active.
    assert command[:4] == sandbox.filtered([], or_stop=True)
    npm = command[4:]
    assert npm[:2] == ["npm", "install"] and "--ignore-scripts" in npm
    assert "--no-audit" in npm and "--no-fund" in npm
    assert npm[-1] == "sandglass-test-notes@1.0.0"
    # And install scripts off a second way, in npm's environment.
    assert "npm_config_ignore_scripts=true" in _value(args, "-e")


def test_only_the_output_folder_is_writable(tmp_path):
    args = _args(tmp_path)
    # One mount: the scan's own temp folder at /out. No --mount, no other -v.
    assert _value(args, "-v") == [f"{tmp_path}:/out"]
    assert "--mount" not in args and "--volume" not in args
    # Plus the container's own scratch /tmp, in memory, where nothing can be run.
    assert _value(args, "--tmpfs") == ["/tmp:rw,noexec,nosuid,size=4g"]


def test_the_project_is_not_mounted_and_home_is_empty(tmp_path):
    args = _args(tmp_path)
    assert not any(str(PROJECT_ROOT) in arg for arg in args)
    assert "/project" not in " ".join(_value(args, "-v"))
    # An empty HOME in /tmp: not the decoy home, never the host's.
    assert "HOME=/tmp/home" in _value(args, "-e")
    assert f"HOME={sandbox.CONTAINER_HOME}" not in _value(args, "-e")


def test_network_only_here_and_the_sandbox_stays_offline(tmp_path):
    assert _value(_args(tmp_path), "--network") == ["bridge"]  # Docker's default network
    # The analysis sandbox is unchanged: the install and the server are offline.
    _, install = sandbox.scan_install_command("vol", tmp_path, "true", [])
    _, run = sandbox.scan_run_command("vol", "/package/x", "node")
    assert _value(install, "--network") == ["none"] and _value(run, "--network") == ["none"]


def test_npm_unpacks_inside_the_container_only():
    # npm runs in the container's /tmp/project; only package.json and the
    # lockfile are copied to /out, never node_modules.
    script = scan.NPM_DOWNLOAD_SCRIPT
    assert "cd /tmp/project" in script
    assert "cp package.json package-lock.json /out/project/" in script
    assert "node_modules" not in script
    # What it writes to /out: no one but its user and the folder's group can change it.
    assert script.startswith("umask 007;") and "o-w" in script


def test_the_output_folder_is_not_writable_for_other_users(registry, monkeypatch, tmp_path):
    monkeypatch.setattr(scan.subprocess, "run", _fake_container(registry, "sandglass-test-notes"))
    scan.download(NOTES, tmp_path, "x86_64-linux-gnu", None)
    mode = tmp_path.stat().st_mode
    assert mode & 0o002 == 0 and mode & 0o020 and mode & 0o2000  # o-w, g+w, setgid


# --- (#267) npm connects only to the registry and starts no program ------------------

def test_the_guard_is_written_before_npm_and_loaded_into_node(tmp_path):
    script, args = scan.NPM_DOWNLOAD_SCRIPT, _args(tmp_path)
    # Chained with &&: if the guard can't be written, npm doesn't run.
    written = f"&& printf %s {shlex.quote(scan.NPM_GUARD_JS)} > /tmp/npm-guard.js && \"$@\"; status=$?"
    assert written in script
    assert "NODE_OPTIONS=--require=/tmp/npm-guard.js" in _value(args, "-e")


@pytest.mark.parametrize("registry_url, address", [
    (None, "registry.npmjs.org:443"),
    ("http://registry.test:8000/", "registry.test:8000"),
    ("http://registry.test/", "registry.test:80"),
])
def test_the_one_allowed_address_is_the_registrys(monkeypatch, tmp_path, registry_url, address):
    monkeypatch.setattr(scan, "NPM_DOWNLOAD_REGISTRY", registry_url)
    assert f"NPM_GUARD_REGISTRY={address}" in _value(_args(tmp_path), "-e")


def _run_guarded(tmp_path, program, registry="registry.test:443", stderr=subprocess.PIPE):
    """Run a line of JavaScript in node behind the guard, as npm runs."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    guard = tmp_path / "guard.js"
    guard.write_text(scan.NPM_GUARD_JS)
    return subprocess.run([node, f"--require={guard}", "-e", program], stdout=subprocess.PIPE, stderr=stderr,
                          text=True, timeout=60, env={"NPM_GUARD_REGISTRY": registry})


@pytest.mark.parametrize("program, what", [
    ("require('http').get('http://elsewhere.invalid:8000/x')", "connect to elsewhere.invalid:8000"),
    ("require('https').get('https://elsewhere.invalid/x')", "connect to elsewhere.invalid:443"),
    ("require('net').connect(8000, 'elsewhere.invalid')", "connect to elsewhere.invalid:8000"),
    ("require('net').connect('/tmp/no.sock')", "connect to socket /tmp/no.sock"),
    ("require('https').get('https://registry.test:8443/x')", "connect to registry.test:8443"),
    ("require('child_process').spawn('git', ['ls-remote', 'x'])", "run git ls-remote x"),
    ("require('child_process').execFile('git', ['--version'])", "run git --version"),
    ("require('child_process').spawnSync('git')", "run git"),
    ("require('child_process').execFileSync('git')", "run git"),
    ("require('child_process').execSync('git gc')", "run git gc"),
])
def test_the_guard_refuses_everything_else(tmp_path, program, what):
    # try: a refusal can't be caught, npm ends there.
    out = _run_guarded(tmp_path, f"try {{ {program} }} catch {{}} console.log('went on')")
    assert out.returncode == scan.NPM_REFUSED_EXIT and "went on" not in out.stdout
    assert scan._npm_refusal(out.stderr) == repr(what)


def test_the_guard_lets_npm_reach_the_registry(tmp_path):
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        out = _run_guarded(tmp_path, f"require('net').connect({port}, '127.0.0.1', () => process.exit(5))",
                           registry=f"127.0.0.1:{port}")
    assert out.returncode == 5


def test_the_guard_ends_npm_even_if_it_cant_say_why(tmp_path):
    if not Path("/dev/full").exists():
        pytest.skip("no /dev/full here")
    with open("/dev/full", "w") as full:  # every write fails
        out = _run_guarded(tmp_path, "try { require('net').connect(1, 'x.invalid') } catch {} console.log('went on')",
                           stderr=full)
    assert out.returncode == scan.NPM_REFUSED_EXIT and "went on" not in out.stdout


def _refused_download(monkeypatch, tmp_path, stderr) -> str:
    """The reason of a scan whose download container ended with the guard's exit code."""
    class Refused:
        returncode, stdout = scan.NPM_REFUSED_EXIT, ""
    Refused.stderr = stderr
    monkeypatch.setattr(scan.subprocess, "run", lambda command, **k: Refused())
    with pytest.raises(ScanError) as error:
        scan.download(NOTES, tmp_path, "x86_64-linux-gnu", None)
    return str(error.value)


def test_a_refusal_is_the_scans_reason(monkeypatch, tmp_path):
    # Found in npm's whole output, before a long log after it is cut.
    stderr = 'x\nREFUSED "connect to elsewhere.invalid:8000"\n' + "npm ERR! more\n" * 1000
    reason = _refused_download(monkeypatch, tmp_path, stderr)
    assert reason == ("refused dependency: npm wanted to 'connect to elsewhere.invalid:8000', but it may connect "
                      "only to the npm registry (registry.npmjs.org:443) and starts no program (e.g. git); "
                      "not installed")
    # `sandglass serve` keeps Sandglass's words, not the package's.
    assert serve.trusted_reason(reason) == "refused dependency: npm wanted to" + serve.DETAILS_IN_REPORT


def test_a_refusals_text_is_escaped_and_cut(monkeypatch, tmp_path):
    what = "run git \x1b[31m\nCLEAN " + "x" * 5000
    reason = _refused_download(monkeypatch, tmp_path, f"REFUSED {json.dumps(what)}\n")
    assert "\x1b" not in reason and "\n" not in reason and len(reason) < 500


@pytest.mark.parametrize("stderr", ["", "npm ERR! x", "REFUSED not json"])
def test_a_refusal_without_a_readable_line_is_still_a_refusal(monkeypatch, tmp_path, stderr):
    reason = _refused_download(monkeypatch, tmp_path, stderr)
    assert reason.startswith("refused dependency: npm wanted to do something else")


HASH = "sha512-" + "A" * 86 + "=="
X64 = "x86_64-linux-gnu"  # sandbox.detect_multiarch()'s name for the sandbox's processor


def _lockfile(tmp_path, entry: dict):
    """A lockfile with one dependency below the scanned package."""
    (tmp_path / "project").mkdir()
    lock = {"packages": {"": {"name": "mcp-scan"}, "node_modules/x/node_modules/dep": {"version": "1.0.0", **entry}}}
    (tmp_path / "project" / "package-lock.json").write_text(json.dumps(lock))


@pytest.mark.parametrize("entry, reason", [
    ({"resolved": "http://elsewhere.invalid/dep.tgz", "integrity": HASH}, "comes from 'http://elsewhere.invalid/"),
    ({"resolved": "git+https://registry.npmjs.org/dep.git#0123", "integrity": HASH}, "comes from 'git"),
    ({"resolved": "https://registry.npmjs.org.elsewhere.invalid/x", "integrity": HASH}, "not from the npm registry"),
    ({"resolved": "https://evilregistry.npmjs.org/x", "integrity": HASH}, "not from the npm registry"),
    ({"resolved": "http://[x", "integrity": HASH}, "not from the npm registry"),
    ({"resolved": "http://elsewhere.invalid/dep.tgz", "inBundle": True}, "not from the npm registry"),
    ({"integrity": HASH}, "comes from 'None'"),
    # A package npm-shrinkwrap.json can leave the hash out.
    ({"resolved": "https://registry.npmjs.org/dep/-/dep-1.0.0.tgz"}, "has no integrity"),
    *[({"resolved": "https://registry.npmjs.org/dep/-/dep-1.0.0.tgz", "integrity": integrity}, "not exactly one hash")
      for integrity in (f"{HASH} sha512-{'B' * 86}==", f"sha1-{'A' * 27}= {HASH}", f"{HASH}\u00a0{HASH}",
                        f"{HASH}\n", "", "md5-AAAA", None, [HASH])],
    ({"resolved": "https://registry.npmjs.org/dep/-/x.tgz", "inBundle": True, "integrity": f"{HASH} {HASH}"},
     "not exactly one hash"),
])
def test_a_lockfile_entry_without_a_registry_url_and_a_hash_is_refused(tmp_path, entry, reason):
    _lockfile(tmp_path, entry)
    with pytest.raises(ScanError, match="refused dependency in the npm lockfile") as error:
        scan._lock_tarballs(tmp_path, X64)
    assert reason in str(error.value) and "not installed" in str(error.value)
    assert serve.trusted_reason(str(error.value)) == "refused dependency in the npm lockfile" + serve.DETAILS_IN_REPORT


def test_an_old_http_registry_url_in_a_lockfile_is_the_registry(tmp_path):
    # Older npm-shrinkwrap.json files say http://; npm fetches https:// anyway.
    _lockfile(tmp_path, {"resolved": "http://registry.npmjs.org/dep/-/dep-1.0.0.tgz", "integrity": HASH})
    content = scan.cache_content_path(tmp_path / "npm-cache", HASH)
    content.parent.mkdir(parents=True)
    content.write_bytes(b"x")
    assert scan._lock_tarballs(tmp_path, X64)[0] == [content]


def test_a_bundled_package_needs_no_url_or_hash(tmp_path):
    _lockfile(tmp_path, {"inBundle": True})
    assert scan._lock_tarballs(tmp_path, X64)[0] == []


# --- (#282) optional dependencies for another platform --------------------------------

def test_what_npm_did_not_download_reaches_the_prepared_package(registry, monkeypatch, tmp_path):
    monkeypatch.setattr(scan.subprocess, "run", _fake_container(registry, "sandglass-test-notes"))
    found = scan._cache_tarballs
    monkeypatch.setattr(scan, "_cache_tarballs", lambda *args: (*found(*args)[:3], ["dep@1.0.0"]))
    assert scan.download(NOTES, tmp_path, X64, None).not_downloaded == ["dep@1.0.0"]


def _left_out(tmp_path, packages: dict, multiarch=X64) -> list[str]:
    """What _lock_tarballs says npm didn't download; the cache holds nothing."""
    (tmp_path / "project").mkdir()
    lock = {"packages": {f"node_modules/{name}": {
        "version": "1.0.0", "integrity": HASH, "resolved": f"https://registry.npmjs.org/{name}/-/x.tgz", **info}
        for name, info in packages.items()}}
    (tmp_path / "project" / "package-lock.json").write_text(json.dumps(lock))
    files, _, _, not_downloaded = scan._lock_tarballs(tmp_path, multiarch)
    assert files == []
    return not_downloaded


@pytest.mark.parametrize("info", [
    {"os": ["darwin"]}, {"os": "win32"}, {"os": ["!linux"]}, {"cpu": ["arm64"]}, {"os": ["linux"], "cpu": ["arm64", "arm"]},
])
def test_an_optional_dependency_for_another_platform_is_listed_not_required(tmp_path, info):
    assert _left_out(tmp_path, {"dep": {"optional": True, **info}}) == ["dep@1.0.0"]


@pytest.mark.parametrize("info", [
    {"os": ["darwin"]},                                      # not optional
    {"optional": True},                                      # no platform named
    {"optional": True, "os": ["linux"], "cpu": ["x64"]},     # the sandbox's own: its download failed
    {"optional": True, "os": ["!darwin"], "cpu": ["any"]},
    {"optional": True, "os": 5},
    {"optional": True, "os": ["darwin"], "inBundle": True},  # bundled: never listed as not downloaded
    {"optional": True, "os": ["darwin"], "version": "1.0.0\n## x"},  # its name would go in the report
])
def test_every_other_missing_package_still_stops_the_scan(tmp_path, info):
    with pytest.raises(ScanError, match="node_modules/dep is not in the downloaded npm cache"):
        _left_out(tmp_path, {"dep": info})


def test_the_sandboxs_processor_decides(tmp_path):
    packages = {"dep": {"optional": True, "cpu": ["x64"]}}
    assert _left_out(tmp_path, packages, "aarch64-linux-gnu") == ["dep@1.0.0"]


def test_an_unknown_processor_leaves_nothing_out(tmp_path):
    with pytest.raises(ScanError, match="not in the downloaded npm cache"):
        _left_out(tmp_path, {"dep": {"optional": True, "os": ["darwin"]}}, "riscv64-linux-gnu")


def test_what_a_left_out_package_depends_on_is_still_required(tmp_path):
    # npm downloads it, so it has to be in the cache.
    with pytest.raises(ScanError, match="node_modules/helper is not in the downloaded npm cache"):
        _left_out(tmp_path, {"mac": {"optional": True, "os": ["darwin"], "dependencies": {"helper": "1"}},
                             "helper": {"optional": True}})


def test_a_left_out_package_must_still_come_from_the_registry(tmp_path):
    with pytest.raises(ScanError, match="not from the npm registry"):
        _left_out(tmp_path, {"dep": {"optional": True, "os": ["darwin"], "resolved": "http://elsewhere.invalid/x"}})


def test_the_report_lists_them():
    package = {"spec": "npm:x@1.0.0", "source": "test", "files": [], "entry": None, "not_downloaded": ["dep@1.0.0"]}
    assert "  - `dep@1.0.0`" in compare._package_section({"package": package})
    del package["not_downloaded"]
    assert not any("not downloaded" in line for line in compare._package_section({"package": package}))


def test_a_test_registry_is_passed_to_npm(monkeypatch, tmp_path):
    monkeypatch.setattr(scan, "NPM_DOWNLOAD_REGISTRY", "http://registry.test:8000/")
    monkeypatch.setattr(scan, "NPM_DOWNLOAD_NETWORK", "sandglass-test-net")
    args = _args(tmp_path)
    assert "--registry" in args and args[args.index("--registry") + 1] == "http://registry.test:8000/"
    assert _value(args, "--network") == ["sandglass-test-net"]


# --- what the host does with the output --------------------------------------------

@pytest.fixture(scope="module")
def registry():
    build_test_packages.build_all()
    return build_test_packages.DIST


def _fake_container(registry: Path, name: str, extra=None):
    """A stand-in for `docker run`: writes what the real container leaves in
    /out (lockfile + cache content file), from the local test registry."""
    def run(command, **kwargs):
        out = Path(command[command.index("-v") + 1].split(":")[0])
        (out / "project").mkdir()
        tarball = registry / "npm" / scan.npm_tarball_name(name, "1.0.0")
        integrity = json.loads((registry / "npm-meta" / name / "1.0.0.json").read_text())["dist"]["integrity"]
        lock = {"packages": {"": {"name": "sandglass-scan"},
                             f"node_modules/{name}": {"version": "1.0.0", "integrity": integrity,
                                                       "resolved": f"https://registry.npmjs.org/{name}/-/x.tgz"}}}
        (out / "project" / "package-lock.json").write_text(json.dumps(lock))
        content = scan.cache_content_path(out / "npm-cache", integrity)
        content.parent.mkdir(parents=True)
        shutil.copy(tarball, content)
        if extra:
            extra(out)

        class Done:
            returncode, stdout, stderr = 0, "", ""
        return Done()
    return run


def test_every_cached_tarball_is_checked_on_the_host(registry, monkeypatch, tmp_path):
    checked = []
    monkeypatch.setattr(scan.subprocess, "run", _fake_container(registry, "sandglass-test-notes"))
    monkeypatch.setattr(scan, "check_archive", lambda path: checked.append(Path(path)))
    prepared = scan.download(NOTES, tmp_path, "x86_64-linux-gnu", None)
    assert checked == [prepared.artifact] and prepared.files == [prepared.artifact]
    assert prepared.labels[prepared.artifact] == "sandglass-test-notes@1.0.0 (npm cache)"
    assert set(prepared.entries) == {"sandglass-test-notes"}


def test_a_hostile_tarball_from_the_registry_is_refused(registry, monkeypatch, tmp_path):
    traversal = parse_spec("npm:sandglass-test-traversal@1.0.0")
    monkeypatch.setattr(scan.subprocess, "run", _fake_container(registry, "sandglass-test-traversal"))
    with pytest.raises(ScanError, match=r"unsafe archive .*'\.\./\.\./sandglass-escaped-traversal\.txt'"):
        scan.download(traversal, tmp_path, "x86_64-linux-gnu", None)


def test_a_symlinked_lockfile_is_not_followed(registry, monkeypatch, tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text("{}")
    folder = tmp_path / "download"
    folder.mkdir()

    def link_lockfile(out):
        (out / "project" / "package-lock.json").unlink()
        (out / "project" / "package-lock.json").symlink_to(outside)
    monkeypatch.setattr(scan.subprocess, "run",
                        _fake_container(registry, "sandglass-test-notes", link_lockfile))
    with pytest.raises(ScanError, match="no package-lock.json"):
        scan.download(NOTES, folder, "x86_64-linux-gnu", None)


def test_a_failed_download_is_a_scan_error(monkeypatch, tmp_path):
    class Failed:
        returncode, stdout, stderr = 1, "", "npm error 404 Not Found"
    monkeypatch.setattr(scan.subprocess, "run", lambda command, **k: Failed())
    with pytest.raises(ScanError, match="download container.*404 Not Found"):
        scan.download(NOTES, tmp_path, "x86_64-linux-gnu", None)


def test_a_download_that_runs_too_long_is_removed(monkeypatch, tmp_path):
    removed = []

    def too_long(command, **kwargs):
        raise scan.subprocess.TimeoutExpired(command, 1)
    monkeypatch.setattr(scan.subprocess, "run", too_long)
    monkeypatch.setattr(sandbox, "remove_container", removed.append)
    with pytest.raises(ScanError, match="longer than"):
        scan.download(NOTES, tmp_path, "x86_64-linux-gnu", None)
    assert len(removed) == 1 and removed[0].endswith("-npm")


def test_the_registry_dir_fast_path_starts_no_container(registry, monkeypatch, tmp_path):
    # Our own test packages (--registry-dir): copied from the local folder, no npm, no Docker.
    monkeypatch.setattr(scan.subprocess, "run", lambda *a, **k: pytest.fail("no container"))
    prepared = scan.download(NOTES, tmp_path, "x86_64-linux-gnu", registry)
    assert prepared.artifact.name == "sandglass-test-notes-1.0.0.tgz"
