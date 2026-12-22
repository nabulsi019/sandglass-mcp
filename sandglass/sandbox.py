"""Docker sandbox settings: container paths and the `docker run` command.

The server runs inside the sandglass-sandbox image (see Dockerfile) under
strace. Inside the container:

    /project          the project folder, mounted READ-ONLY
    /project/reports  hidden behind an empty read-only tmpfs (old reports and traces)
    /home/user        $HOME: a decoy with fake credentials, baked into the image
    /opt/venv         the project's dependencies, baked into the image
    /usr/local        the Python installation from python:3.12-slim
    /tmp/work         the server's working directory (#144): an empty folder in
                      the scratch /tmp, made before tracing starts

Trace integrity: the trace is the evidence, so the server must not be able to
read, change or delete it. There is no trace file in the container at all:

  1. strace writes the trace to the container's stderr. The client saves that
     stream to reports/trace/<run>/trace.txt on the HOST.
  2. The server never gets a handle on that stream. `sh` gives strace an
     extra fd 3 pointing at /dev/null; the launcher (sandglass/launcher.py)
     swaps the server's stderr for it (and closes fd 3) before any package
     code runs.
  3. strace's own fds can't be reopened through /proc/1/fd/...: the Dockerfile
     makes the strace binary executable but not readable, which makes the
     strace process "non-dumpable", so the server gets EACCES there.
"""

import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath

from sandglass import PROJECT_ROOT, __version__, launcher

IMAGE = "sandglass-sandbox"

# (#189) The published image, one per version, pulled by digest only. The
# digests come from image_digests.json (version -> "sha256:<64 hex>", the
# multi-arch index digest), which only the owner fills in, by PR, after he
# publishes an image (docs/release.md).
PUBLISHED_IMAGE = "ghcr.io/nabulsi019/sandglass-sandbox"
IMAGE_DIGESTS = Path(__file__).resolve().parent / "image_digests.json"
REPOSITORY_URL = "https://github.com/nabulsi019/sandglass-mcp.git"
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")  # used with fullmatch
PULL_TIMEOUT_SECONDS = 1800  # a first pull downloads a few hundred MB

CONTAINER_PROJECT = PurePosixPath("/project")
CONTAINER_REPORTS = CONTAINER_PROJECT / "reports"   # hidden from the server
CONTAINER_PYTHON_BASE = PurePosixPath("/usr/local")
CONTAINER_VENV = PurePosixPath("/opt/venv")
CONTAINER_PYTHON = CONTAINER_VENV / "bin" / "python"
CONTAINER_NODE = PurePosixPath("/usr/bin/node")  # Debian's nodejs, for .js servers


def runtime_for(server_script: Path) -> str:
    """Which runtime runs this server: "node" for .js files, else "python"."""
    return "node" if server_script.suffix == ".js" else "python"
TRACE_FILENAME = "trace.txt"

# Matches the non-root user created in the Dockerfile.
CONTAINER_USER = "10001:10001"
# That user's home: a decoy with fake credentials, baked into the image from
# sandbox/decoy_home/. The host's home is never mounted.
CONTAINER_HOME = PurePosixPath("/home/user")
# (#266) Limits on what one container may use, so a server (or an install) that
# forks or fills memory without end can't take the whole machine down.
# Generous on purpose: real servers shouldn't reach them (docs/how-it-works.md
# has the reasons). compare.py names them in its INCOMPLETE reasons.
PIDS_LIMIT = 1024         # processes AND threads
CPU_LIMIT = 4
SERVER_MEMORY = "4g"      # memory, including what is written to /tmp (a tmpfs)
SERVER_TMP_SIZE = "1g"
# pip writes the whole installed tree to /tmp first, and npm's download unpacks
# node_modules there, so both get a bigger /tmp and the memory to hold it.
INSTALL_MEMORY = "6g"
INSTALL_TMP_SIZE = "4g"
GIT_CLONE_MEMORY = "4g"
CPU_PERIOD_MICROSECONDS = 100_000
# No capabilities (a non-root user has none in use anyway), and no setuid
# program can give any. strace needs neither: it traces its own children.
NO_PRIVILEGES = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges"]


def limit_args(memory: str) -> list[str]:
    """(#266) `docker run` options that limit one container's use of the machine.

    --memory-swap is the total of memory and swap: the same value means no
    swap (without it, Docker allows as much swap again).
    The CPU limit is written as period and quota: exactly what `--cpus 4`
    sets, but `--cpus 4` refuses to start where Docker has fewer than 4 CPUs.
    """
    return ["--pids-limit", str(PIDS_LIMIT), "--memory", memory, "--memory-swap", memory,
            "--cpu-period", str(CPU_PERIOD_MICROSECONDS),
            "--cpu-quota", str(CPU_LIMIT * CPU_PERIOD_MICROSECONDS)]


# (#183) The hostname of every container that runs package code (the
# server's and the install's), via `docker run --hostname`. Without it Docker
# picks a random 12-hex id, so a lookup of it (git does one for its committer
# identity) differed between the two runs of a deep scan and between two
# scans, and the id itself says "this is a Docker container". The name is:
#   - fixed: both deep runs and two scans see the same one;
#   - neutral: no "sandglass", not 12 hex characters;
#   - not "localhost": that resolves through /etc/hosts, so a lookup of it
#     would never reach the DNS recorder (#147) and would vanish from reports.
# With --network none, /etc/hosts holds only localhost, so a lookup of this
# name still reaches the recorder and is reported (answered NXDOMAIN).
# Limit: the code is public, so this name is itself a signature to anyone
# who reads it; it only removes Docker's own random-id tell.
CONTAINER_HOSTNAME = "workstation"
# The server's working directory (#144): a fresh, empty folder in the scratch
# /tmp (already a tmpfs), so a server can write next to itself. No new mount,
# and writes there are judged by the policy like any other.
CONTAINER_WORKDIR = PurePosixPath("/tmp/work")
# (#171) The deep scan's sample files, built into the image by
# scripts/build_samples.py (see the Dockerfile), and where a deep run gets
# its own fresh copy, owned by the sandbox user. Quick runs have no copy.
IMAGE_SAMPLES = PurePosixPath(launcher.RUNTIME_DIR) / "samples"
CONTAINER_SAMPLES = CONTAINER_WORKDIR / "samples"

# The launcher (sandglass/launcher.py) runs first inside the traced Python as
# `python -S CONTAINER_LAUNCHER <server>`: it hides the trace stream from the
# server, starts the local network sink and the stdin relay, then runs the
# server. (#159) The Dockerfile copies the three into the image at a neutral
# path, so no command line in the container carries their source or the
# name Sandglass; the server can read every process's /proc/<pid>/cmdline.
CONTAINER_RUNTIME_DIR = PurePosixPath(launcher.RUNTIME_DIR)
CONTAINER_LAUNCHER = CONTAINER_RUNTIME_DIR / "run.py"
# host file -> its copy in the image (must match the Dockerfile's COPY lines)
IMAGE_HELPERS = {
    "launcher.py": CONTAINER_LAUNCHER,
    "netsink.py": PurePosixPath(launcher.SINK_SCRIPT),
    "stdin_relay.py": PurePosixPath(launcher.RELAY_SCRIPT),
    "dnssink.py": PurePosixPath(launcher.DNS_SCRIPT),  # (#147)
}
# Their source, as on the host: the image's copies must be the same (see
# check_image_helpers), and tests read it.
LAUNCHER = (PROJECT_ROOT / "sandglass" / "launcher.py").read_text(encoding="utf-8")
NETSINK = (PROJECT_ROOT / "sandglass" / "netsink.py").read_text(encoding="utf-8")
STDIN_RELAY = (PROJECT_ROOT / "sandglass" / "stdin_relay.py").read_text(encoding="utf-8")

# What strace records (-e trace=...): strace's file, process and network
# classes, plus:
#   memfd_create  an anonymous in-memory file (#77). Code written there can be
#                 run with execveat() without ever touching the disk.
#   io_uring_*    (#75) the kernel does io_uring's reads and opens itself, so
#                 strace can't see them; we can only see that a ring was used.
#   ptrace, process_vm_readv, process_vm_writev   (#84) tracing another
#                 process or reaching into its memory; refused by Sandglass's
#                 syscall filter (launcher.py), recorded as attempts to evade.
#                 (clone and clone3 are already in "process".)
#   pidfd_getfd, unshare, setns, userfaultfd   (#155) also refused by the
#                 filter, and recorded as attempts to evade like the above.
TRACED_SYSCALLS = ("file,process,network,memfd_create,"
                   "io_uring_setup,io_uring_enter,io_uring_register,"
                   "ptrace,process_vm_readv,process_vm_writev,"
                   "pidfd_getfd,unshare,setns,userfaultfd")


def filtered(argv: list[str], or_stop: bool = False) -> list[str]:
    """`argv` run through Sandglass's syscall filter (#155): the launcher in
    its --filter-then-exec mode installs the filter on itself, runs the
    self-test, then execs argv. The system Python (/usr/local/bin/python),
    -S: no site-packages, so no package code runs before the filter. The
    launcher by its path in the image (#159), never its source.

    `or_stop` (#268), for the containers without strace (npm download and git
    clone): argv never starts if the self-test shows the filter isn't active.
    The install doesn't use it: its trace shows the self-test, and
    compare.py judges it."""
    mode = launcher.FILTER_OR_STOP if or_stop else launcher.FILTER_THEN_EXEC
    return [str(CONTAINER_SYSTEM_PYTHON), "-S", str(CONTAINER_LAUNCHER), mode, *argv]


def to_container_path(host_path: Path) -> PurePosixPath:
    """Map a file inside the project on the host to its path inside the container."""
    relative = host_path.resolve().relative_to(PROJECT_ROOT)  # ValueError if outside
    return CONTAINER_PROJECT / relative.as_posix()


class SandboxError(RuntimeError):
    """The sandbox itself can't run (Docker missing, image not built, ...)."""


def detect_multiarch() -> str:
    """Ask Python INSIDE the image for its Debian multiarch triplet.

    e.g. "aarch64-linux-gnu" on Apple chips, "x86_64-linux-gnu" on CI runners.
    Asking the container (not the host) keeps the baseline correct on both.

    (#159) The same run also hashes the image's copies of the launcher, sink
    and relay: an image built from older code would run older helpers, so a
    mismatch stops here (SandboxError: rebuild the image).

    (#189) First, ensure_image(): the local image, else the version's
    published image pulled by digest, else the build command.
    """
    ensure_image()
    docker = shutil.which("docker") or "docker"
    paths = [str(path) for path in IMAGE_HELPERS.values()]
    query = ("import hashlib, sys, sysconfig; print(sysconfig.get_config_var('MULTIARCH') or '')\n"
             "for path in sys.argv[1:]:\n"
             "    try:\n"
             "        print(hashlib.sha256(open(path, 'rb').read()).hexdigest())\n"
             "    except OSError:\n"
             "        print('missing')")
    try:
        out = subprocess.run(
            [docker, "run", "--rm", "--network", "none", IMAGE, "python", "-c", query, *paths],
            capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SandboxError(f"could not run docker: {exc}") from None
    lines = out.stdout.split("\n")
    multiarch = lines[0].strip()
    if out.returncode != 0 or not multiarch:
        raise SandboxError(
            f"could not read multiarch from image '{IMAGE}' "
            f"(is it built? `docker build -t {IMAGE} .`): {out.stderr.strip()[:200]}"
        )
    stale = stale_helpers(lines[1:1 + len(paths)])
    if stale:
        raise SandboxError(f"the image '{IMAGE}' has older copies of {', '.join(stale)} than this "
                           f"checkout; rebuild it: `docker build -t {IMAGE} .`")
    return multiarch


def image_digests() -> dict[str, str]:
    """(#189) version -> recorded digest of its published image ({} if none)."""
    return json.loads(IMAGE_DIGESTS.read_text(encoding="utf-8"))


def build_command() -> str:
    """(#189) The exact command that builds the image for this version, in
    backticks: from this checkout when there is one, else from the version's
    git tag."""
    if (PROJECT_ROOT / "Dockerfile").is_file():
        return f"`docker build -t {IMAGE} .` in {PROJECT_ROOT}"
    return f"`docker build -t {IMAGE} {REPOSITORY_URL}#v{__version__}`"


def ensure_image() -> None:
    """(#189) Make sure the image `IMAGE` exists before anything runs in it.

    1. A local `sandglass-sandbox` image is used as it is: nothing is pulled
       (the helper-hash check in detect_multiarch still runs after this).
    2. Else, if image_digests.json records a digest for this version, pull
       ghcr.io/nabulsi019/sandglass-sandbox@<digest> and tag it `IMAGE`.
       A pull by digest only downloads layers, and Docker itself checks the
       content against the digest. As a second check, the pulled image's
       RepoDigests must contain the recorded digest, else SandboxError with
       both digests (INCOMPLETE, exit 3) and the image is not tagged, so
       nothing ever runs in it.
    3. Else (no digest, or the pull failed: no network, private package, no
       login, ...) SandboxError with the exact build command.
    """
    docker = shutil.which("docker") or "docker"
    build = build_command()
    try:
        local = subprocess.run([docker, "image", "inspect", IMAGE],
                               capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SandboxError(f"could not run docker: {exc}") from None
    if local.returncode == 0:
        return  # 1. the local image, as before #189

    digest = image_digests().get(__version__)
    if not digest:
        raise SandboxError(f"no image '{IMAGE}' here and no published image recorded for "
                           f"version {__version__}; build it: {build}")

    # 2. Pull by digest. Nothing runs in the image until the digest matches.
    reference = f"{PUBLISHED_IMAGE}@{digest}"
    print(f"No local image '{IMAGE}': pulling {reference}", file=sys.stderr)
    try:
        pulled = subprocess.run([docker, "pull", reference],
                                capture_output=True, text=True, timeout=PULL_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SandboxError(f"could not pull {reference} ({exc}); build it instead: {build}") from None
    if pulled.returncode != 0:
        raise SandboxError(f"could not pull {reference} ({pulled.stderr.strip()[:200]}); "
                           f"build it instead: {build}")

    # The second check: the pulled image's own record of its digests.
    try:
        inspected = subprocess.run([docker, "image", "inspect", "--format", "{{json .RepoDigests}}", reference],
                                   capture_output=True, text=True, timeout=60)
        repo_digests = json.loads(inspected.stdout) if inspected.returncode == 0 else []
    except (OSError, subprocess.TimeoutExpired, ValueError):
        repo_digests = []
    found = [entry.split("@", 1)[1] for entry in repo_digests or []
             if entry.startswith(f"{PUBLISHED_IMAGE}@")]
    if digest not in found:
        raise SandboxError(f"the pulled image's digest ({', '.join(found) or 'none'}) doesn't match "
                           f"the one recorded for version {__version__} ({digest}); refusing to use it. "
                           f"Build it instead: {build}")

    try:
        tagged = subprocess.run([docker, "tag", reference, IMAGE], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SandboxError(f"could not tag {reference} as '{IMAGE}': {exc}") from None
    if tagged.returncode != 0:
        raise SandboxError(f"could not tag {reference} as '{IMAGE}': {tagged.stderr.strip()[:200]}")
    print(f"Using {reference} as '{IMAGE}' (to replace it with a newer image later: "
          f"`docker rmi {IMAGE}`, then run again)", file=sys.stderr)


def image_identity() -> dict[str, str]:
    """(#264) Which image `IMAGE` is right now: {"digest": "sha256:...", "kind": ...}.

    kind "published": the digest image_digests.json records for this version,
      and Docker's own record of the image (RepoDigests) has it.
    kind "local": any other image, by its local image id (`.Id`). It is not a
      registry digest: it means something only on this machine, and building
      the image again gives a new one, even with nothing changed.
    A digest under our registry name alone is not enough for "published":
    with Docker's containerd store, `docker tag` gives a local image one too.

    Only `docker image inspect`: call ensure_image() first if the image may
    be missing. SandboxError if Docker or the image isn't there.
    """
    docker = shutil.which("docker") or "docker"
    try:
        out = subprocess.run([docker, "image", "inspect", "--format",
                              '{"id": {{json .Id}}, "repo_digests": {{json .RepoDigests}}}', IMAGE],
                             capture_output=True, text=True, timeout=60)
        found = json.loads(out.stdout) if out.returncode == 0 else {}
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        raise SandboxError(f"could not read the id of the image '{IMAGE}': {exc}") from None
    published = image_digests().get(__version__)
    if published and f"{PUBLISHED_IMAGE}@{published}" in (found.get("repo_digests") or []):
        return {"digest": published, "kind": "published"}
    if not DIGEST_RE.fullmatch(str(found.get("id"))):
        raise SandboxError(f"could not read the id of the image '{IMAGE}': "
                           f"{out.stderr.strip()[:200] or 'no image id in the answer'}")
    return {"digest": found["id"], "kind": "local"}


def stale_helpers(image_hashes: list[str]) -> list[str]:
    """(#159) The helpers whose copy in the image (by its sha256, in
    IMAGE_HELPERS order) differs from the file in this checkout."""
    stale = []
    for (name, _), image_hash in zip(IMAGE_HELPERS.items(), image_hashes + [""] * len(IMAGE_HELPERS)):
        host_hash = hashlib.sha256((PROJECT_ROOT / "sandglass" / name).read_bytes()).hexdigest()
        if image_hash.strip() != host_hash:
            stale.append(name)
    return stale


def docker_command(server_script: Path, server_args: list[str] = (),
                   env_names: list[str] = (), samples: bool = False) -> tuple[str, list[str]]:
    """Return (command, args) that run the server under strace in the sandbox.

    The trace comes out on the container's STDERR (see the module docstring);
    the caller saves that stream to a file on the host. `server_args` and
    `env_names`: the user's server setup (#144), see _traced_run_args.
    `samples` (#171, deep only): copy the sample files into the work dir first.
    """
    docker = shutil.which("docker") or "docker"
    # strace flags:
    #   -f               follow child processes and threads
    #   -tt              timestamp every line (microseconds)
    #   -y               print the path behind each fd (#122)
    #   -e               only the syscalls we care about (TRACED_SYSCALLS)
    #   --kill-on-exit   if strace dies, the server dies too (no untraced tail)
    #   -o /proc/self/fd/2   write to strace's own stderr; strace opens it
    #                    close-on-exec, so the server doesn't inherit that copy
    mounts = [
        "-v", f"{PROJECT_ROOT}:{CONTAINER_PROJECT}:ro",
        # Cover reports/ (old reports, traces) with an empty, read-only folder.
        "--mount", f"type=tmpfs,destination={CONTAINER_REPORTS},tmpfs-mode=0555,tmpfs-size=1m",
    ]
    return docker, _traced_run_args(str(to_container_path(server_script)), mounts,
                                    runtime_for(server_script),
                                    server_args=server_args, env_names=env_names, samples=samples)


# Variables the image has that a server shouldn't see (#146): the base image's
# build metadata, and the folder sh came from (/project or /package, which
# would show it's a fixture run or a scan). sh unsets them before tracing.
UNSET_BEFORE_TRACING = ("OLDPWD", "GPG_KEY", "PYTHON_VERSION", "PYTHON_SHA256")


def _traced_run_args(server_path: str, mounts: list[str], runtime: str, site_dir: str = "",
                     workdir: PurePosixPath = CONTAINER_PROJECT, server_args: list[str] = (),
                     env_names: list[str] = (), samples: bool = False) -> list[str]:
    """`docker run` arguments that run one server under strace, hardened.

    Shared by the fixture mode (docker_command) and scan mode
    (scan_run_command); only the mounts, `workdir` (Docker's -w) and
    `site_dir` differ. Either way the server itself runs in CONTAINER_WORKDIR (#144).

    `runtime` ("python" or "node") and `site_dir` (where pip installed a
    scanned package, or "") are launcher ARGUMENTS, not environment
    variables (#146): for a Python server the launcher and the server are one
    process, and /proc/self/environ would keep a variable even after the
    launcher deleted it.

    The user's server setup (#144): `server_args` go after them, as separate
    list items (never through a shell string), and the launcher hands them
    to the server. `env_names` become `-e NAME` with no value: Docker copies
    the value from its own environment, which the client sets, so values
    never appear on a command line.

    `samples` (#171, deep scans only): sh also copies the image's sample
    files to CONTAINER_SAMPLES, untraced and fresh for each run. A quick
    run's script is exactly the one without it.
    """
    # sh, before strace (so untraced): make the empty work folder, owned by
    # the sandbox user, go into it, and unset what the server shouldn't see.
    copy = f"cp -R {IMAGE_SAMPLES} {CONTAINER_SAMPLES} && " if samples else ""
    # Then "$@" is the server path, the runtime, the site dir and the
    # server's arguments, each passed on exactly as given. The launcher is a
    # file in the image (#159), never source on a command line.
    # -y (#122): print the file behind each fd, so a successful open shows the
    # file it really opened (= 3</home/x>), even through a symlink.
    strace = (f"mkdir -m 0700 {CONTAINER_WORKDIR} && cd {CONTAINER_WORKDIR} && {copy}"
              f"unset {' '.join(UNSET_BEFORE_TRACING)} && "
              f"exec strace -f -tt -y -e trace={TRACED_SYSCALLS} --kill-on-exit"
              f" -o /proc/self/fd/2 {CONTAINER_PYTHON} -S {CONTAINER_LAUNCHER} \"$@\" 3>/dev/null")
    env_args = [arg for name in env_names for arg in ("-e", name)]
    return [
        "run",
        "-i",                       # keep stdin open: it's the MCP stdio channel
        "--rm",                     # delete the container when it exits
        "--network", "none",        # no network interfaces except loopback
        "--read-only",              # container filesystem is read-only...
        "--tmpfs", f"/tmp:size={SERVER_TMP_SIZE}",  # ...except a scratch /tmp in memory
        "--user", CONTAINER_USER,   # never root inside the container
        "-e", f"HOME={CONTAINER_HOME}",  # the decoy home, never the host's
        # (#147) resolv.conf names only the DNS recorder the launcher starts
        # on the container's own loopback (no route added), and no search
        # domain, so each lookup is one name, recorded as asked.
        "--dns", "127.0.0.1", "--dns-search", ".",
        "--hostname", CONTAINER_HOSTNAME,  # (#183) fixed and neutral, not Docker's random id
        *limit_args(SERVER_MEMORY), *NO_PRIVILEGES,  # (#266)
        *env_args,
        *mounts,
        "-w", str(workdir),
        IMAGE,
        # sh runs before strace, so it isn't traced. "$1".."$3" are the server
        # path, the runtime and the site dir, as separate arguments; the
        # server's own arguments follow (#144). "launch" is sh's $0, a neutral
        # name (#159); sh then execs strace, so it's gone anyway.
        "sh", "-c", strace, "launch",
        server_path, runtime, site_dir, *server_args,
    ]


# ---------------------------------------------------------------------------
# Scan mode (`sandglass scan`, #19): install a package, then run it
# ---------------------------------------------------------------------------

# Where the scanned package is installed: a fresh Docker volume per scan,
# writable only for the install container, read-only for the server.
CONTAINER_PACKAGE = PurePosixPath("/package")
# Python packages go here (pip install --target); the launcher adds it to sys.path.
CONTAINER_SITE = CONTAINER_PACKAGE / "site"
# The files downloaded on the host, mounted read-only into the install container.
CONTAINER_DOWNLOAD = PurePosixPath("/download")
# The interpreter with pip (the image's /opt/venv, made by uv, has no pip).
CONTAINER_SYSTEM_PYTHON = PurePosixPath("/usr/local/bin/python")


def create_volume(name: str) -> None:
    """A new, empty Docker volume. Mounted at /package, it starts as a copy of
    the image's empty /package (owned by the sandbox user), so it's writable."""
    _docker(["volume", "create", name], "create the install volume")


def remove_volume(name: str) -> None:
    """Delete the volume (and the installed package) after the scan."""
    subprocess.run([shutil.which("docker") or "docker", "volume", "rm", "-f", name],
                   capture_output=True, text=True, timeout=60)


def _docker(args: list[str], what: str) -> subprocess.CompletedProcess:
    docker = shutil.which("docker") or "docker"
    try:
        out = subprocess.run([docker, *args], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SandboxError(f"could not {what}: {exc}") from None
    if out.returncode != 0:
        raise SandboxError(f"could not {what}: {out.stderr.strip()[:200]}")
    return out


def remove_container(name: str) -> None:
    """Stop and delete a container (e.g. an install that ran too long)."""
    subprocess.run([shutil.which("docker") or "docker", "rm", "-f", name],
                   capture_output=True, text=True, timeout=60)


def scan_install_command(volume: str, download_dir: Path, script: str, script_args: list[str],
                         env: dict | None = None, name: str | None = None) -> tuple[str, list[str]]:
    """`docker run` that installs the downloaded files into the volume, under strace (#16).

    Same hardening as the server's container (no network, read-only root,
    non-root, decoy home, no extra capabilities). The ONLY writable places are
    the volume at /package and the scratch /tmp. `script` is a fixed shell
    script from scan.py; package names only ever reach it as "$@" arguments.

    The trace: like the server's, strace writes it to the container's stderr
    and the host saves it (install-trace.txt). The traced shell's first act is
    `exec 2>&1`, so the installer and every install script it runs (npm's
    preinstall/postinstall) write to stdout (the install log) and never hold
    the trace stream. Before that line only Sandglass's filter and /bin/sh run.

    (#155) The first traced program is Sandglass's syscall filter (the
    launcher's --filter-then-exec mode, see `filtered`): it installs the
    filter on itself, runs the self-test, then execs that shell, so the
    installer and its children are filtered like the server; strace isn't.
    """
    docker = shutil.which("docker") or "docker"
    env_args = [arg for name, value in (env or {}).items() for arg in ("-e", f"{name}={value}")]
    # "$@" is the whole traced command, as separate arguments: the filter,
    # then the installer's shell with the fixed script and its arguments.
    # The outer sh runs before strace, so it isn't traced; the traced part
    # starts at the filter.
    # -y: print the folder behind each fd, so pip's and npm's dirfd-relative
    # calls (openat(3</tmp/pip-x>, "lib")) get real paths in the trace.
    traced = (f'exec strace -f -tt -y -e trace={TRACED_SYSCALLS} --kill-on-exit -o /proc/self/fd/2 "$@"')
    # "installer": the shell's $0, a neutral name (#159), visible to install scripts.
    installer = ["/bin/sh", "-c", f"exec 2>&1; {script}", "installer", *script_args]
    args = [
        "run", "--rm",
        *(["--name", name] if name else []),  # so it can be removed if it runs too long
        "--network", "none",        # offline: everything comes from /download
        "--read-only",
        "--tmpfs", f"/tmp:size={INSTALL_TMP_SIZE}",
        "--user", CONTAINER_USER,
        "-e", f"HOME={CONTAINER_HOME}",
        # (#183) The same fixed hostname as the server's run: install scripts
        # can read `uname -n` or $HOSTNAME too (Docker's random id is a
        # container tell), and a fixed name keeps two scans' install phases
        # comparable in `sandglass diff` (#27).
        "--hostname", CONTAINER_HOSTNAME,
        *limit_args(INSTALL_MEMORY), *NO_PRIVILEGES,  # (#266)
        *env_args,
        "-v", f"{download_dir}:{CONTAINER_DOWNLOAD}:ro",
        "-v", f"{volume}:{CONTAINER_PACKAGE}",   # the one writable mount
        "-w", str(CONTAINER_PACKAGE),
        IMAGE,
        "sh", "-c", traced, "install", *filtered(installer),
    ]
    return docker, args


# The npm download container (#138): where its output folder is mounted.
CONTAINER_OUT = PurePosixPath("/out")
# Its HOME: an empty folder in its tmpfs, so no decoy (or real) credentials are near npm.
DOWNLOAD_HOME = PurePosixPath("/tmp/home")


def npm_download_container_args(out_dir: Path, out_group: int, script: str, npm_command: list[str],
                                env: dict, network: str, name: str) -> list[str]:
    """`docker run` arguments of the npm DOWNLOAD container (#138).

    A separate, short-lived container, not the analysis sandbox: it only
    downloads. It is the one Sandglass container with network access
    (`network`, Docker's default bridge), and only for this step. npm runs
    with --ignore-scripts, may connect only to the registry and starts no
    program (scan.NPM_GUARD_JS, #267), so no package code runs here either.

    Hardening: non-root (the sandbox user), read-only root filesystem, every
    capability dropped, no privilege gain (setuid), HOME an empty folder in
    /tmp. The ONLY writable places are `out_dir` (at /out) and a tmpfs /tmp
    with noexec. The project is not mounted. `script` is a fixed shell script
    from scan.py; the npm command reaches it as "$@" arguments.

    `out_group` (the output folder's group, the host user's) is added to the
    user's groups: that is what lets it write into the folder on a Linux host
    (the folder is group-writable), without making the folder writable for
    every user.
    """
    env_args = [arg for key, value in env.items() for arg in ("-e", f"{key}={value}")]
    return [
        "run", "--rm",
        "--name", name,              # so it can be removed if it runs too long
        "--network", network,        # the download step only; the sandbox stays --network none
        "--read-only",
        "--tmpfs", f"/tmp:rw,noexec,nosuid,size={INSTALL_TMP_SIZE}",
        "--user", CONTAINER_USER,    # never root
        "--group-add", str(out_group),
        *limit_args(INSTALL_MEMORY), *NO_PRIVILEGES,  # (#266)
        "-e", f"HOME={DOWNLOAD_HOME}",
        *env_args,
        "-v", f"{out_dir}:{CONTAINER_OUT}",  # the one writable mount
        "-w", "/tmp",
        IMAGE,
        # (#155) npm runs through Sandglass's syscall filter here too, and
        # not at all if that isn't active (#268).
        "sh", "-c", script, "download", *filtered(npm_command, or_stop=True),
    ]


# (#190) The clone container's /tmp: room for one shallow fetch of a repository.
GIT_CLONE_TMPFS = "/tmp:rw,noexec,nosuid,size=1g"
# (#261) The biggest file the clone container may write (--ulimit fsize), so
# source.tar, which it writes to the host's temp folder, has a size limit
# while it is written, not only when it is checked: scan.MAX_ARCHIVE_BYTES
# plus 1 MB, so a tar just over that limit still gets check_archive's reason.
# Past it, git stops with "File too large". The limit is per file, so it also
# covers git's pack in /tmp (then the scan says that the fetch failed).
GIT_CLONE_MAX_FILE_BYTES = 501 * 1024 * 1024


def git_clone_container_args(out_dir: Path, out_group: int, script: str, url: str, commit: str,
                             env: dict, network: str, name: str) -> list[str]:
    """`docker run` arguments of the git CLONE container (#190).

    Hardened exactly like the npm download container (npm_download_container_args,
    which stays unchanged; a test checks they don't drift apart): non-root,
    read-only root filesystem, every capability dropped, no privilege gain,
    HOME an empty folder in /tmp, the scan's temp folder its one mount (at
    /out), no project mount. The differences: less memory and a smaller /tmp
    (#266), and a limit on the size of any file it writes (#261).

    `script` is scan.GIT_CLONE_SCRIPT; the URL and the commit reach it only as
    "$1" and "$2". The whole shell runs behind Sandglass's syscall filter
    (#155, `filtered`), so git and everything it starts are filtered.
    `network`: Docker's bridge for GitHub, "none" for the local test repository.
    """
    env_args = [arg for key, value in env.items() for arg in ("-e", f"{key}={value}")]
    return [
        "run", "--rm",
        "--name", name,              # so it can be removed if it runs too long
        "--network", network,        # the clone step only; the sandbox stays --network none
        "--read-only",
        "--tmpfs", GIT_CLONE_TMPFS,
        "--user", CONTAINER_USER,    # never root
        "--group-add", str(out_group),
        *limit_args(GIT_CLONE_MEMORY), *NO_PRIVILEGES,  # (#266)
        "--ulimit", f"fsize={GIT_CLONE_MAX_FILE_BYTES}",
        "-e", f"HOME={DOWNLOAD_HOME}",
        *env_args,
        "-v", f"{out_dir}:{CONTAINER_OUT}",  # the one writable mount
        "-w", "/tmp",
        IMAGE,
        *filtered(["/bin/sh", "-c", script, "clone", url, commit], or_stop=True),  # (#268)
    ]


def scan_run_command(volume: str, server_path: str, runtime: str, server_args: list[str] = (),
                     env_names: list[str] = (), samples: bool = False) -> tuple[str, list[str]]:
    """`docker run` that runs the installed package's server under strace.

    The ONLY mount is the package's volume, READ-ONLY at /package (#20). The
    project is NOT mounted: a scanned package can't read Sandglass's code,
    policies, fixtures or reports (its launcher, sink and relay arrive as
    arguments). Docker starts in /package; the server runs in
    CONTAINER_WORKDIR (#144). `server_args`, `env_names`, `samples` (#171):
    see _traced_run_args.
    """
    docker = shutil.which("docker") or "docker"
    mounts = ["-v", f"{volume}:{CONTAINER_PACKAGE}:ro"]
    # Read by the launcher after the fd swap (sandglass/launcher.py, step 4).
    # An npm "bin" file doesn't always end in .js, so the runtime is passed.
    site_dir = str(CONTAINER_SITE) if runtime == "python" else ""
    return docker, _traced_run_args(server_path, mounts, runtime, site_dir, workdir=CONTAINER_PACKAGE,
                                    server_args=server_args, env_names=env_names, samples=samples)
