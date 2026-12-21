"""The environment a sandboxed server started with, recorded on the host (#193).

A server can behave differently with other variables: only outside CI, only
under one LANG. So the report records which environment was tested. It is
worked out on the HOST, from what Sandglass itself passes, never by asking
the server or the container:

  1. the image's own variables (`docker image inspect`, Config.Env), minus
     the ones sh unsets before tracing (sandbox.UNSET_BEFORE_TRACING);
  2. HOSTNAME, the value after `--hostname` in the `docker run` arguments
     (#183, sandbox.CONTAINER_HOSTNAME); without one, Docker's random
     container id, not recorded;
  3. the `docker run` arguments' `-e`: `-e NAME=VALUE` (HOME, the decoy home)
     with its value, a bare `-e NAME` (the user's --env) with its NAME only;
  4. PWD, the work dir sh goes into before tracing;
  5. the four proxy variables the launcher points at the network sink (it
     also removes NO_PROXY and any SANDGLASS* name).

Later steps replace earlier ones, in that order, as in the container. An
--env value is never recorded: Docker copies it from its own environment and
it is never on a command line (#144), and it is not in this record either.

A list of common variables the server did NOT have (CI, TERM, ...) goes
with it, so a reader can see what wasn't tested. If `docker image inspect`
fails, the image's variables are "unknown", never guessed.
"""

import json
import shutil
import subprocess

from sandglass import launcher, sandbox

INSPECT_TIMEOUT_SECONDS = 10
# Set by the launcher (sandglass/launcher.py, step 2) to the network sink's URL.
# tests/test_environment.py checks that launcher.py still names these four.
PROXY_NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
# Common variables a server may look at, listed as "not set" unless present.
NOT_SET_NAMES = ("CI", "GITHUB_ACTIONS", "TERM", "USER", "TZ", "LC_ALL")

# Where each variable came from, as the report shows it.
FROM_IMAGE = f"the image ({sandbox.IMAGE})"
FROM_DOCKER_HOSTNAME = "Docker: a random container id, not recorded"
FROM_HOSTNAME = "Sandglass (docker run --hostname)"
FROM_SANDGLASS = "Sandglass (docker run -e)"
FROM_ENV = "--env, value not recorded"
FROM_WORKDIR = "sh: the work dir, before tracing"
FROM_LAUNCHER = "the launcher: the network sink"


def image_env(image: str = sandbox.IMAGE) -> list[str] | None:
    """The image's Config.Env ("NAME=VALUE" items), or None if it can't be
    read: docker missing, a non-zero exit, a timeout or output that isn't a
    JSON list of strings. Never raises."""
    docker = shutil.which("docker") or "docker"
    try:
        out = subprocess.run([docker, "image", "inspect", "--format", "{{json .Config.Env}}", image],
                             capture_output=True, text=True, timeout=INSPECT_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    try:
        env = json.loads(out.stdout)
    except ValueError:
        return None
    if env is None:
        return []  # an image with no ENV at all
    if not isinstance(env, list) or not all(isinstance(item, str) for item in env):
        return None
    return env


def _docker_env_args(docker_args: list[str]) -> list[str]:
    """The values of every `-e`/`--env` in the `docker run` arguments, up to
    the image name (what follows it is the container's command, not Docker's)."""
    found = []
    for i, arg in enumerate(docker_args):
        if arg == sandbox.IMAGE:
            break
        if arg in ("-e", "--env") and i + 1 < len(docker_args):
            found.append(docker_args[i + 1])
    return found


def _docker_hostname(docker_args: list[str]) -> str | None:
    """(#183) The value after `--hostname` in the `docker run` arguments, up
    to the image name, or None if there is none."""
    for i, arg in enumerate(docker_args):
        if arg == sandbox.IMAGE:
            break
        if arg == "--hostname" and i + 1 < len(docker_args):
            return docker_args[i + 1]
    return None


def environment_record(docker_args: list[str], image_vars: list[str] | None) -> dict:
    """What the server's environment was, from the `docker run` arguments and
    the image's Config.Env (None: unknown). Pure: no Docker needed.

    Returns {"variables": [{"name", "value" (None: not recorded), "source"}],
    "not_set": [names], "image_variables": "recorded" or "unknown"}.
    """
    variables: dict[str, dict] = {}

    def put(name: str, value: str | None, source: str) -> None:
        variables[name] = {"name": name, "value": value, "source": source}

    # 1. The image's own variables. sh unsets some before tracing.
    for item in image_vars or []:
        name, _, value = item.partition("=")
        put(name, value, FROM_IMAGE)
    # 2. Docker sets HOSTNAME in every container: the --hostname Sandglass
    #    passes (#183), or else a random id, not recorded.
    hostname = _docker_hostname(docker_args)
    if hostname is None:
        put("HOSTNAME", None, FROM_DOCKER_HOSTNAME)
    else:
        put("HOSTNAME", hostname, FROM_HOSTNAME)
    # 3. docker run -e: NAME=VALUE is Sandglass's own (HOME); a bare NAME is
    #    the user's --env, whose value is never recorded.
    for arg in _docker_env_args(docker_args):
        name, has_value, value = arg.partition("=")
        if has_value:
            put(name, value, FROM_SANDGLASS)
        else:
            put(name, None, FROM_ENV)
    # 4. sh, before strace: unset these, then cd into the work dir.
    for name in sandbox.UNSET_BEFORE_TRACING:
        variables.pop(name, None)
    put("PWD", str(sandbox.CONTAINER_WORKDIR), FROM_WORKDIR)
    # 5. The launcher: no Sandglass name (#146), the proxies at the sink.
    for name in [n for n in variables if n.upper().startswith("SANDGLASS")]:
        del variables[name]
    for name in PROXY_NAMES:
        put(name, launcher.SINK_URL, FROM_LAUNCHER)
    for name in ("NO_PROXY", "no_proxy"):  # the launcher removes these too
        variables.pop(name, None)

    return {
        "variables": [variables[name] for name in sorted(variables)],
        "not_set": [name for name in NOT_SET_NAMES if name not in variables],
        "image_variables": "unknown" if image_vars is None else "recorded",
    }
