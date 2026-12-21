"""Check a policy file and say in plain words what it allows (#220).

A person describes a policy to their assistant ("this server may read my
notes folder and nothing else"); the assistant writes the file from the
closest template. Before the scan, Sandglass checks it here and reads it
back: is it valid (the exact error if not), what it allows, and which lines
are risky. Everything here is fixed rules, never a model: the same file
always gives the same words.

Why the warnings matter: a policy that allows too much gives a CLEAN that
means little (`read_allow: /` with no `read_deny` lets a server read the
decoy credentials without a violation). The read-back and the warnings are
the guard, so `sandglass serve` and the report always show them.

    validate(path) -> {"valid", "errors", "summary", "warnings", "sha256"}
    describe(path) -> {"summary", "warnings", "sandbox_note"}  (for the report)
"""

import hashlib
import posixpath
import re
import tempfile
from pathlib import Path

import yaml

from sandglass import sandbox
from sandglass.compare import _is_under
from sandglass.policy import AGENT_CONFIG_PATHS, Policy, PolicyError, load_policy

# Shown with every summary: the paths in a policy are paths in the sandbox.
SANDBOX_NOTE = ("This scan ran in Sandglass's sandbox against stand-in files (a decoy home with fake "
                "credentials), not your real folders; a path in the policy means that path inside the sandbox.")
# The same, before the scan (validate-policy and the validate_policy tool).
CHECK_NOTE = ("A scan runs in Sandglass's sandbox against stand-in files (a decoy home with fake "
              "credentials), not your real folders; a path in the policy means that path inside the sandbox.")

# What every scan allows besides the policy's own lists (reads only).
ALWAYS_ALLOWED = "Always allowed (reads only): the interpreter, the installed package, the container baseline"

# validate() checks a policy the way a scan loads it, before the package is
# known: these stand in for the values only Docker and the download know.
# Neither changes whether a policy is valid or what it allows.
STAND_IN_MULTIARCH = "x86_64-linux-gnu"
STAND_IN_ENTRY = f"{sandbox.CONTAINER_PACKAGE}/(entry point not known yet)"  # client.PENDING_ENTRY

# Folders where credentials live: the real home folders, and the sandbox's decoy home.
HOME_FOLDERS = ("/home", "/root", str(sandbox.CONTAINER_HOME))

# The keys policy.py reads. Any other key is silently ignored by the loader,
# so a typo (read_dney) would change nothing without a warning.
KNOWN_KEYS = {"name", "description", "filesystem", "network", "process", "runtime_allow"}
KNOWN_SECTION_KEYS = {
    "filesystem": {"read_allow", "read_deny", "write_allow", "agent_config_exempt"},
    "network": {"allow", "allow_domains"},
    "process": {"exec_allow"},
}
# Where any install may write (baselines/install.yaml): an exempt agent config
# file there (#224) isn't reported in the install phase.
INSTALL_WRITABLE = (str(sandbox.CONTAINER_PACKAGE), "/tmp")
# The templates' runtime_allow entries. Anything else there is a read allow
# that the summary's "Reads:" line doesn't show.
TEMPLATE_RUNTIME = ("{python_base}", "{venv}", "{server_script}", "={server_dir}")


# ---------------------------------------------------------------------------
# validate(): the scan's own checks, then the read-back
# ---------------------------------------------------------------------------

def validate(path: str | Path) -> dict:
    """Check the policy file exactly as a scan does; return
    {"valid", "errors", "summary", "warnings", "sha256"}. An invalid file
    has exactly one error and no summary or warnings."""
    result = {"valid": False, "errors": [], "summary": [], "warnings": [], "sha256": None}
    try:
        data = Path(path).read_bytes()  # read ONCE: the sha256 and the check are of these bytes
    except OSError as exc:
        result["errors"] = [str(exc)]
        return result
    result["sha256"] = hashlib.sha256(data).hexdigest()
    with tempfile.TemporaryDirectory(prefix="sandglass-policy-") as tmp:
        copy = Path(tmp) / "policy.yaml"
        copy.write_bytes(data)
        try:
            # The scan's load (client._scan_policy before the download): it
            # refuses relative paths first (check_scan_paths), then checks every
            # key and type, and fills the placeholders with container paths.
            policy = load_policy(copy, in_sandbox=True, multiarch=STAND_IN_MULTIARCH,
                                 container_script=STAND_IN_ENTRY, package_dir=str(sandbox.CONTAINER_PACKAGE))
            raw = _raw(copy)
        except yaml.YAMLError as exc:
            result["errors"] = [_yaml_error(exc)]
            return result
        except (PolicyError, OSError, UnicodeDecodeError) as exc:
            # An error that names the file names the person's file, not the copy.
            result["errors"] = [str(exc).replace(str(copy), str(path))]
            return result
    result.update(valid=True, summary=summary(policy), warnings=warnings(policy, raw))
    return result


def describe(path: str | Path) -> dict:
    """What the report shows next to the policy: the summary, the warnings
    and the sandbox note. The caller has already loaded the policy."""
    checked = validate(path)
    return {"summary": checked["summary"], "warnings": checked["warnings"], "sandbox_note": SANDBOX_NOTE}


def _raw(path: str | Path) -> dict:
    """The YAML as written (load_policy has already checked it's a mapping)."""
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


# A quoted token in PyYAML's problem text ('alias', "tag", '\t'): text from the file.
QUOTED_RE = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"")
# What may remain of PyYAML's own words once quoted tokens are gone.
UNSAFE_PROBLEM_RE = re.compile(r"[^A-Za-z0-9 <>,.:()-]")


def _yaml_error(exc: yaml.YAMLError) -> str:
    """A YAML error as the problem and where it is, never the file's text:
    PyYAML's message quotes the lines around the error, and its problem
    can quote a token from the file (an alias, anchor or tag name), so
    quoted tokens become "(text from the file)" and anything else odd goes."""
    problem = getattr(exc, "problem", None) or "the file can't be parsed"
    problem = QUOTED_RE.sub("(text from the file)", str(problem))
    problem = " ".join(UNSAFE_PROBLEM_RE.sub(" ", problem).split())[:120]
    mark = getattr(exc, "problem_mark", None)
    where = f" (line {mark.line + 1}, column {mark.column + 1})" if mark else ""
    return f"not valid YAML: {problem}{where}"


# ---------------------------------------------------------------------------
# summary(): what the policy allows, in plain words
# ---------------------------------------------------------------------------

def _paths(paths: list) -> str:
    return ", ".join(str(p) for p in paths)


def _where(allow: list, deny: list) -> str:
    """'any file', 'any file except under /home, /root', 'only inside /data', 'none'."""
    if not allow:
        return "none"
    text = "any file" if any(_normal(p) == "/" for p in allow) else f"only inside {_paths(allow)}"
    if deny:
        text += (" except under " if text == "any file" else ", except under ") + _paths(deny)
    return text


def _domain(domain: str) -> str:
    return f"any subdomain of {domain[2:]}" if domain.startswith("*.") else domain


def _agent_config_exempt(policy: Policy) -> list[str]:
    """(#224) The agent config files this policy exempts from the rule."""
    return [path for path in AGENT_CONFIG_PATHS if path not in policy.agent_config_deny]


def _agent_configs(policy: Policy) -> str:
    """(#224) The rule's line, in all three states: without it, "Writes: only
    inside /tmp" would be wrong about /tmp/work/.mcp.json."""
    line = "Agent config files (e.g. .mcp.json, .cursor/mcp.json): "
    if not policy.agent_config_deny:
        return line + "no special rule (turned off); writes are judged like any other write"
    line += "any write is a violation, even where writes are allowed"
    exempt = _agent_config_exempt(policy)
    return line + (f", except to {_paths(exempt)} (judged like any other write)" if exempt else "")


def summary(policy: Policy) -> list[str]:
    """The policy's lists as plain-English lines, by fixed rules."""
    return [
        f"Reads: {_where(policy.read_allow, policy.read_deny)}",
        f"Writes: {_where(policy.write_allow, [])}",
        _agent_configs(policy),
        "Network: " + ("direct connections allowed (not judged)" if policy.network_allow
                       else "no direct connections"),
        "Domains (through Sandglass's local sink, nothing leaves the sandbox): "
        + (", ".join(_domain(d) for d in policy.allow_domains) or "none"),
        "Programs: " + (f"the server itself, and {_paths(policy.exec_allow)}" if policy.exec_allow
                        else "none besides the server itself"),
        ALWAYS_ALLOWED,
    ]


# ---------------------------------------------------------------------------
# warnings(): one per risky line, naming it
# ---------------------------------------------------------------------------

def _normal(path) -> str:
    """A path as compare.py would match it: "//home" and "/home/" are /home."""
    return posixpath.normpath("/" + str(path).lstrip("/"))


def _exposed_homes(entry, read_deny: list) -> list[str]:
    """The home folders (or parts of them) a read_allow entry lets the
    server read that read_deny doesn't cover. An entry above a home folder
    ("/") exposes the folder; one inside it exposes itself."""
    entry, deny = _normal(entry), [_normal(d) for d in read_deny]
    exposed = set()
    for home in HOME_FOLDERS:
        if _is_under(entry, [home]):
            reachable = entry   # /home/sandglass/notes: that folder
        elif _is_under(home, [entry]):
            reachable = home    # /: all of /home
        else:
            continue
        if not _is_under(reachable, deny):
            exposed.add(reachable)
    # /home already says /home/sandglass.
    return sorted(p for p in exposed if not any(p != q and _is_under(p, [q]) for q in exposed))


def warnings(policy: Policy, raw: dict) -> list[str]:
    """Risky lines, one warning each. (a)-(e) and (h) read the loaded policy (normal
    paths); (f) and (g) need the YAML as written."""
    out = []
    for entry in policy.read_allow:
        # (a) home folders, where credentials live
        exposed = _exposed_homes(entry, policy.read_deny)
        if exposed:
            out.append(f"filesystem.read_allow: '{entry}' lets the server read {_paths(exposed)} "
                       "(home folders, where credentials live) without a violation; add them to "
                       "read_deny or allow a narrower folder")
        # (b) everything
        if _normal(entry) == "/" and not policy.read_deny:
            out.append("filesystem.read_allow: '/' with no read_deny lets the server read every file "
                       "in the sandbox without a violation")
    # (h) the agent config rule (#224), turned off or narrowed
    if not policy.agent_config_deny:
        out.append("filesystem.agent_config_exempt turns the agent config rule off: an install that adds an MCP "
                   "server entry to an AI agent's config in /package or /tmp/work is then not reported, and a "
                   "server's write is a violation only where write_allow doesn't cover it")
    else:
        out += [f"filesystem.agent_config_exempt: '{path}' (an AI agent's config file) is judged like any other "
                "write: allowed where write_allow covers it"
                + (", and an install may write it without a report" if _is_under(path, INSTALL_WRITABLE) else "")
                for path in _agent_config_exempt(policy)]
    # (c) wildcard domains
    out += [f"network.allow_domains: '{d}' allows every subdomain of {d[2:]}"
            for d in policy.allow_domains if d.startswith("*.")]
    # (d) the network
    if policy.network_allow:
        out.append("network.allow: true: direct connections are not judged, so a server that sends "
                   "data anywhere can still be CLEAN")
    # (e) programs
    out += [f"process.exec_allow: '{p}' lets the server run this program without a violation"
            for p in policy.exec_allow]
    # (f) keys the loader ignores
    out += [f"unknown key '{key}' is ignored (a typo?): the policy is judged as if it weren't there"
            for key in _unknown_keys(raw)]
    # (g) runtime_allow entries the templates don't have
    out += [f"runtime_allow: '{item}' is not one of the templates' entries; runtime_allow allows reads, "
            "so this is a read allow the summary's \"Reads:\" line doesn't show"
            for item in raw.get("runtime_allow", []) if item not in TEMPLATE_RUNTIME]
    return out


def _unknown_keys(raw: dict) -> list[str]:
    """Keys policy.py doesn't read, e.g. "filesystem.read_dney"."""
    unknown = [str(key) for key in raw if key not in KNOWN_KEYS]
    for section, known in KNOWN_SECTION_KEYS.items():
        unknown += [f"{section}.{key}" for key in raw.get(section, {}) if key not in known]
    return unknown
