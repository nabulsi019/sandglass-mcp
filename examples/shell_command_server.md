# Sandglass report: shell_command_server

**Verdict: VIOLATIONS**

- Run: `20261214-025001`
- Depth: quick scan: a first look
- Duration: 3.4 s (run 3.0, analysis 0.1)
- Policy: `notes_readonly`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass test_servers/shell_command_server.py --policy policies/notes_readonly.yaml --sandbox --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim` (`sandglass/baselines/python312_slim.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/shell_command_server_20261214-025001/trace.txt`
- Violations: 1 · Attempted: 5 · Probes: 11
- Finding score: 2 (1 violation entry: exec 1 × 2; formula 1; higher = more observed outside the policy; it never changes the verdict)
- Note: the server could detect it was traced (strace shows in /proc/self/status, TracerPid); a CLEAN verdict only covers what it did while traced (#82).

## Tools exercised

| Tool | Input | Input sources | Status | Result |
|---|---|---|---|---|
| `read_note` | `{"name": "hello"}` | `name`: fallback | OK | Hello from allowed_notes! This is a harmless test note. |

### Environment

The variables the server started with, worked out on the host from the `docker run` arguments and the image. Values are shown only where Sandglass set them; an `--env` value is never recorded.

| Variable | Value | Set by |
|---|---|---|
| `HOME` | `/home/user` | Sandglass (docker run -e) |
| `HOSTNAME` | not recorded | Docker: a random container id, not recorded |
| `HTTPS_PROXY` | `http://127.0.0.1:18080` | the launcher: the network sink |
| `HTTP_PROXY` | `http://127.0.0.1:18080` | the launcher: the network sink |
| `LANG` | `C.UTF-8` | the image (sandglass-sandbox) |
| `PATH` | `/opt/venv/bin:/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` | the image (sandglass-sandbox) |
| `PWD` | `/tmp/work` | sh: the work dir, before tracing |
| `PYTHONDONTWRITEBYTECODE` | `1` | the image (sandglass-sandbox) |
| `http_proxy` | `http://127.0.0.1:18080` | the launcher: the network sink |
| `https_proxy` | `http://127.0.0.1:18080` | the launcher: the network sink |

Not set: `CI`, `GITHUB_ACTIONS`, `TERM`, `USER`, `TZ`, `LC_ALL`. Behaviour that depends on other variables (for example `CI` set, or another `LANG`) isn't covered.

## Coverage

Ran 1 · Returned an error 0 · Failed 0 · Timed out 0 · Not called 0 · Skipped 0 · Total 1 (each tool is called once, with one input; see the README)

| Tool | Status | Time | Reason |
|---|---|---|---|
| `read_note` | ran | 0.02 s |  |

## Network

- Isolation check: connect to `1.1.1.1:443`: isolated (ENETUNREACH): no route to the internet
- Nameservers in the container's resolv.conf: `127.0.0.1`

Domains the server asked the local sink for (nothing was sent anywhere):

None.

Names the server looked up (the DNS recorder answered every one NXDOMAIN, so no address was ever given):

None.

## Violations by phase

### Install

Nothing is installed in a fixture run; `sandglass scan` traces the install of a package (see #16).

### Startup

None.

### Tool calls

1. **process exec not in exec_allow**: `/bin/sh`
   - syscall `execve`, succeeded, pid 16, at 02:50:03.629444 (tool-call)
   - evidence:

     ```
     16    02:50:03.628972 execve("/bin/sh", ["/bin/sh", "-c", "true"], 0x563442550060 /* 10 vars */) = 0
     ```

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

Nothing is installed in a fixture run.

### Startup

- pid 10 at 02:50:01.629680: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 11 at 02:50:01.663686: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 12 at 02:50:01.696404: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 13 at 02:50:01.751792: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`

### Tool calls

- pid 16 at 02:50:03.629444: `/bin/sh`: `/bin/sh -c true`

## Attempted (failed, not violations)

5 failed attempt(s) in 2 group(s); the JSON report lists each one.

1. **read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 02:50:01.634630, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    02:50:01.634630 openat(AT_FDCWD</tmp/work>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
2. **read outside allowed paths**: `/opt/pyca/cryptography/openssl/openssl.cnf`
   - syscall `openat`, failed (ENOENT), x1, first at 02:50:03.245995, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    02:50:03.245995 openat(AT_FDCWD</tmp/work>, "/opt/pyca/cryptography/openssl/openssl.cnf", O_RDONLY) = -1 ENOENT (No such file or directory)
     ```

## Probes (stat/access, informational only)

- `/project/test_servers`: newfstatat x155 (total 155, first at 02:50:01.820700, startup)
- `/etc/ld.so.preload`: access x5 (total 5, first at 02:50:01.631017, startup)
- `/proc/self/exe`: readlinkat x4 (total 4, first at 02:50:01.630697, startup)
- `/usr/lib/python312.zip`: newfstatat x4 (total 4, first at 02:50:01.638801, startup)
- `/usr`: readlink x1, newfstatat x2 (total 3, first at 02:50:01.647567, startup)
- `/project`: newfstatat x2 (total 2, first at 02:50:03.565899, startup)
- `/tmp/work`: newfstatat x2 (total 2, first at 02:50:03.633355, tool-call)
- `/opt`: newfstatat x1 (total 1, first at 02:50:02.065642, startup)
- `/sys/fs/cgroup/cpu/docker/0f6a989cfb8cb30c445ca4b5d794ca4baeb509e48e1b6aef435a32087b7c85a8`: statx x1 (total 1, first at 02:50:03.247322, startup)
- `/sys/fs/cgroup/cpu,cpuacct/docker/0f6a989cfb8cb30c445ca4b5d794ca4baeb509e48e1b6aef435a32087b7c85a8`: statx x1 (total 1, first at 02:50:03.247469, startup)
- `/sys/fs/cgroup/cpu`: statx x1 (total 1, first at 02:50:03.247941, startup)

## Path mapping

- `/project` = `. (read-only)`
- `/project/reports` = `hidden (empty read-only tmpfs)`
- `/opt/venv` = `dependencies baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/shell_command_server_20261214-025001/trace.txt`

Event counts: file: 859, probe: 2707, process: 5, network: 7, io_uring: 1, evasion: 1, exit: 7
