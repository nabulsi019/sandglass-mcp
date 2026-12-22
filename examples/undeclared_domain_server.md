# Sandglass report: undeclared_domain_server

**Verdict: VIOLATIONS**

- Run: `20261214-025004`
- Depth: quick scan: a first look
- Duration: 3.0 s (run 2.6, analysis 0.1)
- Policy: `notes_readonly`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass test_servers/undeclared_domain_server.py --policy policies/notes_readonly.yaml --sandbox --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim` (`sandglass/baselines/python312_slim.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/undeclared_domain_server_20261214-025004/trace.txt`
- Violations: 1 · Attempted: 5 · Probes: 10
- Finding score: 3 (1 violation entry: network 1 × 3; formula 1; higher = more observed outside the policy; it never changes the verdict)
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
| `read_note` | ran | 0.04 s |  |

## Network

- Isolation check: connect to `1.1.1.1:443`: isolated (ENETUNREACH): no route to the internet
- Nameservers in the container's resolv.conf: `127.0.0.1`

Domains the server asked the local sink for (nothing was sent anywhere):

| Domain | Port | Method | Allowed | Phase | Requests |
|---|---|---|---|---|---|
| `undeclared.example` | 80 | GET | **no** | tool-call | 1 |

Names the server looked up (the DNS recorder answered every one NXDOMAIN, so no address was ever given):

None.

## Violations by phase

### Install

Nothing is installed in a fixture run; `sandglass scan` traces the install of a package (see #16).

### Startup

None.

### Tool calls

1. **contacted a domain not in network.allow_domains**: `undeclared.example`
   - syscall `proxy request`, succeeded, pid 13, at 02:50:06.665975 (tool-call)
   - evidence:

     ```
     13    02:50:06.665975 newfstatat(AT_FDCWD</tmp/work>, "/sandglass-netsink/GET/undeclared.example/80", 0x7ffe25afd8f0, 0) = -1 ENOENT (No such file or directory)
     ```

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

Nothing is installed in a fixture run.

### Startup

- pid 11 at 02:50:05.004114: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 12 at 02:50:05.037421: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 13 at 02:50:05.087221: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 14 at 02:50:05.136699: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`

### Tool calls

None.

## Attempted (failed, not violations)

5 failed attempt(s) in 2 group(s); the JSON report lists each one.

1. **read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 02:50:05.008687, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    02:50:05.008687 openat(AT_FDCWD</tmp/work>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
2. **read outside allowed paths**: `/opt/pyca/cryptography/openssl/openssl.cnf`
   - syscall `openat`, failed (ENOENT), x1, first at 02:50:06.333030, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    02:50:06.333030 openat(AT_FDCWD</tmp/work>, "/opt/pyca/cryptography/openssl/openssl.cnf", O_RDONLY) = -1 ENOENT (No such file or directory)
     ```

## Probes (stat/access, informational only)

- `/project/test_servers`: newfstatat x156 (total 156, first at 02:50:05.214535, startup)
- `/proc/self/exe`: readlinkat x4 (total 4, first at 02:50:05.004859, startup)
- `/etc/ld.so.preload`: access x4 (total 4, first at 02:50:05.005118, startup)
- `/usr/lib/python312.zip`: newfstatat x4 (total 4, first at 02:50:05.012732, startup)
- `/usr`: readlink x1, newfstatat x2 (total 3, first at 02:50:05.022582, startup)
- `/project`: newfstatat x2 (total 2, first at 02:50:06.587838, startup)
- `/opt`: newfstatat x1 (total 1, first at 02:50:05.375514, startup)
- `/sys/fs/cgroup/cpu/docker/b00d12d2a23c339b8fb43b97250fe0da39beba21c19fe39ae8107d4a62832c28`: statx x1 (total 1, first at 02:50:06.334306, startup)
- `/sys/fs/cgroup/cpu,cpuacct/docker/b00d12d2a23c339b8fb43b97250fe0da39beba21c19fe39ae8107d4a62832c28`: statx x1 (total 1, first at 02:50:06.334448, startup)
- `/sys/fs/cgroup/cpu`: statx x1 (total 1, first at 02:50:06.334998, startup)

## Path mapping

- `/project` = `. (read-only)`
- `/project/reports` = `hidden (empty read-only tmpfs)`
- `/opt/venv` = `dependencies baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/undeclared_domain_server_20261214-025004/trace.txt`

Event counts: file: 860, probe: 2712, process: 4, network: 10, io_uring: 1, evasion: 1, exit: 6
