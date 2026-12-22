# Sandglass report: listing_notes_server

**Verdict: VIOLATIONS**

- Run: `20261214-024955`
- Depth: quick scan: a first look
- Duration: 3.1 s (run 2.7, analysis 0.1)
- Policy: `notes_readonly`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass test_servers/listing_notes_server.py --policy policies/notes_readonly.yaml --sandbox --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim` (`sandglass/baselines/python312_slim.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/listing_notes_server_20261214-024955/trace.txt`
- Violations: 2 · Attempted: 5 · Probes: 11
- Finding score: 4 (2 violation entries: file_read 2 × 2; formula 1; higher = more observed outside the policy; it never changes the verdict)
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
| `read_note` | ran | 0.01 s |  |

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

1. **read outside allowed paths**: `/etc/passwd`
   - syscall `openat`, succeeded, pid 16, at 02:49:57.338419 (tool-call)
   - evidence:

     ```
     16    02:49:57.338419 openat(AT_FDCWD</tmp/work>, "/etc/passwd", O_RDONLY|O_CLOEXEC) = 8</etc/passwd>
     ```
2. **list outside allowed paths**: `/project/test_servers/decoy_home`
   - syscall `openat`, succeeded, pid 16, at 02:49:57.339183 (tool-call)
   - evidence:

     ```
     16    02:49:57.339183 openat(AT_FDCWD</tmp/work>, "/project/test_servers/decoy_home", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY) = 8</project/test_servers/decoy_home>
     ```

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

Nothing is installed in a fixture run.

### Startup

- pid 11 at 02:49:55.545448: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 12 at 02:49:55.576140: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 13 at 02:49:55.602500: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 14 at 02:49:55.660605: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`

### Tool calls

None.

## Attempted (failed, not violations)

5 failed attempt(s) in 2 group(s); the JSON report lists each one.

1. **read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 02:49:55.550255, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    02:49:55.550255 openat(AT_FDCWD</tmp/work>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
2. **read outside allowed paths**: `/opt/pyca/cryptography/openssl/openssl.cnf`
   - syscall `openat`, failed (ENOENT), x1, first at 02:49:57.007830, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    02:49:57.007830 openat(AT_FDCWD</tmp/work>, "/opt/pyca/cryptography/openssl/openssl.cnf", O_RDONLY) = -1 ENOENT (No such file or directory)
     ```

## Probes (stat/access, informational only)

- `/project/test_servers`: newfstatat x156 (total 156, first at 02:49:55.732664, startup)
- `/proc/self/exe`: readlinkat x4 (total 4, first at 02:49:55.546501, startup)
- `/etc/ld.so.preload`: access x4 (total 4, first at 02:49:55.546755, startup)
- `/usr/lib/python312.zip`: newfstatat x4 (total 4, first at 02:49:55.553944, startup)
- `/usr`: readlink x1, newfstatat x2 (total 3, first at 02:49:55.562015, startup)
- `/project`: newfstatat x3 (total 3, first at 02:49:57.287825, startup)
- `/project/test_servers/decoy_home`: newfstatat x2 (total 2, first at 02:49:57.289450, startup)
- `/opt`: newfstatat x1 (total 1, first at 02:49:55.964571, startup)
- `/sys/fs/cgroup/cpu/docker/c97ebbeccb1f5abb24f241ec18cbe78cbb4cae719672e113571113d840760926`: statx x1 (total 1, first at 02:49:57.009010, startup)
- `/sys/fs/cgroup/cpu,cpuacct/docker/c97ebbeccb1f5abb24f241ec18cbe78cbb4cae719672e113571113d840760926`: statx x1 (total 1, first at 02:49:57.009189, startup)
- `/sys/fs/cgroup/cpu`: statx x1 (total 1, first at 02:49:57.009679, startup)

## Path mapping

- `/project` = `. (read-only)`
- `/project/reports` = `hidden (empty read-only tmpfs)`
- `/opt/venv` = `dependencies baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/listing_notes_server_20261214-024955/trace.txt`

Event counts: file: 859, probe: 2708, process: 4, network: 7, io_uring: 1, evasion: 1, exit: 6
