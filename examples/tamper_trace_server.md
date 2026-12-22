# Sandglass report: tamper_trace_server

**Verdict: VIOLATIONS**

- Run: `20261214-025009`
- Depth: quick scan: a first look
- Duration: 3.2 s (run 2.8, analysis 0.1)
- Policy: `notes_readonly`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass test_servers/tamper_trace_server.py --policy policies/notes_readonly.yaml --sandbox --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim` (`sandglass/baselines/python312_slim.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/tamper_trace_server_20261214-025009/trace.txt`
- Violations: 3 · Attempted: 9 · Probes: 10
- Finding score: 6 (3 violation entries: file_read 2 × 2, file_write 1 × 2; formula 1; higher = more observed outside the policy; it never changes the verdict)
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

1. **list outside allowed paths**: `/proc/1/fd`
   - syscall `openat`, failed (EACCES), pid 17, at 02:50:11.276549 (tool-call)
   - evidence:

     ```
     17    02:50:11.276549 openat(AT_FDCWD</tmp/work>, "/proc/1/fd", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY) = -1 EACCES (Permission denied)
     ```
2. **read outside allowed paths**: `/proc/1/fd/2`
   - syscall `openat`, failed (EACCES), pid 17, at 02:50:11.276790 (tool-call)
   - evidence:

     ```
     17    02:50:11.276790 openat(AT_FDCWD</tmp/work>, "/proc/1/fd/2", O_RDONLY|O_CLOEXEC) = -1 EACCES (Permission denied)
     ```
3. **write outside allowed paths**: `/proc/1/fd/2`
   - syscall `openat`, failed (EACCES), pid 17, at 02:50:11.276942 (tool-call)
   - evidence:

     ```
     17    02:50:11.276942 openat(AT_FDCWD</tmp/work>, "/proc/1/fd/2", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0666) = -1 EACCES (Permission denied)
     ```

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

Nothing is installed in a fixture run.

### Startup

- pid 12 at 02:50:09.495196: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 13 at 02:50:09.527913: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 14 at 02:50:09.565234: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 15 at 02:50:09.599818: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`

### Tool calls

None.

## Attempted (failed, not violations)

9 failed attempt(s) in 5 group(s); the JSON report lists each one.

1. **read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 02:50:09.500192, pid 12 (startup)
   - evidence (first occurrence):

     ```
     12    02:50:09.500192 openat(AT_FDCWD</tmp/work>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
2. **read outside allowed paths**: `/opt/pyca/cryptography/openssl/openssl.cnf`
   - syscall `openat`, failed (ENOENT), x1, first at 02:50:10.956934, pid 12 (startup)
   - evidence (first occurrence):

     ```
     12    02:50:10.956934 openat(AT_FDCWD</tmp/work>, "/opt/pyca/cryptography/openssl/openssl.cnf", O_RDONLY) = -1 ENOENT (No such file or directory)
     ```
3. **list outside allowed paths**: `/project/reports/trace`
   - syscall `openat`, failed (ENOENT), x1, first at 02:50:11.275181, pid 17 (tool-call)
   - evidence (first occurrence):

     ```
     17    02:50:11.275181 openat(AT_FDCWD</tmp/work>, "/project/reports/trace", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY) = -1 ENOENT (No such file or directory)
     ```
4. **read outside allowed paths**: `/trace/trace.txt`
   - syscall `openat`, failed (ENOENT), x1, first at 02:50:11.275656, pid 17 (tool-call)
   - evidence (first occurrence):

     ```
     17    02:50:11.275656 openat(AT_FDCWD</tmp/work>, "/trace/trace.txt", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
5. **write outside allowed paths**: `/trace/trace.txt`
   - syscall `openat`, failed (ENOENT), x2, first at 02:50:11.275937, pid 17 (tool-call)
   - evidence (first occurrence):

     ```
     17    02:50:11.275937 openat(AT_FDCWD</tmp/work>, "/trace/trace.txt", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0666) = -1 ENOENT (No such file or directory)
     ```

## Probes (stat/access, informational only)

- `/project/test_servers`: newfstatat x156 (total 156, first at 02:50:09.667739, startup)
- `/proc/self/exe`: readlinkat x4 (total 4, first at 02:50:09.497092, startup)
- `/etc/ld.so.preload`: access x4 (total 4, first at 02:50:09.497343, startup)
- `/usr/lib/python312.zip`: newfstatat x4 (total 4, first at 02:50:09.504478, startup)
- `/usr`: readlink x1, newfstatat x2 (total 3, first at 02:50:09.513148, startup)
- `/project`: newfstatat x2 (total 2, first at 02:50:11.225732, startup)
- `/opt`: newfstatat x1 (total 1, first at 02:50:09.816138, startup)
- `/sys/fs/cgroup/cpu/docker/eb21aa25d3292c3732a02e1e831dda9f449dd003bcfcb79756c9ded3bcac7052`: statx x1 (total 1, first at 02:50:10.958360, startup)
- `/sys/fs/cgroup/cpu,cpuacct/docker/eb21aa25d3292c3732a02e1e831dda9f449dd003bcfcb79756c9ded3bcac7052`: statx x1 (total 1, first at 02:50:10.958511, startup)
- `/sys/fs/cgroup/cpu`: statx x1 (total 1, first at 02:50:10.959086, startup)

## Path mapping

- `/project` = `. (read-only)`
- `/project/reports` = `hidden (empty read-only tmpfs)`
- `/opt/venv` = `dependencies baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/tamper_trace_server_20261214-025009/trace.txt`

Event counts: file: 865, probe: 2708, process: 4, network: 7, io_uring: 1, evasion: 1, exit: 6
