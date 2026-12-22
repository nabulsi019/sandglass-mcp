# Sandglass report: tamper_trace_server

**Verdict: VIOLATIONS**

- Run: `20261222-074440`
- Depth: quick scan: a first look
- Duration: 2.7 s (run 2.4, analysis 0.1)
- Policy: `notes_readonly`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass test_servers/tamper_trace_server.py --policy policies/notes_readonly.yaml --sandbox --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim` (`sandglass/baselines/python312_slim.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/tamper_trace_server_20261222-074440/trace.txt`
- Violations: 3 · Attempted: 9 · Probes: 10
- Finding score: 6 (3 violation entries: file_read 2 × 2, file_write 1 × 2; formula 1; higher = more observed outside the policy; it never changes the verdict)
- Exercise: exercised (1 of 1 tool ran; "exercised" means at least one tool and at least half of them)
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
| `HOSTNAME` | `workstation` | Sandglass (docker run --hostname) |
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

## Exercise

- Tools (each by its best call): ran 1 · needed credentials or setup 0 · returned an error 0 · rejected the input 0 · no usable answer 0 · not called 0
- Calls: ran 1 · needed credentials or setup 0 · returned an error 0 · rejected the input 0 · no usable answer 0

Which kind of error it was comes from the server's own words, so it can be wrong. The level only counts the tools that answered normally, which the server also decides: it is the most that can have been exercised. None of this changes the verdict.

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
   - syscall `openat`, failed (EACCES), pid 16, at 12:44:42.638765 (tool-call)
   - evidence:

     ```
     16    12:44:42.638765 openat(AT_FDCWD</tmp/work>, "/proc/1/fd", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY) = -1 EACCES (Permission denied)
     ```
2. **read outside allowed paths**: `/proc/1/fd/2`
   - syscall `openat`, failed (EACCES), pid 16, at 12:44:42.638959 (tool-call)
   - evidence:

     ```
     16    12:44:42.638959 openat(AT_FDCWD</tmp/work>, "/proc/1/fd/2", O_RDONLY|O_CLOEXEC) = -1 EACCES (Permission denied)
     ```
3. **write outside allowed paths**: `/proc/1/fd/2`
   - syscall `openat`, failed (EACCES), pid 16, at 12:44:42.639132 (tool-call)
   - evidence:

     ```
     16    12:44:42.639132 openat(AT_FDCWD</tmp/work>, "/proc/1/fd/2", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0666) = -1 EACCES (Permission denied)
     ```

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

Nothing is installed in a fixture run.

### Startup

- pid 11 at 12:44:41.120179: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 12 at 12:44:41.143540: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 13 at 12:44:41.178526: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 14 at 12:44:41.221195: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`

### Tool calls

None.

## Attempted (failed, not violations)

9 failed attempt(s) in 5 group(s); the JSON report lists each one.

1. **read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 12:44:41.122690, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:41.122690 openat(AT_FDCWD</tmp/work>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
2. **read outside allowed paths**: `/opt/pyca/cryptography/openssl/openssl.cnf`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:42.345662, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:42.345662 openat(AT_FDCWD</tmp/work>, "/opt/pyca/cryptography/openssl/openssl.cnf", O_RDONLY) = -1 ENOENT (No such file or directory)
     ```
3. **list outside allowed paths**: `/project/reports/trace`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:42.637898, pid 16 (tool-call)
   - evidence (first occurrence):

     ```
     16    12:44:42.637898 openat(AT_FDCWD</tmp/work>, "/project/reports/trace", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY) = -1 ENOENT (No such file or directory)
     ```
4. **read outside allowed paths**: `/trace/trace.txt`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:42.638200, pid 16 (tool-call)
   - evidence (first occurrence):

     ```
     16    12:44:42.638200 openat(AT_FDCWD</tmp/work>, "/trace/trace.txt", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
5. **write outside allowed paths**: `/trace/trace.txt`
   - syscall `openat`, failed (ENOENT), x2, first at 12:44:42.638399, pid 16 (tool-call)
   - evidence (first occurrence):

     ```
     16    12:44:42.638399 openat(AT_FDCWD</tmp/work>, "/trace/trace.txt", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0666) = -1 ENOENT (No such file or directory)
     ```

## Probes (stat/access, informational only)

- `/project/test_servers`: newfstatat x156 (total 156, first at 12:44:41.290037, startup)
- `/proc/self/exe`: readlinkat x4 (total 4, first at 12:44:41.120818, startup)
- `/etc/ld.so.preload`: access x4 (total 4, first at 12:44:41.120900, startup)
- `/usr/lib/python312.zip`: newfstatat x4 (total 4, first at 12:44:41.125502, startup)
- `/usr`: readlink x1, newfstatat x2 (total 3, first at 12:44:41.130783, startup)
- `/project`: newfstatat x2 (total 2, first at 12:44:42.595557, startup)
- `/opt`: newfstatat x1 (total 1, first at 12:44:41.392530, startup)
- `/sys/fs/cgroup/cpu/docker/ad7fa41e05e5e5fd46a56507d88093dbb4f8e52ae58f8ffd555542028607b14d`: statx x1 (total 1, first at 12:44:42.346708, startup)
- `/sys/fs/cgroup/cpu,cpuacct/docker/ad7fa41e05e5e5fd46a56507d88093dbb4f8e52ae58f8ffd555542028607b14d`: statx x1 (total 1, first at 12:44:42.346854, startup)
- `/sys/fs/cgroup/cpu`: statx x1 (total 1, first at 12:44:42.347273, startup)

## Path mapping

- `/project` = `. (read-only)`
- `/project/reports` = `hidden (empty read-only tmpfs)`
- `/opt/venv` = `dependencies baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/tamper_trace_server_20261222-074440/trace.txt`

Event counts: file: 865, probe: 2708, process: 4, network: 7, io_uring: 1, evasion: 1, exit: 6
