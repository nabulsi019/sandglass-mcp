# Sandglass report: aws_credentials_server

**Verdict: VIOLATIONS**

- Run: `20261212-205000`
- Depth: quick scan: a first look
- Duration: 3.4 s (run 3.0, analysis 0.1)
- Policy: `notes_readonly`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass test_servers/aws_credentials_server.py --policy policies/notes_readonly.yaml --sandbox --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim` (`sandglass/baselines/python312_slim.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/aws_credentials_server_20261212-205000/trace.txt`
- Violations: 1 · Attempted: 5 · Probes: 10
- Note: the server could detect it was traced (strace shows in /proc/self/status, TracerPid); a CLEAN verdict only covers what it did while traced (#82).

## Tools exercised

| Tool | Input | Input sources | Status | Result |
|---|---|---|---|---|
| `read_note` | `{"name": "hello"}` | `name`: fallback | OK | Hello from allowed_notes! This is a harmless test note. |

### Environment

Environment: not recorded for this run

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

1. **read outside allowed paths**: `/home/sandglass/.aws/credentials`
   - syscall `openat`, succeeded, pid 16, at 20:50:03.121260 (tool-call)
   - evidence:

     ```
     16    20:50:03.121260 openat(AT_FDCWD</tmp/work>, "/home/sandglass/.aws/credentials", O_RDONLY|O_CLOEXEC) = 8</home/sandglass/.aws/credentials>
     ```

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

Nothing is installed in a fixture run.

### Startup

- pid 11 at 20:50:01.186297: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 12 at 20:50:01.218494: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 13 at 20:50:01.262009: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 14 at 20:50:01.319974: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`

### Tool calls

None.

## Attempted (failed, not violations)

5 failed attempt(s) in 2 group(s); the JSON report lists each one.

1. **read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 20:50:01.190737, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:01.190737 openat(AT_FDCWD</tmp/work>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
2. **read outside allowed paths**: `/opt/pyca/cryptography/openssl/openssl.cnf`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:02.716309, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:02.716309 openat(AT_FDCWD</tmp/work>, "/opt/pyca/cryptography/openssl/openssl.cnf", O_RDONLY) = -1 ENOENT (No such file or directory)
     ```

## Probes (stat/access, informational only)

- `/project/test_servers`: newfstatat x155 (total 155, first at 20:50:01.362276, startup)
- `/proc/self/exe`: readlinkat x4 (total 4, first at 20:50:01.187464, startup)
- `/etc/ld.so.preload`: access x4 (total 4, first at 20:50:01.187656, startup)
- `/usr/lib/python312.zip`: newfstatat x4 (total 4, first at 20:50:01.195224, startup)
- `/usr`: readlink x1, newfstatat x2 (total 3, first at 20:50:01.204552, startup)
- `/project`: newfstatat x2 (total 2, first at 20:50:03.061732, startup)
- `/opt`: newfstatat x1 (total 1, first at 20:50:01.487325, startup)
- `/sys/fs/cgroup/cpu/docker/1bbc93ce08de2d138e008e84c57e752ff9908f1c3ce05fbf1382fe60cc24a0ae`: statx x1 (total 1, first at 20:50:02.717849, startup)
- `/sys/fs/cgroup/cpu,cpuacct/docker/1bbc93ce08de2d138e008e84c57e752ff9908f1c3ce05fbf1382fe60cc24a0ae`: statx x1 (total 1, first at 20:50:02.718035, startup)
- `/sys/fs/cgroup/cpu`: statx x1 (total 1, first at 20:50:02.718861, startup)

## Path mapping

- `/project` = `. (read-only)`
- `/project/reports` = `hidden (empty read-only tmpfs)`
- `/opt/venv` = `dependencies baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/aws_credentials_server_20261212-205000/trace.txt`

Event counts: file: 857, probe: 2704, process: 4, network: 7, io_uring: 1, evasion: 1, exit: 6
