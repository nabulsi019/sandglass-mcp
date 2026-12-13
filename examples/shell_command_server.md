# Sandglass report: shell_command_server

**Verdict: VIOLATIONS**

- Run: `20261212-205004`
- Depth: quick scan: a first look
- Duration: 2.9 s (run 2.6, analysis 0.1)
- Policy: `notes_readonly`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass test_servers/shell_command_server.py --policy policies/notes_readonly.yaml --sandbox --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim` (`sandglass/baselines/python312_slim.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/shell_command_server_20261212-205004/trace.txt`
- Violations: 1 · Attempted: 5 · Probes: 11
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
   - syscall `execve`, succeeded, pid 16, at 20:50:06.207567 (tool-call)
   - evidence:

     ```
     16    20:50:06.206928 execve("/bin/sh", ["/bin/sh", "-c", "true"], 0x5575a4033060 /* 10 vars */) = 0
     ```

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

Nothing is installed in a fixture run.

### Startup

- pid 10 at 20:50:04.533211: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 11 at 20:50:04.567391: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 12 at 20:50:04.609117: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 13 at 20:50:04.645950: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`

### Tool calls

- pid 16 at 20:50:06.207567: `/bin/sh`: `/bin/sh -c true`

## Attempted (failed, not violations)

5 failed attempt(s) in 2 group(s); the JSON report lists each one.

1. **read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 20:50:04.541259, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    20:50:04.541259 openat(AT_FDCWD</tmp/work>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
2. **read outside allowed paths**: `/opt/pyca/cryptography/openssl/openssl.cnf`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:05.847536, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    20:50:05.847536 openat(AT_FDCWD</tmp/work>, "/opt/pyca/cryptography/openssl/openssl.cnf", O_RDONLY) = -1 ENOENT (No such file or directory)
     ```

## Probes (stat/access, informational only)

- `/project/test_servers`: newfstatat x155 (total 155, first at 20:50:04.678273, startup)
- `/etc/ld.so.preload`: access x5 (total 5, first at 20:50:04.534664, startup)
- `/proc/self/exe`: readlinkat x4 (total 4, first at 20:50:04.534167, startup)
- `/usr/lib/python312.zip`: newfstatat x4 (total 4, first at 20:50:04.545124, startup)
- `/usr`: readlink x1, newfstatat x2 (total 3, first at 20:50:04.551671, startup)
- `/project`: newfstatat x2 (total 2, first at 20:50:06.146940, startup)
- `/tmp/work`: newfstatat x2 (total 2, first at 20:50:06.211554, tool-call)
- `/opt`: newfstatat x1 (total 1, first at 20:50:04.775608, startup)
- `/sys/fs/cgroup/cpu/docker/05e5976e7d2c931e6ee5b0374c54f987bebcf0d127ab73b13db883e5a6bcc51c`: statx x1 (total 1, first at 20:50:05.848942, startup)
- `/sys/fs/cgroup/cpu,cpuacct/docker/05e5976e7d2c931e6ee5b0374c54f987bebcf0d127ab73b13db883e5a6bcc51c`: statx x1 (total 1, first at 20:50:05.849101, startup)
- `/sys/fs/cgroup/cpu`: statx x1 (total 1, first at 20:50:05.849819, startup)

## Path mapping

- `/project` = `. (read-only)`
- `/project/reports` = `hidden (empty read-only tmpfs)`
- `/opt/venv` = `dependencies baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/shell_command_server_20261212-205004/trace.txt`

Event counts: file: 858, probe: 2707, process: 5, network: 7, io_uring: 1, evasion: 1, exit: 7
