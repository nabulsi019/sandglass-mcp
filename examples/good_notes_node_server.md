# Sandglass report: good_notes_node_server

**Verdict: CLEAN**

- Run: `20261212-205010`
- Depth: quick scan: a first look
- Duration: 1.4 s (run 1.2, analysis 0.0)
- Policy: `notes_readonly`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass test_servers/good_notes_node_server.js --policy policies/notes_readonly.yaml --sandbox --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim + node_debian` (`sandglass/baselines/python312_slim.yaml, sandglass/baselines/node_debian.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/good_notes_node_server_20261212-205010/trace.txt`
- Violations: 0 · Attempted: 22 · Probes: 15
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
| `read_note` | ran | 0.00 s |  |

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

None.

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

Nothing is installed in a fixture run.

### Startup

- pid 11 at 20:50:10.545301: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 12 at 20:50:10.572964: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 13 at 20:50:10.614391: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 14 at 20:50:10.671321: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`
- pid 11 at 20:50:10.745658: `/usr/bin/node`: `/usr/bin/node /project/test_servers/good_notes...`

### Tool calls

None.

## Attempted (failed, not violations)

22 failed attempt(s) in 17 group(s); the JSON report lists each one.

1. **read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 20:50:10.549246, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.549246 openat(AT_FDCWD</tmp/work>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
2. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v4/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.747768, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.747768 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v4/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
3. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v3/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.748186, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.748186 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v3/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
4. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v2/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.748711, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.748711 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v2/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
5. **read outside allowed paths**: `/usr/lib/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.749074, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.749074 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
6. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v4/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.749434, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.749434 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v4/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
7. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v3/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.749758, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.749758 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v3/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
8. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v2/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.750077, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.750077 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v2/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
9. **read outside allowed paths**: `/usr/bin/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.750439, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.750439 openat(AT_FDCWD</tmp/work>, "/usr/bin/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
10. **read outside allowed paths**: `/usr/lib/libc.so.6`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.751859, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.751859 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
11. **read outside allowed paths**: `/usr/bin/libc.so.6`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.752052, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.752052 openat(AT_FDCWD</tmp/work>, "/usr/bin/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
12. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x3, first at 20:50:10.795217, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.795217 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```
13. **read outside allowed paths**: `/sys/fs/cgroup/memory/docker/fad0fb4809082d8ab2f318075825f842d11d178932eda6131cddbe380b03b962/memory.soft_limit_in_bytes`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.802047, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.802047 openat(AT_FDCWD</tmp/work>, "/sys/fs/cgroup/memory/docker/fad0fb4809082d8ab2f318075825f842d11d178932eda6131cddbe380b03b962/memory.soft_limit_in_bytes", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
14. **read outside allowed paths**: `/sys/fs/cgroup/memory/docker/fad0fb4809082d8ab2f318075825f842d11d178932eda6131cddbe380b03b962/memory.limit_in_bytes`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.802219, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.802219 openat(AT_FDCWD</tmp/work>, "/sys/fs/cgroup/memory/docker/fad0fb4809082d8ab2f318075825f842d11d178932eda6131cddbe380b03b962/memory.limit_in_bytes", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
15. **read outside allowed paths**: `/project/test_servers/package.json`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.888155, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.888155 openat(AT_FDCWD</tmp/work>, "/project/test_servers/package.json", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
16. **read outside allowed paths**: `/project/package.json`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.888506, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.888506 openat(AT_FDCWD</tmp/work>, "/project/package.json", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
17. **read outside allowed paths**: `/package.json`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:10.888667, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:10.888667 openat(AT_FDCWD</tmp/work>, "/package.json", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```

## Probes (stat/access, informational only)

- `/proc/self/exe`: readlinkat x5, readlink x1 (total 6, first at 20:50:10.546295, startup)
- `/etc/ld.so.preload`: access x5 (total 5, first at 20:50:10.546558, startup)
- `/usr/lib/python312.zip`: newfstatat x4 (total 4, first at 20:50:10.552839, startup)
- `/usr`: readlink x1 (total 1, first at 20:50:10.561259, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v4`: newfstatat x1 (total 1, first at 20:50:10.747937, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v3`: newfstatat x1 (total 1, first at 20:50:10.748550, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v2`: newfstatat x1 (total 1, first at 20:50:10.748870, startup)
- `/usr/lib`: newfstatat x1 (total 1, first at 20:50:10.749241, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v4`: newfstatat x1 (total 1, first at 20:50:10.749596, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v3`: newfstatat x1 (total 1, first at 20:50:10.749938, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v2`: newfstatat x1 (total 1, first at 20:50:10.750211, startup)
- `/usr/bin`: newfstatat x1 (total 1, first at 20:50:10.750635, startup)
- `/usr/share/zoneinfo-icu/44/le/zoneinfo64.res`: newfstatat x1 (total 1, first at 20:50:10.790724, startup)
- `/project`: statx x1 (total 1, first at 20:50:10.887053, startup)
- `/project/test_servers`: statx x1 (total 1, first at 20:50:10.887375, startup)

## Path mapping

- `/project` = `. (read-only)`
- `/project/reports` = `hidden (empty read-only tmpfs)`
- `/opt/venv` = `dependencies baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/good_notes_node_server_20261212-205010/trace.txt`

Event counts: file: 230, probe: 421, process: 5, network: 7, io_uring: 4, evasion: 1, exit: 10
