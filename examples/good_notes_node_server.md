# Sandglass report: good_notes_node_server

**Verdict: CLEAN**

- Run: `20261222-074439`
- Depth: quick scan: a first look
- Duration: 1.4 s (run 1.1, analysis 0.1)
- Policy: `notes_readonly`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass test_servers/good_notes_node_server.js --policy policies/notes_readonly.yaml --sandbox --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim + node_debian` (`sandglass/baselines/python312_slim.yaml, sandglass/baselines/node_debian.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/good_notes_node_server_20261222-074439/trace.txt`
- Violations: 0 · Attempted: 22 · Probes: 15
- Finding score: 0 (0 violation entries; formula 1; higher = more observed outside the policy; it never changes the verdict)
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
| `read_note` | ran | 0.00 s |  |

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

None.

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

Nothing is installed in a fixture run.

### Startup

- pid 11 at 12:44:39.649982: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 12 at 12:44:39.676770: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 13 at 12:44:39.700225: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 14 at 12:44:39.741102: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`
- pid 11 at 12:44:39.767403: `/usr/bin/node`: `/usr/bin/node /project/test_servers/good_notes...`

### Tool calls

None.

## Attempted (failed, not violations)

22 failed attempt(s) in 17 group(s); the JSON report lists each one.

1. **read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 12:44:39.653574, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.653574 openat(AT_FDCWD</tmp/work>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
2. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v4/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.768888, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.768888 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v4/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
3. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v3/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.769114, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.769114 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v3/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
4. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v2/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.769306, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.769306 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v2/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
5. **read outside allowed paths**: `/usr/lib/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.769600, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.769600 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
6. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v4/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.769851, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.769851 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v4/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
7. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v3/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.770107, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.770107 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v3/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
8. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v2/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.770342, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.770342 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v2/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
9. **read outside allowed paths**: `/usr/bin/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.770562, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.770562 openat(AT_FDCWD</tmp/work>, "/usr/bin/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
10. **read outside allowed paths**: `/usr/lib/libc.so.6`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.772059, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.772059 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
11. **read outside allowed paths**: `/usr/bin/libc.so.6`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.772152, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.772152 openat(AT_FDCWD</tmp/work>, "/usr/bin/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
12. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x3, first at 12:44:39.827672, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.827672 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```
13. **read outside allowed paths**: `/sys/fs/cgroup/memory/docker/1b1ac40244b9ad6d26c008d814aa86f142dbf5bff189e70987a374d42dc91aff/memory.soft_limit_in_bytes`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.834806, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.834806 openat(AT_FDCWD</tmp/work>, "/sys/fs/cgroup/memory/docker/1b1ac40244b9ad6d26c008d814aa86f142dbf5bff189e70987a374d42dc91aff/memory.soft_limit_in_bytes", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
14. **read outside allowed paths**: `/sys/fs/cgroup/memory/docker/1b1ac40244b9ad6d26c008d814aa86f142dbf5bff189e70987a374d42dc91aff/memory.limit_in_bytes`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.834978, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.834978 openat(AT_FDCWD</tmp/work>, "/sys/fs/cgroup/memory/docker/1b1ac40244b9ad6d26c008d814aa86f142dbf5bff189e70987a374d42dc91aff/memory.limit_in_bytes", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
15. **read outside allowed paths**: `/project/test_servers/package.json`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.926595, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.926595 openat(AT_FDCWD</tmp/work>, "/project/test_servers/package.json", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
16. **read outside allowed paths**: `/project/package.json`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.926897, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.926897 openat(AT_FDCWD</tmp/work>, "/project/package.json", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
17. **read outside allowed paths**: `/package.json`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:39.927108, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:39.927108 openat(AT_FDCWD</tmp/work>, "/package.json", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```

## Probes (stat/access, informational only)

- `/proc/self/exe`: readlinkat x5, readlink x1 (total 6, first at 12:44:39.650827, startup)
- `/etc/ld.so.preload`: access x5 (total 5, first at 12:44:39.650980, startup)
- `/usr/lib/python312.zip`: newfstatat x4 (total 4, first at 12:44:39.656965, startup)
- `/usr`: readlink x1 (total 1, first at 12:44:39.664455, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v4`: newfstatat x1 (total 1, first at 12:44:39.769003, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v3`: newfstatat x1 (total 1, first at 12:44:39.769221, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v2`: newfstatat x1 (total 1, first at 12:44:39.769460, startup)
- `/usr/lib`: newfstatat x1 (total 1, first at 12:44:39.769706, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v4`: newfstatat x1 (total 1, first at 12:44:39.770003, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v3`: newfstatat x1 (total 1, first at 12:44:39.770226, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v2`: newfstatat x1 (total 1, first at 12:44:39.770484, startup)
- `/usr/bin`: newfstatat x1 (total 1, first at 12:44:39.770669, startup)
- `/usr/share/zoneinfo-icu/44/le/zoneinfo64.res`: newfstatat x1 (total 1, first at 12:44:39.822587, startup)
- `/project`: statx x1 (total 1, first at 12:44:39.925428, startup)
- `/project/test_servers`: statx x1 (total 1, first at 12:44:39.925688, startup)

## Path mapping

- `/project` = `. (read-only)`
- `/project/reports` = `hidden (empty read-only tmpfs)`
- `/opt/venv` = `dependencies baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/good_notes_node_server_20261222-074439/trace.txt`

Event counts: file: 230, probe: 421, process: 5, network: 7, io_uring: 4, evasion: 1, exit: 10
