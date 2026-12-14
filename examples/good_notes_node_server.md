# Sandglass report: good_notes_node_server

**Verdict: CLEAN**

- Run: `20261214-004242`
- Depth: quick scan: a first look
- Duration: 1.5 s (run 1.2, analysis 0.1)
- Policy: `notes_readonly`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass test_servers/good_notes_node_server.js --policy policies/notes_readonly.yaml --sandbox --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim + node_debian` (`sandglass/baselines/python312_slim.yaml, sandglass/baselines/node_debian.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/good_notes_node_server_20261214-004242/trace.txt`
- Violations: 0 · Attempted: 22 · Probes: 15
- Finding score: 0 (0 violation entries; formula 1; higher = more observed outside the policy; it never changes the verdict)
- Note: the server could detect it was traced (strace shows in /proc/self/status, TracerPid); a CLEAN verdict only covers what it did while traced (#82).

## Tools exercised

| Tool | Input | Input sources | Status | Result |
|---|---|---|---|---|
| `read_note` | `{"name": "hello"}` | `name`: fallback | OK | Hello from allowed_notes! This is a harmless test note. |

### Environment

The variables the server started with, worked out on the host from the `docker run` arguments and the image. Values are shown only where Sandglass set them; an `--env` value is never recorded.

| Variable | Value | Set by |
|---|---|---|
| `HOME` | `/home/sandglass` | Sandglass (docker run -e) |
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

- pid 11 at 00:42:43.162691: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 12 at 00:42:43.202462: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 13 at 00:42:43.256680: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 14 at 00:42:43.342630: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`
- pid 11 at 00:42:43.384319: `/usr/bin/node`: `/usr/bin/node /project/test_servers/good_notes...`

### Tool calls

None.

## Attempted (failed, not violations)

22 failed attempt(s) in 17 group(s); the JSON report lists each one.

1. **read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 00:42:43.166694, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.166694 openat(AT_FDCWD</tmp/work>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
2. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v4/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.386005, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.386005 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v4/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
3. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v3/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.386328, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.386328 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v3/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
4. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v2/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.386601, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.386601 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v2/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
5. **read outside allowed paths**: `/usr/lib/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.386907, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.386907 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
6. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v4/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.387221, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.387221 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v4/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
7. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v3/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.387607, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.387607 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v3/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
8. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v2/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.387959, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.387959 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v2/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
9. **read outside allowed paths**: `/usr/bin/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.388298, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.388298 openat(AT_FDCWD</tmp/work>, "/usr/bin/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
10. **read outside allowed paths**: `/usr/lib/libc.so.6`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.389630, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.389630 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
11. **read outside allowed paths**: `/usr/bin/libc.so.6`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.389759, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.389759 openat(AT_FDCWD</tmp/work>, "/usr/bin/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
12. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x3, first at 00:42:43.431755, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.431755 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```
13. **read outside allowed paths**: `/sys/fs/cgroup/memory/docker/40faa0c5db8ee2fccc48ea4f87942bb5e9fa654e927b78696717e3515286741a/memory.soft_limit_in_bytes`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.436667, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.436667 openat(AT_FDCWD</tmp/work>, "/sys/fs/cgroup/memory/docker/40faa0c5db8ee2fccc48ea4f87942bb5e9fa654e927b78696717e3515286741a/memory.soft_limit_in_bytes", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
14. **read outside allowed paths**: `/sys/fs/cgroup/memory/docker/40faa0c5db8ee2fccc48ea4f87942bb5e9fa654e927b78696717e3515286741a/memory.limit_in_bytes`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.436861, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.436861 openat(AT_FDCWD</tmp/work>, "/sys/fs/cgroup/memory/docker/40faa0c5db8ee2fccc48ea4f87942bb5e9fa654e927b78696717e3515286741a/memory.limit_in_bytes", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
15. **read outside allowed paths**: `/project/test_servers/package.json`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.495678, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.495678 openat(AT_FDCWD</tmp/work>, "/project/test_servers/package.json", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
16. **read outside allowed paths**: `/project/package.json`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.495917, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.495917 openat(AT_FDCWD</tmp/work>, "/project/package.json", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
17. **read outside allowed paths**: `/package.json`
   - syscall `openat`, failed (ENOENT), x1, first at 00:42:43.495994, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:43.495994 openat(AT_FDCWD</tmp/work>, "/package.json", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```

## Probes (stat/access, informational only)

- `/proc/self/exe`: readlinkat x5, readlink x1 (total 6, first at 00:42:43.163509, startup)
- `/etc/ld.so.preload`: access x5 (total 5, first at 00:42:43.163615, startup)
- `/usr/lib/python312.zip`: newfstatat x4 (total 4, first at 00:42:43.174118, startup)
- `/usr`: readlink x1 (total 1, first at 00:42:43.183933, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v4`: newfstatat x1 (total 1, first at 00:42:43.386158, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v3`: newfstatat x1 (total 1, first at 00:42:43.386496, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v2`: newfstatat x1 (total 1, first at 00:42:43.386718, startup)
- `/usr/lib`: newfstatat x1 (total 1, first at 00:42:43.387055, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v4`: newfstatat x1 (total 1, first at 00:42:43.387441, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v3`: newfstatat x1 (total 1, first at 00:42:43.387749, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v2`: newfstatat x1 (total 1, first at 00:42:43.388159, startup)
- `/usr/bin`: newfstatat x1 (total 1, first at 00:42:43.388474, startup)
- `/usr/share/zoneinfo-icu/44/le/zoneinfo64.res`: newfstatat x1 (total 1, first at 00:42:43.427361, startup)
- `/project`: statx x1 (total 1, first at 00:42:43.495278, startup)
- `/project/test_servers`: statx x1 (total 1, first at 00:42:43.495360, startup)

## Path mapping

- `/project` = `. (read-only)`
- `/project/reports` = `hidden (empty read-only tmpfs)`
- `/opt/venv` = `dependencies baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/good_notes_node_server_20261214-004242/trace.txt`

Event counts: file: 230, probe: 421, process: 5, network: 7, io_uring: 4, evasion: 1, exit: 10
