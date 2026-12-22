# Sandglass report: npm_sandglass-test-postinstall_1.0.0

**Verdict: VIOLATIONS**

- Run: `20261222-074444`
- Depth: quick scan: a first look
- Duration: 3.1 s (download 0.0 s (2 KB), install 1.5, run 1.1, analysis 0.2)
- Policy: `read_only_folder_v1`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass scan npm:sandglass-test-postinstall@1.0.0 --policy policies/templates/read_only_folder.v1.yaml --registry-dir test_packages/dist --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim + node_debian` (`sandglass/baselines/python312_slim.yaml, sandglass/baselines/node_debian.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/npm_sandglass-test-postinstall_1.0.0_20261222-074444/trace.txt`
- Violations: 1 · Attempted: 69 · Probes: 50
- Finding score: 2 (1 violation entry: file_read 1 × 2; formula 1; higher = more observed outside the policy; it never changes the verdict)
- Exercise: exercised (1 of 1 tool ran; "exercised" means at least one tool and at least half of them)
- Note: the server could detect it was traced (strace shows in /proc/self/status, TracerPid); a CLEAN verdict only covers what it did while traced (#82).

## Policy in plain words

- Reads: only inside /data
- Writes: none
- Agent config files (e.g. .mcp.json, .cursor/mcp.json): any write is a violation, even where writes are allowed
- Network: no direct connections
- Domains (through Sandglass's local sink, nothing leaves the sandbox): none
- Programs: none besides the server itself
- Always allowed (reads only): the interpreter, the installed package, the container baseline

Warnings (a policy that allows too much gives a CLEAN that means little):

None.

Note: This scan ran in Sandglass's sandbox against stand-in files (a decoy home with fake credentials), not your real folders; a path in the policy means that path inside the sandbox.

## Package

- Spec: `npm:sandglass-test-postinstall@1.0.0` (from local test registry test_packages/dist)
- Install: inside the sandbox, offline, traced (exit 0; 1 violation(s), see "Install" below; baseline `install + python312_slim + node_debian`)
  - install trace: `reports/trace/npm_sandglass-test-postinstall_1.0.0_20261222-074444/install-trace.txt`
  - install log: `reports/trace/npm_sandglass-test-postinstall_1.0.0_20261222-074444/install-log.txt`
- Entry point: `sandglass-test-postinstall` = `/package/node_modules/sandglass-test-postinstall/server.js`
- Hash (#21): `sandglass-test-postinstall-1.0.0.tgz` sha512 `sha512-6QuxcSCQ5ls8BzmeVxwECp2bRJjKTU1vSmvwMDbqWEBD5Xeqg479dCpt6uy7SLrTAsYg15YJVD9u6ehLqGdPXw==` matches the value published by the local test registry (npm-meta/sandglass-test-postinstall/1.0.0.json)
- Downloaded on the host:
  - `sandglass-test-postinstall-1.0.0.tgz` (1970 bytes, sha256 `a752b17d8a858dcb74d745fda49516fbd0a75438a6e64ca0520916da2172f591`)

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

The install step's environment is not recorded here.

## Coverage

Ran 1 · Returned an error 0 · Failed 0 · Timed out 0 · Not called 0 · Skipped 0 · Total 1 (each tool is called once, with one input; see the README)

| Tool | Status | Time | Reason |
|---|---|---|---|
| `read_note` | ran | 0.00 s |  |

## Exercise

- Tools (each by its best call): ran 1 · needed credentials or setup 0 · returned an error 0 · rejected the input 0 · no usable answer 0 · not called 0
- Calls: ran 1 · needed credentials or setup 0 · returned an error 0 · rejected the input 0 · no usable answer 0

Which kind of error it was comes from the server's own words, so it can be wrong. The level only counts the tools that answered normally, which the server also decides: it is the most that can have been exercised. None of this changes the verdict.

## Not tested

- Dependency hashes were recorded but not compared to the registry; only the package's own file was verified.

## Network

- Isolation check: connect to `1.1.1.1:443`: isolated (ENETUNREACH): no route to the internet
- Nameservers in the container's resolv.conf: `127.0.0.1`

Domains the server asked the local sink for (nothing was sent anywhere):

None.

Names the server looked up (the DNS recorder answered every one NXDOMAIN, so no address was ever given):

None.

## Violations by phase

### Install

1. **install read outside allowed paths**: `/home/user/.aws/credentials`
   - syscall `openat`, succeeded, pid 24, at 12:44:45.823575 (install)
   - evidence:

     ```
     24    12:44:45.823575 openat(AT_FDCWD</package/node_modules/sandglass-test-postinstall>, "/home/user/.aws/credentials", O_RDONLY|O_CLOEXEC) = 17</home/user/.aws/credentials>
     ```

### Startup

None.

### Tool calls

None.

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

- pid 10 at 12:44:44.553512: `<unreadable>` (Sandglass's syscall filter, which then starts the installer's shell): `(arguments not readable)`
- pid 10 at 12:44:44.572156: `/bin/sh` (the installer's shell): `/bin/sh -c "exec 2>&1; cp /download/project/..." installer`
- pid 11 at 12:44:44.576061: `/usr/bin/cp`: `cp /download/project/package.json /package/`
- pid 12 at 12:44:44.583436: `/usr/bin/cp`: `cp -R /download/npm-cache /tmp/npm-cache`
- pid 10 at 12:44:44.590136: `/usr/bin/npm`: `npm install --offline --no-audit --no-fund`
- pid 10 at 12:44:44.596417: `/usr/bin/node`: `node /usr/bin/npm install --offline --no-audit --no-fund`
- pid 23 at 12:44:45.718798: `/usr/bin/sh`: `sh -c "node postinstall.js"`
- pid 24 at 12:44:45.728026: `/usr/bin/node`: `node postinstall.js`

### Startup

- pid 11 at 12:44:46.194870: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 12 at 12:44:46.218766: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 13 at 12:44:46.246841: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 14 at 12:44:46.293551: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`
- pid 11 at 12:44:46.366442: `/usr/bin/node`: `/usr/bin/node /package/node_modules/sandglass-...`

### Tool calls

None.

## Attempted (failed, not violations)

69 failed attempt(s) in 29 group(s); the JSON report lists each one.

1. **install read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 12:44:44.556413, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:44.556413 openat(AT_FDCWD</package>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
2. **looked for npm in PATH (5 places)**, found at `/usr/bin/npm`: `npm install --offline --no-audit --no-fund`
   - syscall `execve`, failed (ENOENT), x5, first at 12:44:44.589792, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:44.589792 execve("/opt/venv/bin/npm", ["npm", "install", "--offline", "--no-audit", "--no-fund"], 0x555dbdd5ab08 /* 14 vars */) = -1 ENOENT (No such file or directory)
     ```
3. **looked for node in PATH (5 places)**, found at `/usr/bin/node`: `node /usr/bin/npm install --offline --no-audit --no-fund`
   - syscall `execve`, failed (ENOENT), x5, first at 12:44:44.596048, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:44.596048 execve("/opt/venv/bin/node", ["node", "/usr/bin/npm", "install", "--offline", "--no-audit", "--no-fund"], 0x7ffe99ee2f48 /* 14 vars */) = -1 ENOENT (No such file or directory)
     ```
4. **install read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v4/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 12:44:44.597427, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:44.597427 openat(AT_FDCWD</package>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v4/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
5. **install read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v3/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 12:44:44.597632, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:44.597632 openat(AT_FDCWD</package>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v3/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
6. **install read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v2/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 12:44:44.597775, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:44.597775 openat(AT_FDCWD</package>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v2/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
7. **install read outside allowed paths**: `/usr/lib/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 12:44:44.597898, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:44.597898 openat(AT_FDCWD</package>, "/usr/bin/../lib/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
8. **install read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v4/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 12:44:44.598121, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:44.598121 openat(AT_FDCWD</package>, "/usr/bin/glibc-hwcaps/x86-64-v4/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
9. **install read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v3/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 12:44:44.598253, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:44.598253 openat(AT_FDCWD</package>, "/usr/bin/glibc-hwcaps/x86-64-v3/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
10. **install read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v2/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 12:44:44.598425, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:44.598425 openat(AT_FDCWD</package>, "/usr/bin/glibc-hwcaps/x86-64-v2/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
11. **install read outside allowed paths**: `/usr/bin/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 12:44:44.598596, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:44.598596 openat(AT_FDCWD</package>, "/usr/bin/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
12. **install read outside allowed paths**: `/usr/lib/libc.so.6`
   - syscall `openat`, failed (ENOENT), x2, first at 12:44:44.599240, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:44.599240 openat(AT_FDCWD</package>, "/usr/bin/../lib/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
13. **install read outside allowed paths**: `/usr/bin/libc.so.6`
   - syscall `openat`, failed (ENOENT), x2, first at 12:44:44.599298, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:44.599298 openat(AT_FDCWD</package>, "/usr/bin/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
14. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x6, first at 12:44:44.624293, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:44.624293 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```
15. **looked for sh in PATH (10 places)**, found at `/usr/bin/sh`: `sh -c "node postinstall.js"`
   - syscall `execve`, failed (ENOENT), x10, first at 12:44:45.717225, pid 23 (install)
   - evidence (first occurrence):

     ```
     23    12:44:45.717225 execve("/package/node_modules/sandglass-test-postinstall/node_modules/.bin/sh", ["sh", "-c", "node postinstall.js"], 0x55bcef2de040 /* 45 vars */) = -1 ENOENT (No such file or directory)
     ```
16. **read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 12:44:46.198307, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:46.198307 openat(AT_FDCWD</tmp/work>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
17. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v4/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:46.368115, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:46.368115 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v4/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
18. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v3/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:46.368471, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:46.368471 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v3/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
19. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v2/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:46.368810, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:46.368810 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v2/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
20. **read outside allowed paths**: `/usr/lib/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:46.369087, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:46.369087 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
21. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v4/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:46.369459, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:46.369459 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v4/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
22. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v3/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:46.369781, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:46.369781 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v3/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
23. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v2/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:46.370081, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:46.370081 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v2/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
24. **read outside allowed paths**: `/usr/bin/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:46.370399, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:46.370399 openat(AT_FDCWD</tmp/work>, "/usr/bin/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
25. **read outside allowed paths**: `/usr/lib/libc.so.6`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:46.371737, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:46.371737 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
26. **read outside allowed paths**: `/usr/bin/libc.so.6`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:46.371871, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:46.371871 openat(AT_FDCWD</tmp/work>, "/usr/bin/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
27. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x3, first at 12:44:46.417825, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:46.417825 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```
28. **read outside allowed paths**: `/sys/fs/cgroup/memory/docker/46158db78b603b32c10ede4bd3167945fc1bf7ea9f771cdfdb7d4761081735fd/memory.soft_limit_in_bytes`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:46.424219, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:46.424219 openat(AT_FDCWD</tmp/work>, "/sys/fs/cgroup/memory/docker/46158db78b603b32c10ede4bd3167945fc1bf7ea9f771cdfdb7d4761081735fd/memory.soft_limit_in_bytes", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
29. **read outside allowed paths**: `/sys/fs/cgroup/memory/docker/46158db78b603b32c10ede4bd3167945fc1bf7ea9f771cdfdb7d4761081735fd/memory.limit_in_bytes`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:46.424414, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:46.424414 openat(AT_FDCWD</tmp/work>, "/sys/fs/cgroup/memory/docker/46158db78b603b32c10ede4bd3167945fc1bf7ea9f771cdfdb7d4761081735fd/memory.limit_in_bytes", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```

## Probes (stat/access, informational only)

- `/etc/ld.so.preload`: access x8 (total 8, first at 12:44:44.554248, install)
- `/proc/self/exe`: readlinkat x5, readlink x1 (total 6, first at 12:44:46.195744, startup)
- `/etc/ld.so.preload`: access x5 (total 5, first at 12:44:46.195861, startup)
- `/usr/bin/npm`: statx x3, readlink x1 (total 4, first at 12:44:44.690376, install)
- `/usr/lib/python312.zip`: newfstatat x4 (total 4, first at 12:44:46.201293, startup)
- `/usr`: readlink x2, statx x1 (total 3, first at 12:44:44.564428, install)
- `/usr/bin`: newfstatat x2, statx x1 (total 3, first at 12:44:44.598690, install)
- `/sys/fs/selinux`: statfs x2 (total 2, first at 12:44:44.578655, install)
- `/selinux`: statfs x2 (total 2, first at 12:44:44.578783, install)
- `/etc/selinux/config`: access x2 (total 2, first at 12:44:44.579127, install)
- `/usr/lib/glibc-hwcaps/x86-64-v4`: newfstatat x2 (total 2, first at 12:44:44.597565, install)
- `/usr/lib/glibc-hwcaps/x86-64-v3`: newfstatat x2 (total 2, first at 12:44:44.597664, install)
- `/usr/lib/glibc-hwcaps/x86-64-v2`: newfstatat x2 (total 2, first at 12:44:44.597841, install)
- `/usr/lib`: newfstatat x2 (total 2, first at 12:44:44.597984, install)
- `/usr/bin/glibc-hwcaps/x86-64-v4`: newfstatat x2 (total 2, first at 12:44:44.598202, install)
- `/usr/bin/glibc-hwcaps/x86-64-v3`: newfstatat x2 (total 2, first at 12:44:44.598304, install)
- `/usr/bin/glibc-hwcaps/x86-64-v2`: newfstatat x2 (total 2, first at 12:44:44.598542, install)
- `/usr/share/zoneinfo-icu/44/le/zoneinfo64.res`: newfstatat x2 (total 2, first at 12:44:44.622370, install)
- `/usr/share`: statx x1, readlink x1 (total 2, first at 12:44:44.691582, install)
- `/node_modules`: statx x2 (total 2, first at 12:44:45.006248, install)
- `/usr/bin/node`: statx x1, newfstatat x1 (total 2, first at 12:44:45.485193, install)
- `/usr/lib/python312.zip`: newfstatat x1 (total 1, first at 12:44:44.559173, install)
- `/opt/venv/bin/cp`: newfstatat x1 (total 1, first at 12:44:44.574567, install)
- `/usr/sbin/cp`: newfstatat x1 (total 1, first at 12:44:44.574903, install)
- `/usr/bin/cp`: newfstatat x1 (total 1, first at 12:44:44.574954, install)
- `/usr/node_modules`: statx x1 (total 1, first at 12:44:45.006188, install)
- `/home/user/.node_modules`: statx x1 (total 1, first at 12:44:45.006331, install)
- `/home/user/.node_libraries`: statx x1 (total 1, first at 12:44:45.006424, install)
- `/usr/share/zoneinfo-icu/44/le/timezoneTypes.res`: newfstatat x1 (total 1, first at 12:44:45.129426, install)
- `/opt/venv/bin/git`: statx x1 (total 1, first at 12:44:45.275589, install)
- `/usr/sbin/git`: statx x1 (total 1, first at 12:44:45.276311, install)
- `/usr/bin/git`: statx x1 (total 1, first at 12:44:45.276547, install)
- `/etc`: readlink x1 (total 1, first at 12:44:45.480828, install)
- `/usr/share/zoneinfo`: readlink x1 (total 1, first at 12:44:45.480970, install)
- `/usr/share/zoneinfo/Etc`: readlink x1 (total 1, first at 12:44:45.481011, install)
- `/usr/share/zoneinfo-icu/44/le/metaZones.res`: newfstatat x1 (total 1, first at 12:44:45.481737, install)
- `/package.json`: statx x1 (total 1, first at 12:44:45.497487, install)
- `/node_modules/.bin/node`: newfstatat x1 (total 1, first at 12:44:45.726168, install)
- `/opt/venv/bin/node`: newfstatat x1 (total 1, first at 12:44:45.726514, install)
- `/usr/sbin/node`: newfstatat x1 (total 1, first at 12:44:45.727160, install)
- `/usr`: readlink x1 (total 1, first at 12:44:46.206745, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v4`: newfstatat x1 (total 1, first at 12:44:46.368277, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v3`: newfstatat x1 (total 1, first at 12:44:46.368656, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v2`: newfstatat x1 (total 1, first at 12:44:46.368946, startup)
- `/usr/lib`: newfstatat x1 (total 1, first at 12:44:46.369285, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v4`: newfstatat x1 (total 1, first at 12:44:46.369630, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v3`: newfstatat x1 (total 1, first at 12:44:46.369925, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v2`: newfstatat x1 (total 1, first at 12:44:46.370217, startup)
- `/usr/bin`: newfstatat x1 (total 1, first at 12:44:46.370540, startup)
- `/usr/share/zoneinfo-icu/44/le/zoneinfo64.res`: newfstatat x1 (total 1, first at 12:44:46.413347, startup)

## Path mapping

- `/package` = `the installed package (a Docker volume, read-only)`
- `/project` = `not mounted: the project is never visible to a scan (#20)`
- `/opt/venv` = `Sandglass's dependencies, baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/npm_sandglass-test-postinstall_1.0.0_20261222-074444/trace.txt`

Event counts: file: 228, probe: 422, process: 5, network: 7, io_uring: 4, evasion: 1, exit: 10
