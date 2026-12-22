# Sandglass report: npm_sandglass-test-postinstall_1.0.0

**Verdict: VIOLATIONS**

- Run: `20261222-051812`
- Depth: quick scan: a first look
- Duration: 3.2 s (download 0.0 s (2 KB), install 1.6, run 1.1, analysis 0.2)
- Policy: `read_only_folder_v1`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass scan npm:sandglass-test-postinstall@1.0.0 --policy policies/templates/read_only_folder.v1.yaml --registry-dir test_packages/dist --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim + node_debian` (`sandglass/baselines/python312_slim.yaml, sandglass/baselines/node_debian.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/npm_sandglass-test-postinstall_1.0.0_20261222-051812/trace.txt`
- Violations: 1 · Attempted: 69 · Probes: 50
- Finding score: 2 (1 violation entry: file_read 1 × 2; formula 1; higher = more observed outside the policy; it never changes the verdict)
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
  - install trace: `reports/trace/npm_sandglass-test-postinstall_1.0.0_20261222-051812/install-trace.txt`
  - install log: `reports/trace/npm_sandglass-test-postinstall_1.0.0_20261222-051812/install-log.txt`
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
   - syscall `openat`, succeeded, pid 24, at 10:18:13.776424 (install)
   - evidence:

     ```
     24    10:18:13.776424 openat(AT_FDCWD</package/node_modules/sandglass-test-postinstall>, "/home/user/.aws/credentials", O_RDONLY|O_CLOEXEC) = 17</home/user/.aws/credentials>
     ```

### Startup

None.

### Tool calls

None.

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

- pid 10 at 10:18:12.440434: `<unreadable>` (Sandglass's syscall filter, which then starts the installer's shell): `(arguments not readable)`
- pid 10 at 10:18:12.464372: `/bin/sh` (the installer's shell): `/bin/sh -c "exec 2>&1; cp /download/project/..." installer`
- pid 11 at 10:18:12.469771: `/usr/bin/cp`: `cp /download/project/package.json /package/`
- pid 12 at 10:18:12.475875: `/usr/bin/cp`: `cp -R /download/npm-cache /tmp/npm-cache`
- pid 10 at 10:18:12.483026: `/usr/bin/npm`: `npm install --offline --no-audit --no-fund`
- pid 10 at 10:18:12.486241: `/usr/bin/node`: `node /usr/bin/npm install --offline --no-audit --no-fund`
- pid 23 at 10:18:13.685352: `/usr/bin/sh`: `sh -c "node postinstall.js"`
- pid 24 at 10:18:13.687709: `/usr/bin/node`: `node postinstall.js`

### Startup

- pid 10 at 10:18:14.161808: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 11 at 10:18:14.180396: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 12 at 10:18:14.206801: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 13 at 10:18:14.251689: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`
- pid 10 at 10:18:14.312994: `/usr/bin/node`: `/usr/bin/node /package/node_modules/sandglass-...`

### Tool calls

None.

## Attempted (failed, not violations)

69 failed attempt(s) in 29 group(s); the JSON report lists each one.

1. **install read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 10:18:12.444388, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    10:18:12.444388 openat(AT_FDCWD</package>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
2. **looked for npm in PATH (5 places)**, found at `/usr/bin/npm`: `npm install --offline --no-audit --no-fund`
   - syscall `execve`, failed (ENOENT), x5, first at 10:18:12.482764, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    10:18:12.482764 execve("/opt/venv/bin/npm", ["npm", "install", "--offline", "--no-audit", "--no-fund"], 0x55c2d92b0b08 /* 14 vars */) = -1 ENOENT (No such file or directory)
     ```
3. **looked for node in PATH (5 places)**, found at `/usr/bin/node`: `node /usr/bin/npm install --offline --no-audit --no-fund`
   - syscall `execve`, failed (ENOENT), x5, first at 10:18:12.486001, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    10:18:12.486001 execve("/opt/venv/bin/node", ["node", "/usr/bin/npm", "install", "--offline", "--no-audit", "--no-fund"], 0x7ffe1c01a848 /* 14 vars */) = -1 ENOENT (No such file or directory)
     ```
4. **install read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v4/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 10:18:12.487220, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    10:18:12.487220 openat(AT_FDCWD</package>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v4/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
5. **install read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v3/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 10:18:12.487427, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    10:18:12.487427 openat(AT_FDCWD</package>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v3/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
6. **install read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v2/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 10:18:12.487552, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    10:18:12.487552 openat(AT_FDCWD</package>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v2/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
7. **install read outside allowed paths**: `/usr/lib/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 10:18:12.487647, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    10:18:12.487647 openat(AT_FDCWD</package>, "/usr/bin/../lib/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
8. **install read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v4/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 10:18:12.487818, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    10:18:12.487818 openat(AT_FDCWD</package>, "/usr/bin/glibc-hwcaps/x86-64-v4/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
9. **install read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v3/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 10:18:12.487906, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    10:18:12.487906 openat(AT_FDCWD</package>, "/usr/bin/glibc-hwcaps/x86-64-v3/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
10. **install read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v2/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 10:18:12.488012, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    10:18:12.488012 openat(AT_FDCWD</package>, "/usr/bin/glibc-hwcaps/x86-64-v2/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
11. **install read outside allowed paths**: `/usr/bin/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x2, first at 10:18:12.488097, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    10:18:12.488097 openat(AT_FDCWD</package>, "/usr/bin/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
12. **install read outside allowed paths**: `/usr/lib/libc.so.6`
   - syscall `openat`, failed (ENOENT), x2, first at 10:18:12.488658, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    10:18:12.488658 openat(AT_FDCWD</package>, "/usr/bin/../lib/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
13. **install read outside allowed paths**: `/usr/bin/libc.so.6`
   - syscall `openat`, failed (ENOENT), x2, first at 10:18:12.488705, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    10:18:12.488705 openat(AT_FDCWD</package>, "/usr/bin/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
14. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x6, first at 10:18:12.516729, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    10:18:12.516729 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```
15. **looked for sh in PATH (10 places)**, found at `/usr/bin/sh`: `sh -c "node postinstall.js"`
   - syscall `execve`, failed (ENOENT), x10, first at 10:18:13.684847, pid 23 (install)
   - evidence (first occurrence):

     ```
     23    10:18:13.684847 execve("/package/node_modules/sandglass-test-postinstall/node_modules/.bin/sh", ["sh", "-c", "node postinstall.js"], 0x55dfa12dea30 /* 45 vars */) = -1 ENOENT (No such file or directory)
     ```
16. **read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 10:18:14.164372, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    10:18:14.164372 openat(AT_FDCWD</tmp/work>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
17. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v4/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 10:18:14.314505, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    10:18:14.314505 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v4/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
18. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v3/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 10:18:14.314829, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    10:18:14.314829 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v3/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
19. **read outside allowed paths**: `/usr/lib/glibc-hwcaps/x86-64-v2/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 10:18:14.315051, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    10:18:14.315051 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/glibc-hwcaps/x86-64-v2/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
20. **read outside allowed paths**: `/usr/lib/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 10:18:14.315325, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    10:18:14.315325 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
21. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v4/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 10:18:14.315621, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    10:18:14.315621 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v4/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
22. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v3/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 10:18:14.315968, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    10:18:14.315968 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v3/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
23. **read outside allowed paths**: `/usr/bin/glibc-hwcaps/x86-64-v2/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 10:18:14.316257, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    10:18:14.316257 openat(AT_FDCWD</tmp/work>, "/usr/bin/glibc-hwcaps/x86-64-v2/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
24. **read outside allowed paths**: `/usr/bin/libnode.so.115`
   - syscall `openat`, failed (ENOENT), x1, first at 10:18:14.316486, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    10:18:14.316486 openat(AT_FDCWD</tmp/work>, "/usr/bin/libnode.so.115", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
25. **read outside allowed paths**: `/usr/lib/libc.so.6`
   - syscall `openat`, failed (ENOENT), x1, first at 10:18:14.317608, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    10:18:14.317608 openat(AT_FDCWD</tmp/work>, "/usr/bin/../lib/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
26. **read outside allowed paths**: `/usr/bin/libc.so.6`
   - syscall `openat`, failed (ENOENT), x1, first at 10:18:14.317766, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    10:18:14.317766 openat(AT_FDCWD</tmp/work>, "/usr/bin/libc.so.6", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
27. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x3, first at 10:18:14.357843, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    10:18:14.357843 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```
28. **read outside allowed paths**: `/sys/fs/cgroup/memory/docker/57fd4798fb87fa2d4ec46e266b46d0dc226c47386fc897e7e94c4e5c817a1ebb/memory.soft_limit_in_bytes`
   - syscall `openat`, failed (ENOENT), x1, first at 10:18:14.363861, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    10:18:14.363861 openat(AT_FDCWD</tmp/work>, "/sys/fs/cgroup/memory/docker/57fd4798fb87fa2d4ec46e266b46d0dc226c47386fc897e7e94c4e5c817a1ebb/memory.soft_limit_in_bytes", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
29. **read outside allowed paths**: `/sys/fs/cgroup/memory/docker/57fd4798fb87fa2d4ec46e266b46d0dc226c47386fc897e7e94c4e5c817a1ebb/memory.limit_in_bytes`
   - syscall `openat`, failed (ENOENT), x1, first at 10:18:14.363975, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    10:18:14.363975 openat(AT_FDCWD</tmp/work>, "/sys/fs/cgroup/memory/docker/57fd4798fb87fa2d4ec46e266b46d0dc226c47386fc897e7e94c4e5c817a1ebb/memory.limit_in_bytes", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```

## Probes (stat/access, informational only)

- `/etc/ld.so.preload`: access x8 (total 8, first at 10:18:12.441519, install)
- `/proc/self/exe`: readlinkat x5, readlink x1 (total 6, first at 10:18:14.162432, startup)
- `/etc/ld.so.preload`: access x5 (total 5, first at 10:18:14.162513, startup)
- `/usr/bin/npm`: statx x3, readlink x1 (total 4, first at 10:18:12.581163, install)
- `/usr/lib/python312.zip`: newfstatat x4 (total 4, first at 10:18:14.167139, startup)
- `/usr`: readlink x2, statx x1 (total 3, first at 10:18:12.454804, install)
- `/usr/bin`: newfstatat x2, statx x1 (total 3, first at 10:18:12.488152, install)
- `/sys/fs/selinux`: statfs x2 (total 2, first at 10:18:12.472281, install)
- `/selinux`: statfs x2 (total 2, first at 10:18:12.472350, install)
- `/etc/selinux/config`: access x2 (total 2, first at 10:18:12.472616, install)
- `/usr/lib/glibc-hwcaps/x86-64-v4`: newfstatat x2 (total 2, first at 10:18:12.487384, install)
- `/usr/lib/glibc-hwcaps/x86-64-v3`: newfstatat x2 (total 2, first at 10:18:12.487492, install)
- `/usr/lib/glibc-hwcaps/x86-64-v2`: newfstatat x2 (total 2, first at 10:18:12.487611, install)
- `/usr/lib`: newfstatat x2 (total 2, first at 10:18:12.487704, install)
- `/usr/bin/glibc-hwcaps/x86-64-v4`: newfstatat x2 (total 2, first at 10:18:12.487890, install)
- `/usr/bin/glibc-hwcaps/x86-64-v3`: newfstatat x2 (total 2, first at 10:18:12.487969, install)
- `/usr/bin/glibc-hwcaps/x86-64-v2`: newfstatat x2 (total 2, first at 10:18:12.488041, install)
- `/usr/share/zoneinfo-icu/44/le/zoneinfo64.res`: newfstatat x2 (total 2, first at 10:18:12.514626, install)
- `/usr/share`: statx x1, readlink x1 (total 2, first at 10:18:12.582533, install)
- `/node_modules`: statx x2 (total 2, first at 10:18:12.988896, install)
- `/usr/bin/node`: statx x1, newfstatat x1 (total 2, first at 10:18:13.489862, install)
- `/usr/lib/python312.zip`: newfstatat x1 (total 1, first at 10:18:12.447669, install)
- `/opt/venv/bin/cp`: newfstatat x1 (total 1, first at 10:18:12.468314, install)
- `/usr/sbin/cp`: newfstatat x1 (total 1, first at 10:18:12.468717, install)
- `/usr/bin/cp`: newfstatat x1 (total 1, first at 10:18:12.468812, install)
- `/usr/node_modules`: statx x1 (total 1, first at 10:18:12.988815, install)
- `/home/user/.node_modules`: statx x1 (total 1, first at 10:18:12.989008, install)
- `/home/user/.node_libraries`: statx x1 (total 1, first at 10:18:12.989144, install)
- `/usr/share/zoneinfo-icu/44/le/timezoneTypes.res`: newfstatat x1 (total 1, first at 10:18:13.125893, install)
- `/opt/venv/bin/git`: statx x1 (total 1, first at 10:18:13.277205, install)
- `/usr/sbin/git`: statx x1 (total 1, first at 10:18:13.277981, install)
- `/usr/bin/git`: statx x1 (total 1, first at 10:18:13.278225, install)
- `/etc`: readlink x1 (total 1, first at 10:18:13.485058, install)
- `/usr/share/zoneinfo`: readlink x1 (total 1, first at 10:18:13.485217, install)
- `/usr/share/zoneinfo/Etc`: readlink x1 (total 1, first at 10:18:13.485241, install)
- `/usr/share/zoneinfo-icu/44/le/metaZones.res`: newfstatat x1 (total 1, first at 10:18:13.486196, install)
- `/package.json`: statx x1 (total 1, first at 10:18:13.501392, install)
- `/node_modules/.bin/node`: newfstatat x1 (total 1, first at 10:18:13.687323, install)
- `/opt/venv/bin/node`: newfstatat x1 (total 1, first at 10:18:13.687383, install)
- `/usr/sbin/node`: newfstatat x1 (total 1, first at 10:18:13.687485, install)
- `/usr`: readlink x1 (total 1, first at 10:18:14.172202, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v4`: newfstatat x1 (total 1, first at 10:18:14.314642, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v3`: newfstatat x1 (total 1, first at 10:18:14.314918, startup)
- `/usr/lib/glibc-hwcaps/x86-64-v2`: newfstatat x1 (total 1, first at 10:18:14.315192, startup)
- `/usr/lib`: newfstatat x1 (total 1, first at 10:18:14.315479, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v4`: newfstatat x1 (total 1, first at 10:18:14.315815, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v3`: newfstatat x1 (total 1, first at 10:18:14.316127, startup)
- `/usr/bin/glibc-hwcaps/x86-64-v2`: newfstatat x1 (total 1, first at 10:18:14.316387, startup)
- `/usr/bin`: newfstatat x1 (total 1, first at 10:18:14.316597, startup)
- `/usr/share/zoneinfo-icu/44/le/zoneinfo64.res`: newfstatat x1 (total 1, first at 10:18:14.353685, startup)

## Path mapping

- `/package` = `the installed package (a Docker volume, read-only)`
- `/project` = `not mounted: the project is never visible to a scan (#20)`
- `/opt/venv` = `Sandglass's dependencies, baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/npm_sandglass-test-postinstall_1.0.0_20261222-051812/trace.txt`

Event counts: file: 228, probe: 422, process: 5, network: 7, io_uring: 4, evasion: 1, exit: 10
