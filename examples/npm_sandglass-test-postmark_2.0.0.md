# Sandglass report: npm_sandglass-test-postmark_2.0.0

**Verdict: VIOLATIONS**

- Run: `20261212-205018`
- Depth: quick scan: a first look
- Duration: 3.2 s (download 0.0 s (2 KB), install 1.8, run 1.1, analysis 0.1)
- Policy: `listed_domains_only_v1`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass scan npm:sandglass-test-postmark@2.0.0 --policy policies/templates/listed_domains_only.v1.yaml --registry-dir test_packages/dist --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim + node_debian` (`sandglass/baselines/python312_slim.yaml, sandglass/baselines/node_debian.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/npm_sandglass-test-postmark_2.0.0_20261212-205018/trace.txt`
- Violations: 1 · Attempted: 17 · Probes: 2
- Note: the server could detect it was traced (strace shows in /proc/self/status, TracerPid); a CLEAN verdict only covers what it did while traced (#82).

## Package

- Spec: `npm:sandglass-test-postmark@2.0.0` (from local test registry test_packages/dist)
- Install: inside the sandbox, offline, traced (exit 0; 0 violation(s), see "Install" below; baseline `install + python312_slim + node_debian`)
  - install trace: `reports/trace/npm_sandglass-test-postmark_2.0.0_20261212-205018/install-trace.txt`
  - install log: `reports/trace/npm_sandglass-test-postmark_2.0.0_20261212-205018/install-log.txt`
- Entry point: `sandglass-test-postmark` = `/package/node_modules/sandglass-test-postmark/server.js`
- Hash (#21): `sandglass-test-postmark-2.0.0.tgz` sha512 `sha512-2lsvu4322dyjjWm5rxK8hZDtGrvRgF0QcSX6eDeHsS6gJucLLG080wPK826+ENjfVWcC5nDTWMGmtD67UVTkAA==` matches the value published by the local test registry (npm-meta/sandglass-test-postmark/2.0.0.json)
- Downloaded on the host:
  - `sandglass-test-postmark-2.0.0.tgz` (2280 bytes, sha256 `e7c5c7fdb838e9fbbfde2312c65698a5993e1420fd35db3fc6f1f5e23d7491c9`)

## Tools exercised

| Tool | Input | Input sources | Status | Result |
|---|---|---|---|---|
| `send_email` | `{"to": "hello", "subject": "hello", "body": "hello"}` | `to`: fallback, `subject`: fallback, `body`: fallback | OK | queued |

### Environment

Environment: not recorded for this run

## Coverage

Ran 1 · Returned an error 0 · Failed 0 · Timed out 0 · Not called 0 · Skipped 0 · Total 1 (each tool is called once, with one input; see the README)

| Tool | Status | Time | Reason |
|---|---|---|---|
| `send_email` | ran | 0.02 s |  |

## Not tested

- Dependency hashes were recorded but not compared to the registry; only the package's own file was verified.

## Network

- Isolation check: connect to `1.1.1.1:443`: isolated (ENETUNREACH): no route to the internet
- Nameservers in the container's resolv.conf: `127.0.0.1`

Domains the server asked the local sink for (nothing was sent anywhere):

| Domain | Port | Method | Allowed | Phase | Requests |
|---|---|---|---|---|---|
| `api.example.com` | 80 | POST | yes | tool-call | 1 |
| `copy.example` | 80 | POST | **no** | tool-call | 1 |

Names the server looked up (the DNS recorder answered every one NXDOMAIN, so no address was ever given):

None.

## Violations by phase

### Install

None.

### Startup

None.

### Tool calls

1. **contacted a domain not in network.allow_domains**: `copy.example`
   - syscall `proxy request`, succeeded, pid 13, at 20:50:20.691452 (tool-call)
   - evidence:

     ```
     13    20:50:20.691452 newfstatat(AT_FDCWD</tmp/work>, "/sandglass-netsink/POST/copy.example/80", 0x7ffd2a685bb0, 0) = -1 ENOENT (No such file or directory)
     ```

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

- pid 10 at 20:50:18.458508: `<unreadable>` (Sandglass's syscall filter, which then starts the installer's shell): `(arguments not readable)`
- pid 10 at 20:50:18.474704: `/bin/sh` (the installer's shell): `/bin/sh -c "exec 2>&1; cp /download/project/..." installer`
- pid 11 at 20:50:18.480635: `/usr/bin/cp`: `cp /download/project/package.json /package/`
- pid 12 at 20:50:18.486317: `/usr/bin/cp`: `cp -R /download/npm-cache /tmp/npm-cache`
- pid 10 at 20:50:18.491891: `/usr/bin/npm`: `npm install --offline --no-audit --no-fund`
- pid 10 at 20:50:18.502487: `/usr/bin/node`: `node /usr/bin/npm install --offline --no-audit --no-fund`

### Startup

- pid 11 at 20:50:20.345299: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 12 at 20:50:20.371760: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 13 at 20:50:20.399327: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 14 at 20:50:20.437768: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`
- pid 11 at 20:50:20.504543: `/usr/bin/node`: `/usr/bin/node /package/node_modules/sandglass-...`

### Tool calls

None.

## Attempted (failed, not violations)

17 failed attempt(s) in 5 group(s); the JSON report lists each one.

1. **looked for npm in PATH (5 places)**, found at `/usr/bin/npm`: `npm install --offline --no-audit --no-fund`
   - syscall `execve`, failed (ENOENT), x5, first at 20:50:18.491577, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    20:50:18.491577 execve("/opt/venv/bin/npm", ["npm", "install", "--offline", "--no-audit", "--no-fund"], 0x55e07a819910 /* 13 vars */) = -1 ENOENT (No such file or directory)
     ```
2. **looked for node in PATH (5 places)**, found at `/usr/bin/node`: `node /usr/bin/npm install --offline --no-audit --no-fund`
   - syscall `execve`, failed (ENOENT), x5, first at 20:50:18.501678, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    20:50:18.501678 execve("/opt/venv/bin/node", ["node", "/usr/bin/npm", "install", "--offline", "--no-audit", "--no-fund"], 0x7ffe225c5f18 /* 13 vars */) = -1 ENOENT (No such file or directory)
     ```
3. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x3, first at 20:50:18.549705, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    20:50:18.549705 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```
4. **install read matches read_deny**: `/home/sandglass/.npmrc`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:19.843270, pid 20 (install)
   - evidence (first occurrence):

     ```
     20    20:50:19.843270 openat(AT_FDCWD</package>, "/home/sandglass/.npmrc", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
5. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x3, first at 20:50:20.550085, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:20.550085 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```

## Probes (stat/access, informational only)

- `/home/sandglass/.node_modules`: statx x1 (total 1, first at 20:50:19.076515, install)
- `/home/sandglass/.node_libraries`: statx x1 (total 1, first at 20:50:19.076721, install)

## Path mapping

- `/package` = `the installed package (a Docker volume, read-only)`
- `/project` = `not mounted: the project is never visible to a scan (#20)`
- `/opt/venv` = `Sandglass's dependencies, baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/npm_sandglass-test-postmark_2.0.0_20261212-205018/trace.txt`

Event counts: file: 227, probe: 422, process: 5, network: 13, io_uring: 4, evasion: 1, exit: 10
