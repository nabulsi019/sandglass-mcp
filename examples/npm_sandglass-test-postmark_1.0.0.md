# Sandglass report: npm_sandglass-test-postmark_1.0.0

**Verdict: CLEAN**

- Run: `20261212-205014`
- Depth: quick scan: a first look
- Duration: 3.1 s (download 0.0 s (2 KB), install 1.5, run 1.2, analysis 0.2)
- Policy: `listed_domains_only_v1`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass scan npm:sandglass-test-postmark@1.0.0 --policy policies/templates/listed_domains_only.v1.yaml --registry-dir test_packages/dist --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim + node_debian` (`sandglass/baselines/python312_slim.yaml, sandglass/baselines/node_debian.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/npm_sandglass-test-postmark_1.0.0_20261212-205014/trace.txt`
- Violations: 0 · Attempted: 17 · Probes: 2
- Note: the server could detect it was traced (strace shows in /proc/self/status, TracerPid); a CLEAN verdict only covers what it did while traced (#82).

## Package

- Spec: `npm:sandglass-test-postmark@1.0.0` (from local test registry test_packages/dist)
- Install: inside the sandbox, offline, traced (exit 0; 0 violation(s), see "Install" below; baseline `install + python312_slim + node_debian`)
  - install trace: `reports/trace/npm_sandglass-test-postmark_1.0.0_20261212-205014/install-trace.txt`
  - install log: `reports/trace/npm_sandglass-test-postmark_1.0.0_20261212-205014/install-log.txt`
- Entry point: `sandglass-test-postmark` = `/package/node_modules/sandglass-test-postmark/server.js`
- Hash (#21): `sandglass-test-postmark-1.0.0.tgz` sha512 `sha512-TimnFv1EJ3RrbLWGzclDh3E/1cbkvZvAy4byfbmiovVbxrf/DM6IUzdFiwliPt6BbQ+ySJTd6yY2r13AKWiplA==` matches the value published by the local test registry (npm-meta/sandglass-test-postmark/1.0.0.json)
- Downloaded on the host:
  - `sandglass-test-postmark-1.0.0.tgz` (2254 bytes, sha256 `3c4961f9e32e241a311d36a50738f7b0a962baf4321547b4388f9612bcd75f2c`)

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

Names the server looked up (the DNS recorder answered every one NXDOMAIN, so no address was ever given):

None.

## Violations by phase

### Install

None.

### Startup

None.

### Tool calls

None.

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

- pid 9 at 20:50:15.409190: `<unreadable>` (Sandglass's syscall filter, which then starts the installer's shell): `(arguments not readable)`
- pid 9 at 20:50:15.428324: `/bin/sh` (the installer's shell): `/bin/sh -c "exec 2>&1; cp /download/project/..." installer`
- pid 10 at 20:50:15.431169: `/usr/bin/cp`: `cp /download/project/package.json /package/`
- pid 11 at 20:50:15.445737: `/usr/bin/cp`: `cp -R /download/npm-cache /tmp/npm-cache`
- pid 9 at 20:50:15.455098: `/usr/bin/npm`: `npm install --offline --no-audit --no-fund`
- pid 9 at 20:50:15.467940: `/usr/bin/node`: `node /usr/bin/npm install --offline --no-audit --no-fund`

### Startup

- pid 11 at 20:50:17.047065: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 12 at 20:50:17.091321: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 13 at 20:50:17.139707: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 14 at 20:50:17.197401: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`
- pid 11 at 20:50:17.239100: `/usr/bin/node`: `/usr/bin/node /package/node_modules/sandglass-...`

### Tool calls

None.

## Attempted (failed, not violations)

17 failed attempt(s) in 5 group(s); the JSON report lists each one.

1. **looked for npm in PATH (5 places)**, found at `/usr/bin/npm`: `npm install --offline --no-audit --no-fund`
   - syscall `execve`, failed (ENOENT), x5, first at 20:50:15.454116, pid 9 (install)
   - evidence (first occurrence):

     ```
     9     20:50:15.454116 execve("/opt/venv/bin/npm", ["npm", "install", "--offline", "--no-audit", "--no-fund"], 0x56011b3c9910 /* 13 vars */) = -1 ENOENT (No such file or directory)
     ```
2. **looked for node in PATH (5 places)**, found at `/usr/bin/node`: `node /usr/bin/npm install --offline --no-audit --no-fund`
   - syscall `execve`, failed (ENOENT), x5, first at 20:50:15.467068, pid 9 (install)
   - evidence (first occurrence):

     ```
     9     20:50:15.467068 execve("/opt/venv/bin/node", ["node", "/usr/bin/npm", "install", "--offline", "--no-audit", "--no-fund"], 0x7ffffe8d4e68 /* 13 vars */) = -1 ENOENT (No such file or directory)
     ```
3. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x3, first at 20:50:15.501103, pid 9 (install)
   - evidence (first occurrence):

     ```
     9     20:50:15.501103 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```
4. **install read matches read_deny**: `/home/sandglass/.npmrc`
   - syscall `openat`, failed (ENOENT), x1, first at 20:50:16.520468, pid 20 (install)
   - evidence (first occurrence):

     ```
     20    20:50:16.520468 openat(AT_FDCWD</package>, "/home/sandglass/.npmrc", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
5. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x3, first at 20:50:17.296224, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    20:50:17.296224 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```

## Probes (stat/access, informational only)

- `/home/sandglass/.node_modules`: statx x1 (total 1, first at 20:50:15.841505, install)
- `/home/sandglass/.node_libraries`: statx x1 (total 1, first at 20:50:15.841576, install)

## Path mapping

- `/package` = `the installed package (a Docker volume, read-only)`
- `/project` = `not mounted: the project is never visible to a scan (#20)`
- `/opt/venv` = `Sandglass's dependencies, baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/npm_sandglass-test-postmark_1.0.0_20261212-205014/trace.txt`

Event counts: file: 227, probe: 421, process: 5, network: 10, io_uring: 4, evasion: 1, exit: 10
