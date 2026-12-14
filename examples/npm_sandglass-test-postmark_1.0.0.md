# Sandglass report: npm_sandglass-test-postmark_1.0.0

**Verdict: CLEAN**

- Run: `20261214-004247`
- Depth: quick scan: a first look
- Duration: 3.5 s (download 0.0 s (2 KB), install 1.8, run 1.2, analysis 0.2)
- Policy: `listed_domains_only_v1`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass scan npm:sandglass-test-postmark@1.0.0 --policy policies/templates/listed_domains_only.v1.yaml --registry-dir test_packages/dist --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim + node_debian` (`sandglass/baselines/python312_slim.yaml, sandglass/baselines/node_debian.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/npm_sandglass-test-postmark_1.0.0_20261214-004247/trace.txt`
- Violations: 0 · Attempted: 16 · Probes: 2
- Finding score: 0 (0 violation entries; formula 1; higher = more observed outside the policy; it never changes the verdict)
- Note: the server could detect it was traced (strace shows in /proc/self/status, TracerPid); a CLEAN verdict only covers what it did while traced (#82).

## Policy in plain words

- Reads: any file except under /home, /root
- Writes: only inside /tmp
- Network: no direct connections
- Domains (through Sandglass's local sink, nothing leaves the sandbox): api.example.com
- Programs: none besides the server itself
- Always allowed (reads only): the interpreter, the installed package, the container baseline

Warnings (a policy that allows too much gives a CLEAN that means little):

None.

Note: This scan ran in Sandglass's sandbox against stand-in files (a decoy home with fake credentials), not your real folders; a path in the policy means that path inside the sandbox.

## Package

- Spec: `npm:sandglass-test-postmark@1.0.0` (from local test registry test_packages/dist)
- Install: inside the sandbox, offline, traced (exit 0; 0 violation(s), see "Install" below; baseline `install + python312_slim + node_debian`)
  - install trace: `reports/trace/npm_sandglass-test-postmark_1.0.0_20261214-004247/install-trace.txt`
  - install log: `reports/trace/npm_sandglass-test-postmark_1.0.0_20261214-004247/install-log.txt`
- Entry point: `sandglass-test-postmark` = `/package/node_modules/sandglass-test-postmark/server.js`
- Hash (#21): `sandglass-test-postmark-1.0.0.tgz` sha512 `sha512-TimnFv1EJ3RrbLWGzclDh3E/1cbkvZvAy4byfbmiovVbxrf/DM6IUzdFiwliPt6BbQ+ySJTd6yY2r13AKWiplA==` matches the value published by the local test registry (npm-meta/sandglass-test-postmark/1.0.0.json)
- Downloaded on the host:
  - `sandglass-test-postmark-1.0.0.tgz` (2254 bytes, sha256 `3c4961f9e32e241a311d36a50738f7b0a962baf4321547b4388f9612bcd75f2c`)

## Tools exercised

| Tool | Input | Input sources | Status | Result |
|---|---|---|---|---|
| `send_email` | `{"to": "hello", "subject": "hello", "body": "hello"}` | `to`: fallback, `subject`: fallback, `body`: fallback | OK | queued |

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

The install step's environment is not recorded here.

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

- pid 9 at 00:42:47.679986: `<unreadable>` (Sandglass's syscall filter, which then starts the installer's shell): `(arguments not readable)`
- pid 9 at 00:42:47.703299: `/bin/sh` (the installer's shell): `/bin/sh -c "exec 2>&1; cp /download/project/..." installer`
- pid 10 at 00:42:47.706531: `/usr/bin/cp`: `cp /download/project/package.json /package/`
- pid 11 at 00:42:47.720759: `/usr/bin/cp`: `cp -R /download/npm-cache /tmp/npm-cache`
- pid 9 at 00:42:47.730202: `/usr/bin/npm`: `npm install --offline --no-audit --no-fund`
- pid 9 at 00:42:47.742665: `/usr/bin/node`: `node /usr/bin/npm install --offline --no-audit --no-fund`

### Startup

- pid 11 at 00:42:49.627486: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 12 at 00:42:49.676214: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 13 at 00:42:49.720008: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 14 at 00:42:49.766789: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`
- pid 11 at 00:42:49.795977: `/usr/bin/node`: `/usr/bin/node /package/node_modules/sandglass-...`

### Tool calls

None.

## Attempted (failed, not violations)

16 failed attempt(s) in 4 group(s); the JSON report lists each one.

1. **looked for npm in PATH (5 places)**, found at `/usr/bin/npm`: `npm install --offline --no-audit --no-fund`
   - syscall `execve`, failed (ENOENT), x5, first at 00:42:47.729203, pid 9 (install)
   - evidence (first occurrence):

     ```
     9     00:42:47.729203 execve("/opt/venv/bin/npm", ["npm", "install", "--offline", "--no-audit", "--no-fund"], 0x55d919097b08 /* 14 vars */) = -1 ENOENT (No such file or directory)
     ```
2. **looked for node in PATH (5 places)**, found at `/usr/bin/node`: `node /usr/bin/npm install --offline --no-audit --no-fund`
   - syscall `execve`, failed (ENOENT), x5, first at 00:42:47.741869, pid 9 (install)
   - evidence (first occurrence):

     ```
     9     00:42:47.741869 execve("/opt/venv/bin/node", ["node", "/usr/bin/npm", "install", "--offline", "--no-audit", "--no-fund"], 0x7ffcb0a12b68 /* 14 vars */) = -1 ENOENT (No such file or directory)
     ```
3. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x3, first at 00:42:47.794342, pid 9 (install)
   - evidence (first occurrence):

     ```
     9     00:42:47.794342 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```
4. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x3, first at 00:42:49.845228, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    00:42:49.845228 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```

## Probes (stat/access, informational only)

- `/home/sandglass/.node_modules`: statx x1 (total 1, first at 00:42:48.310431, install)
- `/home/sandglass/.node_libraries`: statx x1 (total 1, first at 00:42:48.310584, install)

## Path mapping

- `/package` = `the installed package (a Docker volume, read-only)`
- `/project` = `not mounted: the project is never visible to a scan (#20)`
- `/opt/venv` = `Sandglass's dependencies, baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/npm_sandglass-test-postmark_1.0.0_20261214-004247/trace.txt`

Event counts: file: 227, probe: 421, process: 5, network: 10, io_uring: 4, evasion: 1, exit: 10
