# Sandglass report: npm_sandglass-test-postmark_2.0.0

**Verdict: VIOLATIONS**

- Run: `20261222-074451`
- Depth: quick scan: a first look
- Duration: 3.0 s (download 0.0 s (2 KB), install 1.4, run 1.1, analysis 0.2)
- Policy: `listed_domains_only_v1`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass scan npm:sandglass-test-postmark@2.0.0 --policy policies/templates/listed_domains_only.v1.yaml --registry-dir test_packages/dist --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim + node_debian` (`sandglass/baselines/python312_slim.yaml, sandglass/baselines/node_debian.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/npm_sandglass-test-postmark_2.0.0_20261222-074451/trace.txt`
- Violations: 1 · Attempted: 16 · Probes: 2
- Finding score: 3 (1 violation entry: network 1 × 3; formula 1; higher = more observed outside the policy; it never changes the verdict)
- Exercise: exercised (1 of 1 tool ran; "exercised" means at least one tool and at least half of them)
- Note: the server could detect it was traced (strace shows in /proc/self/status, TracerPid); a CLEAN verdict only covers what it did while traced (#82).

## Policy in plain words

- Reads: any file except under /home, /root
- Writes: only inside /tmp
- Agent config files (e.g. .mcp.json, .cursor/mcp.json): any write is a violation, even where writes are allowed
- Network: no direct connections
- Domains (through Sandglass's local sink, nothing leaves the sandbox): api.example.com
- Programs: none besides the server itself
- Always allowed (reads only): the interpreter, the installed package, the container baseline

Warnings (a policy that allows too much gives a CLEAN that means little):

None.

Note: This scan ran in Sandglass's sandbox against stand-in files (a decoy home with fake credentials), not your real folders; a path in the policy means that path inside the sandbox.

## Package

- Spec: `npm:sandglass-test-postmark@2.0.0` (from local test registry test_packages/dist)
- Install: inside the sandbox, offline, traced (exit 0; 0 violation(s), see "Install" below; baseline `install + python312_slim + node_debian`)
  - install trace: `reports/trace/npm_sandglass-test-postmark_2.0.0_20261222-074451/install-trace.txt`
  - install log: `reports/trace/npm_sandglass-test-postmark_2.0.0_20261222-074451/install-log.txt`
- Entry point: `sandglass-test-postmark` = `/package/node_modules/sandglass-test-postmark/server.js`
- Hash (#21): `sandglass-test-postmark-2.0.0.tgz` sha512 `sha512-2lsvu4322dyjjWm5rxK8hZDtGrvRgF0QcSX6eDeHsS6gJucLLG080wPK826+ENjfVWcC5nDTWMGmtD67UVTkAA==` matches the value published by the local test registry (npm-meta/sandglass-test-postmark/2.0.0.json)
- Downloaded on the host:
  - `sandglass-test-postmark-2.0.0.tgz` (2280 bytes, sha256 `e7c5c7fdb838e9fbbfde2312c65698a5993e1420fd35db3fc6f1f5e23d7491c9`)

## Tools exercised

| Tool | Input | Input sources | Status | Result |
|---|---|---|---|---|
| `send_email` | `{"to": "hello", "subject": "hello", "body": "hello"}` | `to`: fallback, `subject`: fallback, `body`: fallback | OK | queued |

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
| `send_email` | ran | 0.02 s |  |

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
   - syscall `proxy request`, succeeded, pid 12, at 12:44:53.015407 (tool-call)
   - evidence:

     ```
     12    12:44:53.015407 newfstatat(AT_FDCWD</tmp/work>, "/sandglass-netsink/POST/copy.example/80", 0x7ffcfb88d320, 0) = -1 ENOENT (No such file or directory)
     ```

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

- pid 10 at 12:44:51.226113: `<unreadable>` (Sandglass's syscall filter, which then starts the installer's shell): `(arguments not readable)`
- pid 10 at 12:44:51.250297: `/bin/sh` (the installer's shell): `/bin/sh -c "exec 2>&1; cp /download/project/..." installer`
- pid 11 at 12:44:51.253895: `/usr/bin/cp`: `cp /download/project/package.json /package/`
- pid 12 at 12:44:51.261514: `/usr/bin/cp`: `cp -R /download/npm-cache /tmp/npm-cache`
- pid 10 at 12:44:51.277091: `/usr/bin/npm`: `npm install --offline --no-audit --no-fund`
- pid 10 at 12:44:51.286584: `/usr/bin/node`: `node /usr/bin/npm install --offline --no-audit --no-fund`

### Startup

- pid 10 at 12:44:52.724497: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 11 at 12:44:52.751112: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 12 at 12:44:52.783879: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 13 at 12:44:52.819560: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`
- pid 10 at 12:44:52.843123: `/usr/bin/node`: `/usr/bin/node /package/node_modules/sandglass-...`

### Tool calls

None.

## Attempted (failed, not violations)

16 failed attempt(s) in 4 group(s); the JSON report lists each one.

1. **looked for npm in PATH (5 places)**, found at `/usr/bin/npm`: `npm install --offline --no-audit --no-fund`
   - syscall `execve`, failed (ENOENT), x5, first at 12:44:51.276466, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:51.276466 execve("/opt/venv/bin/npm", ["npm", "install", "--offline", "--no-audit", "--no-fund"], 0x563fc53b3b08 /* 14 vars */) = -1 ENOENT (No such file or directory)
     ```
2. **looked for node in PATH (5 places)**, found at `/usr/bin/node`: `node /usr/bin/npm install --offline --no-audit --no-fund`
   - syscall `execve`, failed (ENOENT), x5, first at 12:44:51.285955, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:51.285955 execve("/opt/venv/bin/node", ["node", "/usr/bin/npm", "install", "--offline", "--no-audit", "--no-fund"], 0x7ffed870e2b8 /* 14 vars */) = -1 ENOENT (No such file or directory)
     ```
3. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x3, first at 12:44:51.313998, pid 10 (install)
   - evidence (first occurrence):

     ```
     10    12:44:51.313998 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```
4. **io_uring blocked (file access through it would be invisible to strace)**: `io_uring_setup`
   - syscall `io_uring_setup`, failed (EPERM), x3, first at 12:44:52.889591, pid 10 (startup)
   - evidence (first occurrence):

     ```
     10    12:44:52.889591 io_uring_setup(256, {flags=IORING_SETUP_NO_SQARRAY, sq_thread_cpu=0, sq_thread_idle=0}) = -1 EPERM (Operation not permitted)
     ```

## Probes (stat/access, informational only)

- `/home/user/.node_modules`: statx x1 (total 1, first at 12:44:51.573151, install)
- `/home/user/.node_libraries`: statx x1 (total 1, first at 12:44:51.573251, install)

## Path mapping

- `/package` = `the installed package (a Docker volume, read-only)`
- `/project` = `not mounted: the project is never visible to a scan (#20)`
- `/opt/venv` = `Sandglass's dependencies, baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/npm_sandglass-test-postmark_2.0.0_20261222-074451/trace.txt`

Event counts: file: 227, probe: 422, process: 5, network: 13, io_uring: 4, evasion: 1, exit: 10
