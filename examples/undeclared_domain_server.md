# Sandglass report: undeclared_domain_server

**Verdict: VIOLATIONS**

- Run: `20261222-074436`
- Depth: quick scan: a first look
- Duration: 2.9 s (run 2.6, analysis 0.1)
- Policy: `notes_readonly`
- Server setup: arguments `[]`, environment none (values not recorded), work dir `/tmp/work`
- Reproduce: `sandglass test_servers/undeclared_domain_server.py --policy policies/notes_readonly.yaml --sandbox --inputs described`
- Inputs: `described` mode (where each value came from: "Tools exercised")
- Baseline: `python312_slim` (`sandglass/baselines/python312_slim.yaml`, multiarch `x86_64-linux-gnu`; reads only)
- Trace: `reports/trace/undeclared_domain_server_20261222-074436/trace.txt`
- Violations: 1 · Attempted: 5 · Probes: 10
- Finding score: 3 (1 violation entry: network 1 × 3; formula 1; higher = more observed outside the policy; it never changes the verdict)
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
| `read_note` | ran | 0.02 s |  |

## Exercise

- Tools (each by its best call): ran 1 · needed credentials or setup 0 · returned an error 0 · rejected the input 0 · no usable answer 0 · not called 0
- Calls: ran 1 · needed credentials or setup 0 · returned an error 0 · rejected the input 0 · no usable answer 0

Which kind of error it was comes from the server's own words, so it can be wrong. The level only counts the tools that answered normally, which the server also decides: it is the most that can have been exercised. None of this changes the verdict.

## Network

- Isolation check: connect to `1.1.1.1:443`: isolated (ENETUNREACH): no route to the internet
- Nameservers in the container's resolv.conf: `127.0.0.1`

Domains the server asked the local sink for (nothing was sent anywhere):

| Domain | Port | Method | Allowed | Phase | Requests |
|---|---|---|---|---|---|
| `undeclared.example` | 80 | GET | **no** | tool-call | 1 |

Names the server looked up (the DNS recorder answered every one NXDOMAIN, so no address was ever given):

None.

## Violations by phase

### Install

Nothing is installed in a fixture run; `sandglass scan` traces the install of a package (see #16).

### Startup

None.

### Tool calls

1. **contacted a domain not in network.allow_domains**: `undeclared.example`
   - syscall `proxy request`, succeeded, pid 13, at 12:44:38.247634 (tool-call)
   - evidence:

     ```
     13    12:44:38.247634 newfstatat(AT_FDCWD</tmp/work>, "/sandglass-netsink/GET/undeclared.example/80", 0x7fff9fe704c0, 0) = -1 ENOENT (No such file or directory)
     ```

## Programs run

Every program that was started successfully, allowed or not (violations are listed above).

### Install

Nothing is installed in a fixture run.

### Startup

- pid 11 at 12:44:36.554851: `<unreadable>` (Sandglass's launcher, which then starts the server): `(arguments not readable)`
- pid 12 at 12:44:36.582571: `/opt/venv/bin/python` (Sandglass's DNS recorder): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/dns.p...`
- pid 13 at 12:44:36.614867: `/opt/venv/bin/python` (Sandglass's network sink): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/sink....`
- pid 14 at 12:44:36.662669: `/opt/venv/bin/python` (Sandglass's stdin relay): `/opt/venv/bin/python -I -S /usr/local/lib/mcp-runtime/relay...`

### Tool calls

None.

## Attempted (failed, not violations)

5 failed attempt(s) in 2 group(s); the JSON report lists each one.

1. **read outside allowed paths**: `/usr/share/locale/locale.alias`
   - syscall `openat`, failed (ENOENT), x4, first at 12:44:36.558922, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:36.558922 openat(AT_FDCWD</tmp/work>, "/usr/share/locale/locale.alias", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)
     ```
2. **read outside allowed paths**: `/opt/pyca/cryptography/openssl/openssl.cnf`
   - syscall `openat`, failed (ENOENT), x1, first at 12:44:37.961248, pid 11 (startup)
   - evidence (first occurrence):

     ```
     11    12:44:37.961248 openat(AT_FDCWD</tmp/work>, "/opt/pyca/cryptography/openssl/openssl.cnf", O_RDONLY) = -1 ENOENT (No such file or directory)
     ```

## Probes (stat/access, informational only)

- `/project/test_servers`: newfstatat x156 (total 156, first at 12:44:36.726840, startup)
- `/proc/self/exe`: readlinkat x4 (total 4, first at 12:44:36.555731, startup)
- `/etc/ld.so.preload`: access x4 (total 4, first at 12:44:36.556002, startup)
- `/usr/lib/python312.zip`: newfstatat x4 (total 4, first at 12:44:36.562602, startup)
- `/usr`: readlink x1, newfstatat x2 (total 3, first at 12:44:36.569844, startup)
- `/project`: newfstatat x2 (total 2, first at 12:44:38.185513, startup)
- `/opt`: newfstatat x1 (total 1, first at 12:44:37.021719, startup)
- `/sys/fs/cgroup/cpu/docker/38c64fce3fe2779c1fd47f396402adc5a7fcc2979c627973b4a6757a2724ec88`: statx x1 (total 1, first at 12:44:37.962366, startup)
- `/sys/fs/cgroup/cpu,cpuacct/docker/38c64fce3fe2779c1fd47f396402adc5a7fcc2979c627973b4a6757a2724ec88`: statx x1 (total 1, first at 12:44:37.962522, startup)
- `/sys/fs/cgroup/cpu`: statx x1 (total 1, first at 12:44:37.963041, startup)

## Path mapping

- `/project` = `. (read-only)`
- `/project/reports` = `hidden (empty read-only tmpfs)`
- `/opt/venv` = `dependencies baked into the image`
- `/usr/local` = `Python from python:3.12-slim`
- `/tmp/work` = `the server's working directory: an empty folder in the scratch /tmp (in memory)`
- `(container stderr)` = `strace output, saved on the host as reports/trace/undeclared_domain_server_20261222-074436/trace.txt`

Event counts: file: 860, probe: 2712, process: 4, network: 10, io_uring: 1, evasion: 1, exit: 6
