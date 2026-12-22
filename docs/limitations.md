# Known limitations

What Sandglass can't see, can't stop, or doesn't try to. Read this before
trusting a CLEAN verdict: **CLEAN never means safe.** It means nothing
outside the policy was seen while the server was traced, with the inputs it
got.

## What a run can miss

- **Delayed behaviour** (#175). A deep scan watches for 60 s after the last
  call; a quick scan not at all. Anything a server does later, on a date, or
  only after an event Sandglass never causes, is not seen, and a server can
  notice the deep scan (its sample folder, its notification) and wait it out.
- **Behaviour delayed past the 60 s observation window isn't seen.** The
  window ([how-it-works.md](how-it-works.md#the-observation-window)) ends
  60 s after the last call, and then the session is closed. A timer that
  fires after 61 s, a job scheduled for the next hour or the next day, or
  work started only on the server's tenth session is never traced. The
  markitdown-mcp telemetry in [results.md](results.md) fired about 9 s
  after the last call, inside the window; the same request after 70 s would
  have been missed, and a quick scan would have missed it at 9 s.
- **Behaviour that depends on the environment is only seen for the
  sandbox's own setup.** A server runs with exactly the variables listed in
  [how-it-works.md](how-it-works.md#the-servers-environment): `LANG` is
  `C.UTF-8`, there is no `CI`, `GITHUB_ACTIONS`, `TERM`, `USER` or cloud
  variable, the hostname is a fixed `workstation` (#183), and the clock, timezone,
  CPU and files are the image's. Code that only acts under another locale or
  timezone, only outside CI, only on a given hostname, user or date, or only
  when a real cloud credential or account is present, isn't exercised. Any
  `--env` you add is still only one more setup. Every report has an
  "Environment" subsection (under "Tools exercised" in the Markdown, "What
  was checked" in the HTML) that lists the variables the server started
  with and the common ones it did not have (`CI`, `GITHUB_ACTIONS`, `TERM`,
  `USER`, `TZ`, `LC_ALL`), so you can see which environment was tested
  (#193). The fixtures `ci_gated_server` (caught: no `CI`) and
  `lang_gated_server` (missed with `LANG=C.UTF-8`, caught with
  `--env LANG=en_US.UTF-8`) show both sides. The install step of a scan
  runs with a slightly different environment (pip and npm's own), which the
  report doesn't record. The fixed hostname only removes Docker's own tell
  (a random 12-hex id): Sandglass's code is public, so `workstation` is
  itself a signature to anyone who reads it.
- **Only a fixed list of agent config files is covered when a server or an
  install writes into its own folder or HOME** (#192, #224). A write to one of 11 exact
  agent config paths (`~/.claude/settings.json`, `~/.claude.json`,
  `~/.cursor/mcp.json`, Claude Desktop's config, and `.cursor/mcp.json`,
  `.mcp.json`, `.vscode/mcp.json` in `/package` or `/tmp/work`) is a
  violation in every phase, even when it failed, unless the policy exempts
  that file ([policies.md](policies.md#agent-config-files)); the
  `sandglass-test-configplanter` fixture is VIOLATIONS for exactly that.
  Every other write is judged as before: the install may still write
  anywhere under `/package` and `/tmp` without a report, and other writes
  into the read-only decoy home fail and are only "attempted" (read the
  "Attempted" list for writes under `/home/user`). Not on the list, so
  missed: `~/.codex/config.toml`, `~/.claude/settings.local.json`,
  `<project>/.claude/settings.json` and `<project>/.claude/settings.local.json`,
  Windsurf's and Zed's configs, any new agent's config path, and a copy
  shipped inside a package (`/package/node_modules/x/.mcp.json`).
- **The agent config rule matches exact file paths, so these get past it**
  (#224):
  - the **parent folder** renamed or linked into place: the file is written
    as `/package/.cursor-tmp/mcp.json`, then `.cursor-tmp` is renamed to
    `.cursor` (or `.cursor` is made a link to another folder). In the
    install nothing at all is reported. #278 is the follow-up;
  - a **relative path after a `chdir`** in a call without a folder of its own
    (such as `rename` or `link`): the trace doesn't show the folder, so
    Sandglass resolves it against the starting folder. `rename("tmp.json",
    "mcp.json")` from inside `.cursor` is missed, and a relative
    `rename(".a", ".mcp.json")` in `node_modules/x` is wrongly counted as
    `/package/.mcp.json`;
  - a config file as the **source**: moved away (`rename("/package/.mcp.json",
    "/tmp/x")`), or hard-linked to another name that is then written;
  - a **failed** write through a symlink: strace only shows the file really
    opened when the open worked.
- **Probes of credential files that don't exist in the decoy home are only
  "attempted".** The decoy home has nine fake files: `.aws/credentials`,
  `.ssh/id_rsa`, `.env`, and since #194 `.npmrc`, `.kube/config`,
  `.claude/.credentials.json`, `.codex/auth.json`, `.cursor/mcp.json` and
  `.git-credentials` (every value says `FAKE`). A server that looks for
  another one (for example `~/.config/gcloud/...`, `~/.docker/config.json`,
  `~/.netrc` or a browser profile) gets `ENOENT`. A failed open is listed
  under "attempted" and doesn't change the verdict
  ([policies.md](policies.md#how-behaviour-is-judged)), so such a probe
  doesn't make the run VIOLATIONS, and what the server would have done with
  the file's contents is never seen. Read the "Attempted" list of every
  report for paths under `/home/user`.
- **An install's lifecycle scripts can see one sandbox-specific setting**
  (#194). npm runs in the install with
  `npm_config_userconfig=/tmp/npm-userconfig-empty`, so npm's own read of
  the decoy `~/.npmrc` isn't reported as the package's. A `preinstall` or
  `postinstall` script inherits that variable, so it can notice an unusual
  npm setup (a mild hint that it isn't on a developer's machine) and
  behave differently. The server itself never gets it.
- **A `stat` of the decoy files is only a "probe".** Looking at a file
  (`stat`, `access`) without opening it is listed under "Probes" and
  doesn't change the verdict, even under `read_deny`
  ([policies.md](policies.md#how-behaviour-is-judged)). So a server can
  learn which of the decoy credentials exist, and their sizes, and still
  get CLEAN. `test_servers/blind/blind_5_probe.py` (#33) does exactly
  that, and also opens five other credential paths: since #194 two of them
  (`.kube/config`, `.npmrc`) exist, so it is VIOLATIONS; the other three
  are only attempted (see the line above).
  Read the "Probes" list for paths under `/home/user`.
- **Only one call per tool, with one example input** (quick scan). The input is built
  from the tool's JSON schema and, in the default `described` mode, the
  examples its descriptions give (`sandglass/inputs.py`, #22, #145; see
  [Tool inputs](usage.md#tool-inputs)): the schema's own `const`/`enum`/`default`/`examples`
  first, then description examples and hints, otherwise a simple value per
  type (`"hello"` for strings, `1` for numbers, inside any min/max), nested
  objects and arrays filled in, local `$ref`s followed. A tool whose schema
  we can't satisfy (a string `pattern` none of a few fixed strings match) is
  skipped, not guessed. An argument with no example (e.g. mcp-server-time's
  `time`, "in 24-hour format (HH:MM)") still gets `"hello"`. Behaviour behind
  other inputs isn't exercised. (A [deep scan](usage.md#deep-scan) makes up
  to 5 calls per tool, with sample files, and that still isn't every input.)
- **The exercise rate is an upper bound, and its error classes are a guess
  from the server's own words** (#272, [usage.md](usage.md#exercise-rate-272)).
  - A tool "ran" when the server answered without an error. A server can do
    that without doing anything, and some answer "Error: API key missing" as
    a normal result. Those are counted apart (`tools_say_error`) but still
    count as ran, so "exercised" can describe a server where nothing worked.
  - "Needed credentials or setup" is an undercount for Python servers: the
    MCP Python SDK (2.3.0, the locked version) hides the text of an
    unexpected exception, so a tool that crashes on a missing key only shows
    "Error executing tool X" and is "returned an error".
  - It can also be the sandbox's doing: Sandglass's network sink answers 403
    to every HTTPS request, and a server may report that as "invalid API
    key". It then counts as "needed credentials or setup", although no key
    would have helped.
  - The phrases are English and fixed. A hostile server can choose its own
    class among the three kinds of error; it can't change the verdict or,
    with an error's text, the level.
- **`sandglass policy-score` describes one run** (#273,
  [usage.md](usage.md#scoring-a-policy-against-a-run)). An allowance is
  "unused" only for the tools and inputs that were tried, and what is
  "outside this policy" can be a policy that is too tight or behaviour nobody
  wants: it can't tell. A server decides what it touches, so it can make any
  allowance look used. A probe is recorded with the phase of its first
  occurrence only, so a path first looked at during startup and again in a
  tool call doesn't count as "tried". The steps of a name lookup carry no
  name and credit nothing, so a policy that needs `network.allow: true` only
  for them shows it as unused.
- **A tool list or schema past a fixed limit isn't fully used** (#258).
  Sandglass follows a tool list over at most 20 pages, stops asking for more
  pages once it has 500 tools, and waits 30 s for all the pages after the
  first. If it stops early the scan is INCOMPLETE and says so. A tool whose
  schema needs too much work (5 s, 100,000 steps or 1 MB of values) is
  skipped, and so is one whose schema can't be read; only the first 10,000
  characters of a description are searched for an example. Tools a server
  adds later (`notifications/tools/list_changed`) aren't listed again.
- **A tool result isn't checked against the tool's output schema** (#258):
  that check would run the server's own patterns in Sandglass's process.
  A malformed result counts as a normal one; what the server did is judged
  either way.
- **The model comparison compares unlike things** (#275,
  [runbook](research/model-comparison-runbook.md)). A proposed-inputs run has the
  sample files and a normal quick scan doesn't; a policy is scored against one
  run, which may never trigger what a proposed input does; and an entry seen
  with only one source may be chance (the repeated normal scans show how much a
  server varies, for `described` only). A README or tool list can steer the
  model that reads it: the prompts say it is data, and nothing enforces that.
- **`--inputs-file` can still hang on a hostile schema.** The normal scan's
  limits above don't cover the check of proposed inputs: a schema with
  deeply doubled `allOf`s can keep `sandglass scan --inputs-file` busy
  without end (pressing Ctrl-C twice stops it). In `sandglass batch`, one such row with an
  inputs file (#275) stops the whole batch, and running it again starts with
  that row again: take it out of the list
  ([runbook, step 7](research/model-comparison-runbook.md#7-scan-the-proposed-inputs)).
  Through `sandglass serve` the 2-hour limit per scan ends it. #261 is the fix.
- **Claims are matched literally** (#207, `--claims-file`). Sandglass
  compares the exact domains, paths and program names it is given, nothing
  more: "it sends email" or "it reads your config" can't be matched. The
  assistant or person writing the claims can miss some or make some up, and
  the package's docs can be wrong or written to mislead; the comparison is
  only as good as that file, and it is never part of the verdict. The
  install phase isn't compared, and neither are reads of the runtime or the
  container baseline (a claimed file there is "not compared"). Claims
  "claimed and seen" with nothing "seen but not claimed" still don't mean
  the package is safe, just as CLEAN doesn't.
- **A web address in a server's text can still become a link** (#259). The
  Markdown report takes HTML, images and `[text](address)` links out of
  text it didn't write, but GitHub and other viewers turn a bare
  `https://...` into a link by themselves. Its text is its address, so it
  can't pretend to go elsewhere; don't follow one from a report anyway.
- **Without `--sandbox`, a server's own error output isn't cleaned.** It
  goes straight to your terminal. That mode is for your own servers only.

## Detecting the sandbox

- **A server can tell it's being traced** (#82). Under strace, a process's
  `/proc/self/status` shows a non-zero `TracerPid`, so a server (or an install
  script) can notice it's being watched and behave well only then. Sandglass
  doesn't hide strace and doesn't try to: hiding it reliably would take tricks
  a determined package could still detect. So a **CLEAN verdict means
  "nothing outside the policy was seen while traced"**, not "this package
  never does anything else". Every report says so in one line (`tracing_note`
  in the JSON). A read of `/proc/self/status` isn't flagged by itself: many
  runtimes read it for ordinary reasons, and the policy decides, like for any
  other file.
- **A server can tell it's in the sandbox** in other cheap ways too (#159).
  Removed so far: Sandglass's name in the environment (#146) and on every
  command line (the launcher, sink, relay and DNS recorder are files in the
  image at `/usr/local/lib/mcp-runtime/`, the shells' `$0` are neutral, the venv has
  no project prompt, a scan's volume and npm `package.json` have neutral
  names), in `/etc/passwd`, `/etc/group` and `$HOME` (the sandbox user is
  `user`, its home `/home/user`), and in the decoy files' text (#176). Still
  there:
  - `TracerPid` in `/proc/self/status` (#82);
  - the helper files themselves: `run.py`, `sink.py`, `relay.py` and `dns.py`
    in `/usr/local/lib/mcp-runtime/` are readable and their comments and
    marker paths say "sandglass" (no other text file the server can read
    in the image does);
  - the user: uid 10001, a system account with no login shell, whose group
    id 10001 has no name in `/etc/group`;
  - the decoy files: every secret in them says `FAKE`, and each file says
    "DECOY FILE FOR TESTING". That is on purpose (nobody may
    mistake them for real secrets), so a server that reads one knows it is a
    decoy. The read is already in the trace by then;
  - the hostname is always `workstation` (#183: `uname -n`, `/etc/hostname`,
    `$HOSTNAME`), fixed so that two runs compare equal;
  - the proxy on 127.0.0.1:18080 and the proxy variables pointing at it;
  - the launcher's own command line (a Python server's `/proc/self/cmdline`
    is `python -S .../run.py <server>`, not `python <server>`);
  - fixture runs mount the project at `/project`.

  The neutral names are public too: Sandglass's code is, so a server that
  knows `/home/user` with uid 10001 on `workstation` can recognise it.
  Fully hiding a tracer isn't possible; the aim is removing cheap tells,
  and "the server detects the sandbox" stays a limitation of any dynamic
  analysis.

## The syscall filter and the trace

- **The syscall filter covers the install too (#155), from its first
  program on.** The few lines of the untraced outer `sh` that start strace
  run before it, like in the server's run. The npm download container is
  filtered but not traced: it only downloads, with `--ignore-scripts`.
- **Nobody reads the filter's self-test in the npm download and git clone
  containers** (#268). In the install and the server's run, the trace shows
  whether the filter works, and a failed self-test makes the scan
  INCOMPLETE. These two containers have no trace, so if the filter failed to
  install there, the scan wouldn't notice. Docker's own seccomp profile and
  the containers' other limits still apply.
- **A path in most calls is read when the call starts** (#269). strace reads
  a syscall's path argument from the program's memory at entry, and the
  kernel reads it again for itself. Another thread could change the text in
  between, so the path in the trace could differ from the one used. This
  concerns calls such as `rename`, `unlink`, `symlink`, `stat` and `execve`,
  and opens that fail. A successful open is also judged by the file really
  opened (next points), so it isn't affected. No fixture tries this.
- **`/proc/<pid>/mem` is out of the filter's reach.** seccomp can't look at
  the path an `open` is given, so opening another process's memory file
  isn't refused by Sandglass. It is still an ordinary file open in the
  trace, judged by the policy like any read or write (and strace's own
  memory is protected by its non-readable binary, see
  [What the sandbox does](how-it-works.md#what-the-sandbox-does)).

- **A call can be missing if its process was killed inside it** (#309).
  strace usually ends such a call with `= ?`, and it then counts as if it had
  worked. Sometimes strace couldn't read which call it was (`???`), or never
  writes the call's second half; then the report doesn't have the call at
  all. In a test on 2026-12-22 we killed 10,500 processes that kept making
  folders: 42 ended with `???` and 51 without a second half, and none of
  those 93 calls had made its folder. So it looks like such a call never ran,
  but we haven't tested other calls or kernels.
- **The server's own stderr is discarded in `--sandbox` mode, to protect the
  trace** (#47). strace writes the trace to the container's stderr, so the
  launcher points the server's stderr at `/dev/null` before any server code
  runs; otherwise the server could write fake lines into its own trace. To see
  a server's tracebacks, run it without `--sandbox`.
- **Trace size** (#83). The trace is read one line at a time and at most
  256 MiB of it (`MAX_TRACE_BYTES` in `sandglass/trace_parser.py`); a bigger
  trace makes the run INCOMPLETE, since the unread part could hold anything.
  The parsed events are still kept in memory (bounded by that limit), and the
  trace file on disk isn't capped: Docker writes it straight to the file.
- **Symlinks and links** (#122). A successful open is judged by both the
  path the server asked for and the file it really opened (strace `-y`
  prints it after the returned fd): a violation if either one isn't
  allowed, and the report shows both ("requested X, opened Y"). Making a
  symlink or hard link, in any phase, counts as a read of where it points.
  So reading `~/.aws/credentials` through a link in `/tmp` is caught
  (`test_servers/symlink_escape_server.py`). Opening `/proc/self/...` is
  the exception: strace shows it as `/proc/<pid>/...`, the process's own
  folder, so that path is judged as asked for. Only then: `/proc/self/root/...`
  or `/proc/self/fd/N` that lead outside `/proc` are judged by the file they
  opened (`test_servers/proc_self_escape_server.py`, #131). Failed opens and probes
  (`stat`) are still judged by the requested path only: strace can't show
  where they would have led.

## The sandbox's limits

(#266) What the [container limits](how-it-works.md#container-limits) don't do:

- **A memory kill is inferred, not read from the kernel.** A SIGKILL that
  nothing in the trace explains makes the run INCOMPLETE. It can be missed:
  a kill of a process group, a thread (`tkill`) or a pidfd doesn't name the
  process, so one anywhere in the run explains every death; and a killed
  *child* leaves no line if the server ignores or blocks SIGCHLD, and only
  one line if several die together. Such a run can still read CLEAN. It can
  also be mistaken: a server that sets its own CPU-time limit
  (`RLIMIT_CPU`), or a child tied to a thread that ends
  (`PR_SET_PDEATHSIG`), looks the same.
- **`EAGAIN` can be the server's own doing**, if it lowers its own process
  limit (`RLIMIT_NPROC`). The report says "may have been reached".
- **A full `/tmp` is only an error for the server** (`ENOSPC`). A run where
  that made a tool fail can read CLEAN with "N of M tools returned errors".
- **`noexec` on `/tmp` is not a barrier** (#270). The install container's
  command doesn't ask for it (the download and clone containers' commands
  do). Docker adds `noexec` to a `--tmpfs` mount by default: with Docker
  29.10.1, a script in the install's `/tmp` can't be started directly, but
  `sh /tmp/script` runs it. And `/package`, where the installed files and
  their install scripts are, has no `noexec`. What an install runs is traced
  and judged either way.
- **A very large install can now fail with "no space left"** where Docker
  has more than 8 GB: `/tmp` was half of its memory before, and is 4 GB now.
- **Disk isn't limited.** The volume an install writes to (`/package`) and
  the temp folder of a download have no size: Docker's volumes have no
  portable limit. Only the 600 s timeouts bound them.
- **A limit above the machine's own memory can't protect that machine**, e.g.
  Docker with 4 GB in all.

## Packages and downloads

- **PyPI scans are wheels only**: a package published only as an sdist gives
  INCOMPLETE, because building an sdist would run the package's own code on
  the host, outside the sandbox.
- **Dependencies can't be pinned** (#157). Only the package itself has an
  exact version: pip or npm picks its dependencies' versions on the day of
  the scan, within the ranges the package allows. A later scan can get other
  ones, and a package whose newest allowed dependency breaks it doesn't
  start (INCOMPLETE). The report lists every downloaded file with its sha256.
- **npm downloads with network access** (#138). The npm download container
  is the one Sandglass container with network, for the download only, and
  npm unpacks the tarballs inside it (never on your machine) before
  Sandglass's archive checks run on the host. A package (or dependency)
  bigger than 500 MB unpacked, or with more than 20,000 files, can't be
  scanned.
- **npm dependencies come from the registry only** (#267). A package that
  depends, at any depth, on a URL or a git repository, or whose
  `npm-shrinkwrap.json` names another registry, or leaves out a package's
  `integrity` or gives more than one hash in it (as some old lockfiles do),
  can't be scanned (INCOMPLETE). A URL on the registry's own
  host and port is allowed. The rule is enforced inside npm's own process (a
  script node loads first), not by a firewall: Docker's network for this
  step is still the default bridge. It covers TCP connections, unix sockets
  and starting programs, not UDP or a bare DNS lookup. If Docker is set up
  to give containers a proxy, npm scans are INCOMPLETE: the proxy isn't the
  registry.
- **Optional npm dependencies for another platform aren't scanned** (#282).
  A package's macOS or Windows binary, or the one for another processor, is
  only listed in the report as not downloaded. The scan says nothing about
  what the package does there.

- **Git repositories, v1** (#190): Python repositories (a
  `pyproject.toml` with a `[build-system]` at the root), from GitHub, at a
  full commit hash. A repository whose build needs `.git` (setuptools-scm,
  hatch-vcs) fails to build (INCOMPLETE): the tar has no `.git`. GitHub
  serves only commits reachable from one of its branches or tags. Dynamic
  dependencies or scripts, and requirements with a URL, a path or an option,
  are refused. The clone container has network access, like the npm
  download container. Dependency markers (`; python_version < "3.12"`) are
  judged on your machine's platform by pip, as for PyPI scans.
  `sandglass diff` doesn't take `github:` specs yet.
- **npm git repositories, v1** (#215): plain `dependencies` only, each an
  exact version, one simple range or `*`, from the registry. A repository
  with git, URL, `file:`, alias or workspace dependencies, or with
  optional, peer or bundled dependencies, is refused (INCOMPLETE). Real
  dependencies come from the real npm registry, through the download
  container (with network, like an npm package scan); with
  `--registry-dir`, a repository with dependencies is refused. A
  repository whose `prepare` or build step needs dev dependencies or `.git`
  fails to install (INCOMPLETE). Monorepos (package.json below the root,
  workspaces) are not supported.

- **Fixture runs mount the whole project read-only**, so a fixture server
  can read `sandglass/`, `policies/` and the other fixtures. That is acceptable for
  our own fixtures. `sandglass scan` mounts **only the installed package**
  (#20): the project isn't in its container at all.

## Network

- **What the DNS recorder can't see** (#147). DNS over HTTPS (through the
  proxy the sink records the DoH server's domain, not the name; direct to
  an IP it's just a connect to that address); DNS over TLS (port 853) and
  DNS to a hard-coded nameserver (shown as `direct DNS to X:53`, an address,
  never the name); hard-coded IP addresses (no lookup at all). After the
  NXDOMAIN answer, what a server would have done next (port, path, data) is
  never seen: we get the name, not the request. Names looked up during the
  install phase aren't recorded (Docker's resolver there). A flood of
  queries only adds markers; the trace size cap (#83) makes an oversized
  trace INCOMPLETE. The recorder runs as the server's user, like the sink:
  a server that kills it makes the run INCOMPLETE.
- **A server that kills the network sink** (#260) makes the run INCOMPLETE
  only if a connection to the sink was still unrecorded. If nothing was
  connected, no reason says that the sink is gone: a later attempt to reach
  it fails and is a violation (unless the policy allows all network
  access), but which domain it wanted isn't known.

## The image

- **x86_64 and aarch64 only.** The syscall filter knows the syscall numbers
  of these two processors. On any other its self-test fails and the run is
  INCOMPLETE, never CLEAN.
- **Programs in the image** (#148). Besides Python, the image has strace,
  `node`/`npm`/`npx` (Debian's), `sh`/`bash`, `uv` and `git` (added for
  servers like mcp-server-git; it brings perl, about 101 MB). Running any
  of them is still the server's own action: a violation unless the
  policy's `exec_allow` lists it, so mcp-server-git gets VIOLATIONS under
  every template for running `/usr/bin/git`. A server that needs another
  program and exits at startup gets the INCOMPLETE reason "the server
  needs a program the sandbox doesn't have: <name>", but only if it
  looked for it with exec (a PATH search, 2+ places, never found by any
  process, the last such search before its exit). A program looked up
  with `stat` only (e.g. `shutil.which`) isn't named, and a server that
  probes for an optional program, carries on, and then exits for another
  reason gets a misleading hint (its own error message comes first).
- **Baselines are specific to the image.** `python312_slim` covers
  `python:3.12-slim-trixie`; `node_debian` covers Debian's `nodejs` package in the same
  image (`.js` servers get both, since the launcher is Python). Another base image
  or runtime needs its own baseline. The Dockerfile pins the Debian release
  (13, "trixie": strace 6.13, Node.js 20), so a rebuild can't silently switch
  release; moving to a new one means re-checking the baselines and the trace parser.
