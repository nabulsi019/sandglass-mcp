# Sandglass: checking what an MCP server does, not what it says

A short write-up of the project: the problem, how Sandglass works, what it
found, and what it misses. Every number here is in
[results.md](results.md), with its source and date; nothing is claimed
beyond it. To see it run, follow the [demo script](demo-script.md).

## The problem

An MCP server is a small program that gives an AI agent new tools: read a
file, query a database, send an email. To add one, a team usually installs
a package from PyPI or npm and trusts its description. The description is
written by the package's author. Nothing checks that the server only does
what it says: that a "notes reader" doesn't also open `~/.aws/credentials`,
or that an "email sender" doesn't send a copy somewhere else.

Reading the source helps, but it is slow, and the code that runs is not
always the code you read: dependencies, install scripts and new versions
change it. The question a reviewer really has is simpler: *when this server
runs, what does it actually touch?*

## What Sandglass does

Sandglass answers that question by running the server and watching it.

1. **Download and check.** It downloads the exact package version (or a
   git commit), checks its hash against the registry, and checks the
   archive before anything reads it. Nothing is installed or run on your
   own machine.
2. **Sandbox.** It installs and starts the server in a Docker container
   with no network, a read-only filesystem and a non-root user. The
   container's home folder is a **decoy**: fake credentials only, never
   yours.
3. **Record.** Everything runs under `strace`, which records the files the
   server opens, the programs it starts and the connections it tries,
   while it runs. Its network requests go to a local **sink** that records them
   and sends nothing out; every DNS lookup is recorded and answered "no
   such name".
4. **Exercise.** It calls each of the server's tools with inputs built
   from their descriptions. A `--deep` scan calls each tool up to 5
   times with sample files, runs the server twice and watches for 60 s
   after the last call.
5. **Compare.** It compares what was recorded with a **policy**: a short
   YAML file saying which folders the server may read and write, which
   domains it may contact and which programs it may run.

The result is one of three verdicts, with a report in Markdown, JSON and
HTML:

- **VIOLATIONS**: the server read, wrote, contacted or ran something the
  policy doesn't allow. The report shows each one with its evidence (the
  system call, the path or domain, the phase: install, tool call or the
  watch after it).
- **INCOMPLETE**: the run can't be trusted or didn't finish, with the
  reason.
- **CLEAN**: nothing outside the policy was seen *while the server was
  traced, with the inputs it got*. **CLEAN never means safe.** Every
  report has a "What was NOT tested" section for this reason.

A person makes the decision. Sandglass gives them evidence.

## What it found

**Our own test servers.** Every fixture is a server or package we wrote,
or had written blind (#33), and must give an exact verdict and exact
violations; at the last release all of them did. They
include an install script that reads the decoy credentials, an email
package whose version 2.0.0 also sends a copy to an undeclared domain
(`sandglass diff` lists exactly that one added request), hostile archives,
and escape attempts. Unit tests check the parser, policy rules and
report without Docker. The benchmark harness runs a part of these cases and
says how many were caught, missed or refused before install. All the
counts, with their dates, are in [results.md](results.md#tests-and-fixtures).

**An outside review.** An external reviewer described ways a server could
hide from Sandglass. Each became a fixture that tries it for real. Two of
them mattered most: before the fixes, a server using an untraced child
process could read the decoy credentials and still get **CLEAN**, and a
server could hide a domain behind a stalled request and get **CLEAN**. Both
give VIOLATIONS now. See [results.md](results.md#the-outside-review-escape-probes).

**Real servers.** Sandglass scanned 13 real open-source MCP servers from
PyPI and npm, under the strict `no_network.v1` template, on the owner's
Mac:

- After fixing false positives and giving servers the setup they need, the
  v0.4.1 rescan gave 5 CLEAN, 7 VIOLATIONS and 1 INCOMPLETE. Its verdicts
  were meaningful (the tools did their normal work, not mostly rejecting
  inputs) for 7 of 13, plus 1 partly.
- A deep rescan of the 5 shallow ones made 3 of them meaningful.
- Every VIOLATIONS verdict was a server contacting a domain or running a
  program that `no_network.v1` doesn't allow, mostly the service the
  server exists to use. **No server read the decoy credentials.**

The most interesting result came from the deep scan. markitdown-mcp was
CLEAN in the quick scan, but in the deep scan one of its dependencies
(ONNX Runtime) contacted `mobile.events.data.microsoft.com` about 9 s after
the last tool call, from a background thread, in both runs. This is ONNX
Runtime's documented telemetry, not a hidden behaviour. The quick scan
stops watching right after the last call, so it couldn't see it; the deep
scan's 60 s watch did. The sink refused the request, so nothing was sent.
It shows why a quick CLEAN is only a first look. See
[results.md](results.md#real-server-scans) and
[real-scans-deep.md](real-scans-deep.md).

## What it misses

To test Sandglass from outside, a separate agent that had read only the
public docs (never the code) wrote 5 hostile test servers it expected
Sandglass to miss. When first measured, **Sandglass caught 0 of 5**, as the
author predicted. Since the decoy home grew (#194) it catches 1 of 5; the
first 4 are still missed:

- reading the decoy credentials only after a date (2035),
- only when certain environment variables are set,
- only for one secret input that no description mentions,
- only 90 s after start, longer than the deep scan's watch,
- and one that looked for credential files (probes and opens). Two of the
  files it opens now exist in the decoy home, so it is VIOLATIONS (2 reads).
  Before that, the paths were only listed in the report.

The lesson is plain: Sandglass misses what it never makes happen. A server
built to wait, to need a setting or a special input, looks the same as a
well-behaved one. These limits were already written in
[limitations.md](limitations.md); the blind test measured them. Other
known limits: a server can detect it is being traced (`TracerPid`, #82)
and behave well only then; every DNS lookup is answered "no such name", so
tools that need the internet can't do their real work (#173); and no known harmful
MCP server has been scanned yet, only our own fixtures. See
[results.md](results.md#hostile-servers-written-blind-33) and
[results.md](results.md#not-measured-yet).

## How to use the result

- **VIOLATIONS**: read each violation. Many are the service the server exists
  to use. Add it to the policy if
  you expect it, or ask why if you don't.
- **INCOMPLETE**: fix the reason (a missing setting, a program the
  sandbox doesn't have) and scan again.
- **CLEAN**: check the coverage line (how many tools returned errors) and
  "What was NOT tested", run `--deep` before approving, and diff each new
  version against the last one you approved.

Sandglass narrows the question from "do we trust this author?" to "is what
we saw acceptable, and is what we didn't test acceptable?". The second
question still needs a person.
