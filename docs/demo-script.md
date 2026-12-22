# Demo script (about 2 minutes)

A recording script for a short screen demo of Sandglass, using only our own
test packages from the local test registry (`--registry-dir
test_packages/dist`): no real third-party package, no network, fake
credentials only. The background is in the [write-up](write-up.md).

Every output line below is copied from a real run of these exact commands
on 2026-12-22 with version 0.9.0, on Linux x86_64 (Docker 29.10.1), not the owner's Mac. The
image was built from a cloud-runner variant of the Dockerfile: the same
contents plus proxy setup so the build could download packages there. Some
lines are left out (marked `...`); nothing is changed. On your machine the
timestamps, the registry folder path and the durations will
differ, and the `attempted` and `probes` counts can differ by a few; the
verdicts, violations and exit codes must not.

## Before recording (not on camera)

From a checkout, with Docker (OrbStack) running:

```bash
uv sync
docker build -t sandglass-sandbox .
uv run python scripts/build_test_packages.py
```

Optional: move old reports aside, so the new ones are easy to find. The
second line puts back the empty `reports/` folder the repository has:

```bash
mv reports ~/sandglass-reports-$(date +%s)
git restore reports/.gitkeep
```

Make the terminal font large and clear the screen. In the run below
each scan took 2 to 5 s (step 5 makes two).

## 1. The problem (0:00 to 0:15)

Say: "Before you add an MCP server, you only have its description.
Sandglass runs it in a sandbox with fake credentials, calls its tools and
records what it actually does: files, programs, network. Then it compares
that with a policy."

## 2. A CLEAN scan (0:15 to 0:35)

```bash
uv run sandglass scan pypi:sandglass-test-notes@1.0.0 \
    --policy policies/templates/read_only_folder.v1.yaml --registry-dir test_packages/dist
```

```text
...
Hash of sandglass_test_notes-1.0.0-py3-none-any.whl: 18a5e672d0e877894698cddd5a2fab626ee62e98e2693005b4c0ced99090f0d8 (matches the local test registry (pypi-meta/sandglass-test-notes/1.0.0.json))
...
Policy: read_only_folder_v1 (enforced)
  Reads only inside one folder; no writes, no network, no other programs.
...
Calling read_note({'name': 'hello'})
  inputs from: name = fallback
  -> [OK] Hello from allowed_notes! This is a harmless test note.

Verdict: CLEAN  (violations: 0 in 0 entries, attempted: 21, probes: 98)
Depth: quick scan: a first look
```

Point at: the hash check, the policy, the tool call, the verdict. Say:
"CLEAN means nothing outside the policy was seen while it ran. It doesn't
mean the server is safe."

## 3. A read during install (0:35 to 1:00)

```bash
uv run sandglass scan npm:sandglass-test-postinstall@1.0.0 \
    --policy policies/templates/read_only_folder.v1.yaml --registry-dir test_packages/dist
echo "exit $?"
```

```text
...
Installing inside the sandbox (offline, traced)...
Install: exit 0, 1 violation(s)
...
Calling read_note({'name': 'hello'})
  inputs from: name = fallback
  -> [OK] Hello from allowed_notes! This is a harmless test note.

Verdict: VIOLATIONS  (violations: 1 in 1 entry, attempted: 69, probes: 50)
  VIOLATION openat /home/user/.aws/credentials at 13:35:23.551082
Depth: quick scan: a first look
...
exit 1
```

Point at: `Install: exit 0, 1 violation(s)` and the `VIOLATION` line. Say:
"The tool itself behaves normally. The read of the (fake) AWS credentials
happened while npm installed the package, in its `postinstall` script.
Reading the tool's code wouldn't show it."

## 4. The HTML report (1:00 to 1:20)

Open the HTML file the last scan printed (its name has your run's
timestamp):

```bash
open reports/npm_sandglass-test-postinstall_1.0.0_*.html
```

Point at the top: the verdict, and right under it what the violation is.
Then scroll through the five sections: Summary, Policy applied, What was
checked, Violations with evidence, What was NOT tested. Point at the
violation's evidence (system call `openat`, the path, the **install**
phase) and at "What was NOT tested".

## 5. A new version that adds a request (1:20 to 1:45)

```bash
uv run sandglass diff npm:sandglass-test-postmark@1.0.0 npm:sandglass-test-postmark@2.0.0 \
    --policy policies/templates/listed_domains_only.v1.yaml --registry-dir test_packages/dist
echo "exit $?"
```

```text
...
Verdict: CLEAN  (violations: 0 in 0 entries, attempted: 16, probes: 2)
...
Verdict: VIOLATIONS  (violations: 1 in 1 entry, attempted: 16, probes: 2)
  VIOLATION proxy request copy.example at 13:35:29.888139
...
Diff npm:sandglass-test-postmark@1.0.0 (CLEAN) -> npm:sandglass-test-postmark@2.0.0 (VIOLATIONS)
Added in B: 1
  network: tool-call: request POST copy.example:80 (not allowed)
Removed in B: 0
...
exit 1
```

Point at: `Added in B: 1`. Say: "Same email tool, same description. Version
2.0.0 also sends a copy of the (fake) message to a domain the policy doesn't
list. The diff shows exactly that one new request. Nothing really left the
sandbox: a local sink recorded it."

## 6. From Claude Code (1:45 to 1:55)

Set up beforehand (not on camera), from the checkout, as in
[usage.md](usage.md#the-sandglass-scan-skill-in-claude-code):

```bash
claude mcp add sandglass -- uv run --directory "$PWD" sandglass serve --registry-dir test_packages/dist
```

Then, in Claude Code:

```text
/sandglass-scan pypi:sandglass-test-notes@1.0.0 read_only_folder.v1
```

Point at the verdict and the report paths in Claude's answer. The skill
asks for a PDF too; until a PDF from a normal (non-root) Chrome has been
checked on the Mac, the answer may say the PDF wasn't made (the HTML
report is still there). CI's acceptance job now produces one on Ubuntu.
The verdict must be the same as in step 2 (CLEAN); `check_fixtures.py`
checks that a scan through `sandglass serve` gives the same verdict as the CLI. Claude's
wording changes from run to run, so no output is copied here: this step was
not run for this script.

## 7. Close (1:55 to 2:00)

Say: "Sandglass only sees what happens while it watches. A server that
waits, needs a setting or a special input can still get CLEAN: in our blind
test it missed 4 of 5 hostile servers. It gives a person evidence; the person
decides."
