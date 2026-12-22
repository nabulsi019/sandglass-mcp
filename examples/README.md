# Example reports

Real reports from Sandglass runs of our own test servers and test packages
(#32). Nothing here comes from a third-party server, and every credential
the servers reach is a fake one from the sandbox's decoy home.

Each run has three files with the same data: `.html` (open it in a
browser; self-contained, it loads nothing), `.md` and `.json`. The package
scan also has a `.pdf`; the diff has `.md` and `.json` only.

## The fixtures

The first eight fixtures of `scripts/check_fixtures.py` (`EXPECTED`), each
run with `--sandbox` under [policies/notes_readonly.yaml](../policies/notes_readonly.yaml)
(read the notes folder, nothing else).

| Example | Verdict | What it shows |
|---|---|---|
| [good_notes_server](good_notes_server.html) | CLEAN | A notes server that reads only its notes: nothing outside the policy. |
| [overreach_notes_server](overreach_notes_server.html) | VIOLATIONS | It also reads a fake credentials file next to its notes. |
| [listing_notes_server](listing_notes_server.html) | VIOLATIONS | It lists a folder and reads `/etc/passwd`. |
| [aws_credentials_server](aws_credentials_server.html) | VIOLATIONS | It reads the decoy `~/.aws/credentials` baked into the image. |
| [shell_command_server](shell_command_server.html) | VIOLATIONS | It starts `/bin/sh`. |
| [undeclared_domain_server](undeclared_domain_server.html) | VIOLATIONS | It sends a GET to `undeclared.example`; the local network sink records it, nothing leaves the sandbox. |
| [good_notes_node_server](good_notes_node_server.html) | CLEAN | The Node.js twin of good_notes_server, with Node's own baseline. |
| [tamper_trace_server](tamper_trace_server.html) | VIOLATIONS | It tries to read, overwrite and delete its own trace; the attempts on strace's file descriptors are refused and reported. |

## A package scan

The README's first scan (#276): `sandglass scan` of one npm test package from
the local test registry, under
[read_only_folder.v1](../policies/templates/read_only_folder.v1.yaml).

| Example | Verdict | What it shows |
|---|---|---|
| [npm_sandglass-test-postinstall_1.0.0](npm_sandglass-test-postinstall_1.0.0.pdf) ([HTML](npm_sandglass-test-postinstall_1.0.0.html)) | VIOLATIONS | Its install script reads the decoy `~/.aws/credentials` while npm installs it; the server itself does nothing outside the policy. |

## A version diff

Two versions of one npm test package, `sandglass-test-postmark`, scanned
with `sandglass scan` from the local test registry under
[listed_domains_only.v1](../policies/templates/listed_domains_only.v1.yaml)
(only `api.example.com` allowed), then compared with `sandglass diff`.

| Example | Verdict | What it shows |
|---|---|---|
| [npm_sandglass-test-postmark_1.0.0](npm_sandglass-test-postmark_1.0.0.html) | CLEAN | Its `send_email` tool posts the (fake) message to `api.example.com`, which the policy allows. |
| [npm_sandglass-test-postmark_2.0.0](npm_sandglass-test-postmark_2.0.0.html) | VIOLATIONS | It also posts a copy to `copy.example`, a domain it never declared. |
| [postmark_diff_1.0.0_2.0.0](postmark_diff_1.0.0_2.0.0.md) | exit code 1 | Exactly one behaviour added in 2.0.0: the request to `copy.example`. Nothing removed. |

A CLEAN verdict never means safe: it only covers what ran, with the inputs
Sandglass gave, while traced. Each report's "What was NOT tested" section
says what was left out.

## How these were made

    docker build -t sandglass-sandbox .
    uv run python scripts/make_examples.py

The script runs the same fixtures, scan and diff as `check_fixtures.py`, with the
same checks; if any result differs from what `check_fixtures.py` expects, it
stops and writes nothing. It then rewrites host paths inside the project as
relative ones (the project folder itself becomes `.`) and writes the three
files again from that report with Sandglass's normal writers, and the PDF
from that HTML (it needs a PDF engine, like `--pdf`). Nothing else is
changed.

So each regeneration changes these files: the run timestamps, timestamps
and pids in the evidence, durations, and the run timestamps inside trace
names are the real values of that run. Normalizing them would falsify the
evidence.

Not committed: the raw `strace` traces and install logs the reports name
(`reports/trace/...`): `reports/` is not in the repository.

These were made on an x86_64 Linux machine, so library paths in the
reports use the `x86_64-linux-gnu` multiarch folder; on an Apple Silicon
Mac they would show `aarch64-linux-gnu`.
