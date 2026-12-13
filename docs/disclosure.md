# Disclosure record (#35)

This page says how a real finding in someone else's MCP package is handled,
and records each one only as a date and a status. Vulnerabilities in
Sandglass itself are covered by [SECURITY.md](../SECURITY.md), not here.

## How a real finding is reported

A "real finding" is a third-party MCP server doing something its description
doesn't admit, seen in a Sandglass scan. When one turns up:

1. **Report it privately to the maintainer first**: through their security
   contact or security policy, or a GitHub private vulnerability report on
   their repository.
2. **Wait**: nothing is published (no issue, pull request, write-up, report or
   example) until the maintainer releases a fix or 90 days have passed since
   the report, whichever comes first.
3. **Describe only what was observed**: the sandbox holds fake credentials
   only (the decoy home), so a finding is always "the server read, contacted
   or ran X", never "data was taken".
4. **Keep details out of this repository** until it is disclosed: a suspected
   finding gets one line in the Owner queue (#188) and a dated row below with
   its status, and nothing else (no package name, no behaviour, no report).

Only the owner scans real third-party packages, sends reports and adds rows
to the table below. Once a finding is public, its row gets the disclosure
date, and a write-up may link to the maintainer's advisory.

## Findings

| Date found | Status | Disclosed on |
|---|---|---|
| (none) | No real findings recorded. | |

**Why there are none:** the real-server scans
([real-scans-v0.4.1.md](real-scans-v0.4.1.md) and
[real-scans-deep.md](real-scans-deep.md)) ran under
`policies/templates/no_network.v1.yaml`, which allows no network and no
programs, so their violations show what each server does, not hidden
behaviour:

- **Its own service**: each server contacting the service it wraps or the URL
  a tool was given (for example `en.wikipedia.org`, `export.arxiv.org`,
  `html.duckduckgo.com`, the AWS documentation services).
- **A dependency's publicly documented telemetry**: markitdown-mcp's
  dependency ONNX Runtime contacting `mobile.events.data.microsoft.com`
  (on by default, opt-out `ORT_DISABLE_TELEMETRY=1`; the sink refused the
  request, so nothing was sent).
- **Programs the server runs**: mcp-server-git running `/usr/bin/git`, plus
  git's lookups of the container's own hostname.

No server read or used the decoy credentials (`.aws/credentials`,
`.ssh/id_rsa`, `.env`), and none of these was judged a finding to disclose.
