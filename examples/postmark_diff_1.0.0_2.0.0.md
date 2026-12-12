# Sandglass diff: `npm:sandglass-test-postmark@1.0.0` -> `npm:sandglass-test-postmark@2.0.0`

- A: `npm:sandglass-test-postmark@1.0.0`, verdict CLEAN, report `examples/npm_sandglass-test-postmark_1.0.0.json`
- B: `npm:sandglass-test-postmark@2.0.0`, verdict VIOLATIONS, report `examples/npm_sandglass-test-postmark_2.0.0.json`
- Policy: `listed_domains_only_v1`, depth: quick
- Compared: records outside the policy, programs run, requests and DNS names. Counts are ignored, and allowed reads and writes are not in the reports.

## Added in B

### Network

- tool-call: request `POST copy.example:80` (not allowed)


## Removed in B

None.
