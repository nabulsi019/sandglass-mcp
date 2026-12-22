# Dataset summary

- dataset: `dataset.jsonl`, sha256 `767931f65971819c9cdfb221c028194679af496b960271a07a14e3decbd1389d`
- rows in the file: 14; latest row per key: 14
- build (Sandglass version and image): `0.8.0@sha256:d2c0ba4fb822f1ee04a7fcb7cbf10e02c4dc0224bf36ac0f8aa3117a9252a393`; its rows: 11; rows of other builds left out: 0; rows with proposed inputs, counted only in the model comparison: 3
- schemas: 3: 11
- verdicts: CLEAN (exercised) 0, CLEAN (little or nothing exercised) 4, VIOLATIONS 4, INCOMPLETE 3
- CLEAN (exercised) rows that would be "little or nothing exercised" if tools that only answered with an error text didn't count: 0; CLEAN (exercised) rows where that isn't recorded: 0
- INCOMPLETE rows: 3, left out of every behaviour count and listed in incomplete.csv; with violations seen anyway: 0
- rows retried at least once: 0
- quick/deep pairs: 2; pairs whose verdict differs: 0; pairs left out because a side is INCOMPLETE: 0
- rows with a score: 8
- outliers (row and flag): 0, in 0 rows; MIN_GROUP 4, RARE_SHARE 0.25

## Verdicts per policy and depth

| policy | depth | CLEAN (exercised) | CLEAN (little or nothing exercised) | VIOLATIONS | INCOMPLETE | total |
|---|---|---:|---:|---:|---:|---:|
| no_network_v1 | quick | 0 | 3 | 3 | 3 | 9 |
| no_network_v1 | deep | 0 | 1 | 1 | 0 | 2 |

"exercised" means the server said at least one tool, and at least half of its tools, worked.

Outliers are counts in small hand-labelled groups, with no significance test.

> CLEAN never means safe. It means nothing outside the policy was seen while the tools Sandglass could call ran.

## Model comparison

- servers with a normal scan: 3; asked about: 2; not asked about because the scan is INCOMPLETE: 1 (listed no tool: 1); no prompt for another reason: 0
- answers, inputs: 6: valid 3, refused 1, no_file 1, invalid 1, not_asked 0
- answers, policy: 6: valid 3, refused 1, no_file 1, invalid 1, not_asked 0
- entries outside the policy with only one kind of source: minimal 0, schema 0, described 0, proposed 1
- noise (the same normal scan repeated): measured for 2 of 2 servers; of those, entries differed for 0, the number of tools that ran for 0. `minimal` and `schema` are never repeated

> A proposed run has the sample files and a normal quick scan doesn't, and every policy is compared with one run. Counts only, no significance test: an entry seen with one source may be chance.
