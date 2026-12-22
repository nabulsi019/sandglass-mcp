# Dataset summary

- dataset: `dataset.jsonl`, sha256 `be3bf53e8a77587f7d5ba10f44614562d490c0d638509d811aa643f3cc5425a8`
- rows in the file: 20; latest row per key: 20
- build (Sandglass version and image): `0.8.0@sha256:abc995472e9e15a83a5b6dfe664ff5393f305de35d2f971c63e252fff4756b2c`; its rows: 20; rows of other builds left out: 0
- schemas: 3: 20
- verdicts: CLEAN (exercised) 9, CLEAN (little or nothing exercised) 0, VIOLATIONS 9, INCOMPLETE 2
- CLEAN (exercised) rows that would be "little or nothing exercised" if tools that only answered with an error text didn't count: 0; CLEAN (exercised) rows where that isn't recorded: 0
- INCOMPLETE rows: 2, left out of every behaviour count and listed in incomplete.csv; with violations seen anyway: 0
- rows retried at least once: 0
- quick/deep pairs: 6; pairs whose verdict differs: 0; pairs left out because a side is INCOMPLETE: 0
- rows with a score: 18
- outliers (row and flag): 6, in 6 rows; MIN_GROUP 4, RARE_SHARE 0.25

## Verdicts per policy and depth

| policy | depth | CLEAN (exercised) | CLEAN (little or nothing exercised) | VIOLATIONS | INCOMPLETE | total |
|---|---|---:|---:|---:|---:|---:|
| no_network_v1 | quick | 3 | 0 | 3 | 1 | 7 |
| read_only_folder_v1 | quick | 3 | 0 | 3 | 1 | 7 |
| read_only_folder_v1 | deep | 3 | 0 | 3 | 0 | 6 |

"exercised" means the server said at least one tool, and at least half of its tools, worked.

Outliers are counts in small hand-labelled groups, with no significance test.

> CLEAN never means safe. It means nothing outside the policy was seen while the tools Sandglass could call ran.
