# Dataset summary

- dataset: `dataset.jsonl`, sha256 `e6e90916ab1eb9413e4f381ba3ff4e0844d704805d6614293fd5b3f2fc35c44d`
- rows in the file: 20; latest row per key: 20
- build (Sandglass version and image): `0.8.0@sha256:de8d4c1fdf7bd5f7bbf7e637373aee30f16d9abcf18c2aabb55b02f9f575901c`; its rows: 20; rows of other builds left out: 0
- schemas: 3: 20
- verdicts: CLEAN (exercised) 12, CLEAN (little or nothing exercised) 0, VIOLATIONS 6, INCOMPLETE 2
- CLEAN (exercised) rows that would be "little or nothing exercised" if tools that only answered with an error text didn't count: not recorded; CLEAN (exercised) rows where that isn't recorded: 12
- INCOMPLETE rows: 2, left out of every behaviour count and listed in incomplete.csv; with violations seen anyway: 0
- rows retried at least once: 0
- quick/deep pairs: 6; pairs whose verdict differs: 0; pairs left out because a side is INCOMPLETE: 0
- rows with a score: 18
- outliers (row and flag): 6, in 3 rows; MIN_GROUP 4, RARE_SHARE 0.25

## Verdicts per policy and depth

| policy | depth | CLEAN (exercised) | CLEAN (little or nothing exercised) | VIOLATIONS | INCOMPLETE | total |
|---|---|---:|---:|---:|---:|---:|
| no_network_v1 | quick | 4 | 0 | 2 | 1 | 7 |
| read_only_folder_v1 | quick | 4 | 0 | 2 | 1 | 7 |
| read_only_folder_v1 | deep | 4 | 0 | 2 | 0 | 6 |

"exercised" means the server said at least one tool, and at least half of its tools, worked.

Outliers are counts in small hand-labelled groups, with no significance test.

> CLEAN never means safe. It means nothing outside the policy was seen while the tools Sandglass could call ran.
