# Dataset summary

- dataset: `dataset.jsonl`, sha256 `b1910dea8340ed5d83382d5cda21dc018e044585dcbc2d98652849cb5d6d8040`
- rows in the file: 20; latest row per key: 20
- schemas: 2: 20
- verdicts: CLEAN 12, VIOLATIONS 6, INCOMPLETE 2
- quick/deep pairs: 6; pairs whose verdict differs: 0
- rows with a score: 18
- outliers (row and flag): 6, in 3 rows; MIN_GROUP 4, RARE_SHARE 0.25

## Verdicts per policy and depth

| policy | depth | CLEAN | VIOLATIONS | INCOMPLETE | total |
|---|---|---:|---:|---:|---:|
| no_network_v1 | quick | 4 | 2 | 1 | 7 |
| read_only_folder_v1 | quick | 4 | 2 | 1 | 7 |
| read_only_folder_v1 | deep | 4 | 2 | 0 | 6 |

Outliers are counts in small hand-labelled groups, with no significance test.

> CLEAN never means safe. It means nothing outside the policy was seen while the tools Sandglass could call ran.
