# Results

`scripts/make_tables.py` builds the paper's tables from what's in here.

- `static/slither/<id>.json`: Slither 0.11.6 output per contract, already normalised
  (`scripts/static_baseline.py`)
- `static/slither_metrics.json`, `static/builtin_metrics.json`: hit@k / any-hit / MRR per tool, overall and per subset
- `static/comparison.json`: both tools, their merged list, the two halves of the benchmark and counts per check
  (`scripts/static_baseline.py --split`)
- `legacy_v1/raw/`: the untouched outputs of the 2024 version (GPT-4 Turbo)
- `legacy_v1/metrics.json`: those outputs re-scored with the current matcher (`scripts/legacy_v1_eval.py`)
- `runs/<name>/`: agent runs from `aptchecker bench` (git-ignored)

## Slither

The solc version comes from each contract's pragma (0.4.26 if there's none). Informational and optimization
detectors are dropped. The rest are sorted by severity and confidence, so a doubtful High comes after a certain
Medium. Up to 2.3 it was severity alone; that's the "old order" in the comparison.

`SWC-131` and `SWC-133-1` don't compile because of missing imports, so Slither fails on those two.

## Built-in detectors

I split the benchmark in two (every other contract of each subset, sorted by a hash of the id). The detectors were
written and tuned on one half and scored on the other:

| 43 held-out contracts | hit@1 | hit@3 | hit@5 | any | MRR | findings |
|---|---|---|---|---|---|---|
| Slither, old order | 0.070 | 0.163 | 0.186 | 0.326 | 0.135 | 9.5 |
| Slither | 0.093 | 0.163 | 0.186 | 0.326 | 0.146 | 9.5 |
| Built-in | 0.488 | 0.558 | 0.558 | 0.651 | 0.534 | 5.8 |
| Both, merged | 0.419 | 0.558 | 0.558 | 0.698 | 0.497 | 10.7 |

On the 45 contracts used for tuning, the built-in detectors get 0.711 / 0.822 / 0.844. Before you quote any of this:

- I decided which kinds of bug to go after from Slither's misses on all 88 contracts, so the held-out half isn't
  completely unseen.
- It was scored three times: when the detectors were finished, and after each of two rounds of code review. The table is
  the last one. The first two gave 0.512 / 0.628 / 0.628 for the built-in detectors and the same for the merged list.
- 5 of the 43 have a labelled function that is also in the tuning half, word for word. Without them it's
  0.474 / 0.526 / 0.526.
- Most contracts are from the 0.4 and 0.5 days. The overflow check, which finds the most, does nothing for 0.8.
- There's one label per contract, so this says nothing about false positives.

## Why there's no Mythril baseline

Mythril 0.24.8 didn't report anything on `SWC-101-3`, which is about the simplest overflow you can write
(`count -= input`). I tried the integer module alone and all modules, 30 and 60 seconds of execution, and
solc 0.4.19 and 0.4.26. The 2024 runs did find integer bugs in these contracts, so something's off with the
newer version or my setup. Until I figure that out, Mythril numbers would just be misleading.
`static_baseline.py --tools mythril` still works if you want to try (`--mythril-execution-timeout` sets the
time budget).

## About `legacy_v1/raw`

- `critic_merged/` and `ranker/`: the 11 SWC contracts that went through the whole old pipeline
- `auditor_gptlens/`: 20 files from another old run. Every one is an empty list, because API errors got
  swallowed and saved as "no findings".
- The `label`/`description` fields in these files were added by the old scripts after the model calls. The
  models never saw them.
