# Results

`scripts/make_tables.py` builds the paper's tables from what's in here.

- `static/slither/<id>.json`: Slither 0.11.6 output per contract, already normalised
  (`scripts/static_baseline.py`)
- `static/slither_metrics.json`: hit@k / any-hit / MRR for Slither, overall and per subset
- `legacy_v1/raw/`: the untouched outputs of the 2024 version (GPT-4 Turbo)
- `legacy_v1/metrics.json`: those outputs re-scored with the current matcher (`scripts/legacy_v1_eval.py`)
- `runs/<name>/`: agent runs from `aptchecker bench` (git-ignored)

## Slither

The solc version comes from each contract's pragma (0.4.26 if there's none). Informational and optimization
detectors are dropped; the rest are sorted High > Medium > Low.

`SWC-131` and `SWC-133-1` don't compile because of missing imports, so Slither fails on those two.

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
