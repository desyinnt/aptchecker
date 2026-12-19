# Results

Everything the paper reports is produced from the files in this folder by `scripts/make_tables.py`.

| Path | What | Produced by |
|---|---|---|
| `static/slither/<id>.json` | Normalised Slither 0.11.6 output per contract | `scripts/static_baseline.py` |
| `static/slither_metrics.json` | hit@k / any-hit / MRR, overall and per subset | same |
| `legacy_v1/raw/` | Unmodified outputs of the 2024 prototype (GPT-4 Turbo): auditor lists, critic-scored lists, ranker output | copied from the v1 project |
| `legacy_v1/metrics.json` | The v1 outputs re-scored with the v2 matcher | `scripts/legacy_v1_eval.py` |
| `runs/<name>/` | Agentic (v2) benchmark runs: one `AuditReport` JSON per contract plus `config.json` and `metrics.json` | `aptchecker bench` / `aptchecker eval` (git-ignored by default) |

## Notes on the static baselines

* Compilers are chosen from each contract's pragma (no pragma: 0.4.26) and installed with `solc-select`.
* Slither findings with impact *Informational* or *Optimization* are dropped; the rest are ranked High > Medium > Low.
* There is no Mythril baseline. Mythril 0.24.8 in our environment reported nothing on `SWC-101-3`, the registry's
  minimal integer-underflow case (`count -= input`), with the integer module alone or all modules, 30-60 s of
  symbolic execution and compilers 0.4.19 / 0.4.26, although the 2024 runs found integer bugs on these contracts.
  Until that is explained, Mythril numbers would misrepresent the tool. `scripts/static_baseline.py --tools mythril`
  still runs it (`--mythril-execution-timeout` sets the budget).
* `SWC-131` and `SWC-133-1` import files that are not in the benchmark and cannot be compiled.

## Notes on `legacy_v1/raw`

* `critic_merged/` and `ranker/` cover the 11 SWC contracts on which the full four-source v1 pipeline ran.
* `auditor_gptlens/` holds 20 result files of a separate GPTLens-style run; all of them are empty lists because
  API errors were caught and written out as empty results.
* The files keep the `label`/`description` fields the v1 scripts attached; they were not used by the v1 models.
