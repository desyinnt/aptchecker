# APTChecker

**Tool-augmented multi-agent LLM auditing for Solidity smart contracts.**

APTChecker audits a Solidity file with a small team of LLM agents that can call classic program-analysis tools:

```
                 ┌──────────────── tools ────────────────┐
                 │ list_functions · get_function ·       │
                 │ read_lines · search_code ·            │
                 │ run_slither · run_mythril             │
                 └───────▲───────────────▲───────────────┘
contract.sol ──► Auditor agents (lenses) │               │
                 generalist / economic / │ low-level     │
                         │ findings      │               │
                         ▼               │               │
           candidates ◄── raw Slither / Mythril findings │
                         │                               │
                         ▼                               │
                  Critic agent ──────────────────────────┘
          (correctness, severity, profitability 0-9, verdict)
                         │
                         ▼
          Ranker: 0.5·C + 0.25·S + 0.25·P, de-duplication
                         │
                         ▼
           report.md · report.json · report.sarif
```

* **Auditor agents** each read the contract from a different *lens* (general, asset-flow / access control,
  EVM pitfalls), inspect code through tools, may run Slither or Mythril on demand, and submit structured findings.
* **Critic agent** re-checks every candidate (from the auditors and, optionally, the raw static-analysis output)
  against the code and scores it, following the auditor–critic design of GPTLens.
* **Ranker** fuses the scores deterministically and merges duplicates (same function and category).
* **Any model**: Claude by default (`claude-opus-5-5`), or OpenAI and any OpenAI-compatible endpoint
  (DeepSeek, OpenRouter, xAI, Ollama, vLLM, ...).

This is v2 of the APTChecker prototype (2024), rebuilt around tool-using agents. The paper describing the
design and its evaluation lives in a separate folder of this project.

## Install

```bash
git clone <this repo> && cd aptchecker-agent
python -m venv .venv && source .venv/bin/activate
pip install -e ".[static,openai]"    # static = Slither + solc-select; openai = OpenAI-compatible providers
```

Mythril is optional (`pip install mythril`, preferably in its own virtualenv because of its pinned
dependencies; APTChecker finds `myth` on your `PATH`). Compilers are selected per contract from its
`pragma` and installed on demand with `solc-select`.

**Credentials.** For Claude, sign in once with `ant auth login` or set `ANTHROPIC_API_KEY`. For other providers set
the matching key (`OPENAI_API_KEY`, `DEEPSEEK_API_KEY`, ...). Keys can go in a `.env` file (see `.env.example`);
`.env` is git-ignored. Run `aptchecker doctor` to see what is available.

## Use

```bash
# Audit a contract (Claude, 2 auditors, Slither available as a tool) -> aptchecker-report/
aptchecker audit path/to/Token.sol --print

# More auditors, Mythril too, SARIF for GitHub code scanning
aptchecker audit Token.sol --auditors 3 --static slither mythril --format md json sarif

# Other providers
aptchecker audit Token.sol --provider openai --model gpt-4.1
aptchecker audit Token.sol --provider deepseek
aptchecker audit Token.sol --provider ollama --model qwen2.5-coder:32b

# Just the static analyzers, normalised
aptchecker static Token.sol --tools slither mythril
```

From Python:

```python
from aptchecker import AuditConfig, audit_contract

report = audit_contract("Token.sol", AuditConfig(num_auditors=3, static_tools=("slither",)))
for item in report.ranked[:5]:
    print(item.rank, item.score, item.finding.function_name, item.finding.vulnerability)
```

### Options worth knowing

| Option | Default | Meaning |
|---|---|---|
| `--auditors N` | 2 | number of auditor agents; lenses are assigned round-robin |
| `--top-k K` | 5 | max findings per auditor |
| `--static slither mythril` | `slither` | analyzers to use; `--static` alone disables them |
| `--static-mode agent\|prompt\|off` | `agent` | `agent`: tools the auditors may call; `prompt`: output pasted into the prompt (v1 behaviour) |
| `--no-static-candidates` | off | do not pass raw analyzer findings to the critic |
| `--no-critic`, `--no-dedupe` | off | ablations |
| `--effort` | `high` | Claude effort level |

## Benchmark and evaluation

`data/` holds 88 labelled contracts (SWC Registry, CVE-referenced tokens and games, SolidiFI); see
[data/README.md](data/README.md) for sources and the corrections made to the original 2024 dataset.

```bash
# run the agents on the whole benchmark (cached per contract, resumable)
aptchecker bench --out results/runs/claude-opus --jobs 4
# score it: hit@k of the labelled vulnerability, MRR, findings per contract
aptchecker eval results/runs/claude-opus
# score the auditors' raw output (before critic and ranker)
aptchecker eval results/runs/claude-opus --unranked

# static baselines and the re-scored 2024 (v1) outputs
python scripts/static_baseline.py --tools slither   # see results/README.md about Mythril
python scripts/legacy_v1_eval.py
```

A finding matches the label when its category (from the agent's `category` field or keywords in its title)
fits the label, and, when the label names a function, when it is located in that function. The rules are in
[`src/aptchecker/taxonomy.py`](src/aptchecker/taxonomy.py) and
[`src/aptchecker/eval/metrics.py`](src/aptchecker/eval/metrics.py).

Results produced so far are under `results/` (static baselines and the re-scored v1 pilot).

## What changed since v1 (2024)

* An API key was hard-coded in the source; v2 reads credentials from the environment only.
* Critic scores were attached to findings by list position (`zip`), so a critic that skipped or reordered an item
  shifted every later score; v2 reviews findings by id and asks again for missing ids.
* Failed LLM calls were written out as empty result files without any warning (all 20 GPTLens-style result files
  of one v1 run are empty); v2 records every agent error in the report.
* Slither ran with a single hard-coded compiler (0.4.24) through a shell script, and its coloured terminal output
  was re-formatted by an LLM; v2 uses Slither's JSON output and picks the compiler from each pragma.
* Mythril output was scraped with regular expressions; v2 uses its JSON output.
* Code was whitespace-collapsed before prompting, which destroyed line numbers; v2 keeps line-numbered source.
* The web demo's Node servers interpolated user-supplied file names into shell commands; it is not part of v2.

## Tests

```bash
pip install -e ".[dev]"
pytest -q      # offline: uses a scripted model and recorded tool output
```

## Responsible use

APTChecker is an aid for reviewing code you own or are authorised to assess. LLM findings can be wrong in both
directions; treat the report as a starting point for a human audit, not a guarantee of security.

## Licence

MIT (code). The benchmark contracts are third-party code under their original terms; see `data/README.md`.
