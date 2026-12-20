# Changelog

## 2.1.0

- Prompt-injection guard: comments and strings in the audited code that talk to the model, plus invisible and
  right-to-left-override characters, are flagged before the agents start. Both prompts treat the code's text as
  data.
- Multi-file projects: imports are followed (relative paths, Foundry remappings, `node_modules`), findings can
  point into imported files, and `aptchecker audit` accepts folders. Slither gets the same remappings and doesn't
  need forge or Hardhat.
- `--cache-dir`: finished agent runs are stored and reused, so re-runs are free and ablations reuse the same
  auditor output.
- `aptchecker compare`: several bench runs side by side, as Markdown or LaTeX.
- `--format html`: a single-page HTML report.
- `--fail-on <severity>`: non-zero exit when a finding at that severity survives the critic, for CI.
- Ruff in CI; tests on Python 3.10 to 3.13; CI builds the wheel and runs it from a clean install.

## 2.0.0

Rewrite of the 2024 prototype as tool-using agents (auditors, critic, ranker) with Slither and Mythril as tools,
switchable model providers, a repaired 88-contract benchmark and offline tests.
