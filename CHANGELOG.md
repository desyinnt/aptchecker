# Changelog

## 2.2.0

- Web UI: `aptchecker serve`. Paste or drop contracts, watch the agents work, read the findings next to the code.
  It only listens on localhost and has no dependencies beyond the package itself.
- `--static-only`: Slither/Mythril and the injection scan without any model or API key.
- `--baseline <report>`: findings that an earlier report already had are marked as known and don't trip
  `--fail-on`.
- `--token-budget`: a soft limit per contract. Agents over it get one last turn to submit.
- `aptchecker audit` prints what the agents are doing when it runs in a terminal (`--no-progress` turns it off).

Fixes:

- Security: a contract could `import` any readable file (`import "../../../.ssh/id_rsa"`, or through a remapping)
  and its contents went into the prompt, so to the model provider. Imports now have to be `.sol` files inside the
  project. This affects 2.1.0; update if you audit code you don't trust.
- The prompt-injection scan skipped imported files.
- `--fail-on` exited with 0 when every agent had failed. It's 2 now.
- Without any Anthropic credentials you got a traceback instead of an error message.
- `aptchecker static` ignored imports and remappings.

The repo is English only now: comments in 13 benchmark contracts were translated (code and line numbers are the
same).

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
