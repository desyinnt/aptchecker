# Changelog

## 2.5.0

- New `function_facts` tool for the agents: where a function, or a helper or modifier it uses, looks at `msg.sender`,
  writes state, calls other contracts or moves value, and which calls come before which writes.
- Most findings get a note on what the code says about them, for example the condition on the caller that was found, with
  its line. The critic sees it too. It comes from reading the text, can be wrong, and never changes a score.
- `--second-look` (off by default): one more auditor for risky functions that no finding mentions and no auditor opened.
- The same kind of bug in two contracts of a file is no longer merged into one finding if the functions share a name.
- Broken or very long source files can't stall the parser any more.
- A tool call whose arguments aren't a JSON object is sent back to the model. It used to end the audit.
- Imports left out because of the file limit are listed as unavailable.

## 2.4.0

- Built-in detectors that need no compiler: integer overflow before 0.8, misnamed constructors, functions that let
  anyone take ownership or withdraw, weak randomness, unchecked calls and more. They run by default next to Slither;
  `--static slither` turns them off. If you use `--fail-on` in CI, expect new findings, or accept the current ones with
  `--baseline`.
- Static findings keep the tool's confidence. Without a critic, a doubtful High now ranks below a certain Medium.
- Low and informational findings of the built-in detectors aren't sent to the critic, to save tokens. They're listed
  unreviewed.
- Reports list the lines of a finding one by one if there are gaps (`5, 12` instead of `5-12`).
- `scripts/static_baseline.py` compares the tools and the merged list, per subset and per check.

## 2.3.0

- Cheaper parallel auditors: they now send the same tools, system prompt and contract, and only their role differs,
  so Claude's prompt cache covers the contract for all but the first one. One auditor starts first and the others
  follow as soon as its reply begins. Critic batches of a large audit work the same way.
- Auditors name the function and lines instead of copying the code; the report takes it from the source. A function
  or file that doesn't exist, or a name that several contracts define, is sent back to the auditor once.
- Slither and Mythril results for unchanged files are reused, from `~/.cache/aptchecker` or `--cache-dir`.
  `--no-static-cache` runs them again. As a library this is off unless you set `static_cache` or `cache_dir`.
  Nothing is reused if Slither has a config file, a triage file or plugins.
- The injection scan flags comments that give the reader a role ("your role is to...") or ask for an empty list.
- The default model is `claude-opus-5-6`. It needs 30-day data retention; organisations with zero data retention can
  use `--model claude-opus-5-5`.
- Web UI: an audit could show as interrupted after a restart although it had finished.

Existing `--cache-dir` folders stay valid, but the prompts changed, so agent runs in them won't be reused.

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
