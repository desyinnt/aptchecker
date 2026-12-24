"use strict";

// Every text on the page, so wording can be changed in one place.
const TEXTS = {
  newAudit: "New audit", openReport: "Open a report…", history: "Audits", noHistory: "Nothing here yet.",
  addFiles: "Add files", addFolder: "Add a folder", example: "Load an example", newFile: "Empty file",
  dropHint: "Drop .sol files anywhere on this page, or paste code below.",
  fileName: "File name", audited: "audited", auditThis: "Audit this file", remove: "Remove {name}",
  how: "How to audit", modeStatic: "Static analysis", modeAgents: "LLM agents",
  modeStaticHint: "Runs the analyzers below on this machine. Free, takes seconds.",
  modeAgentsHint: "Auditor agents read the code, a critic checks what they found. Sends the source to the model provider and uses your API credits.",
  analyzers: "Analyzers", builtin: "Built-in checks", notInstalled: "not installed", provider: "Provider", model: "Model",
  modelNeeded: "required for this provider", auditors: "Auditors", critic: "Let a critic review the findings",
  secondLook: "Second look at skipped functions",
  secondLookHint: "Costs an extra run, benefit not measured yet.",
  effort: "Effort", budget: "Token budget", budgetHint: "Soft limit. Agents over it get one last turn to submit. Empty means no limit.",
  keyMissing: "{env} isn't set where the server was started.",
  keyMissingClaude: "ANTHROPIC_API_KEY isn't set. That's fine if you signed in with “ant auth login”.",
  start: "Start audit", starting: "Starting…", needFile: "Add a .sol file first.",
  noTools: "Neither Slither nor Mythril is installed, so only the built-in checks will run. For more: pip install slither-analyzer solc-select",
  queued: "Queued", running: "Running", done: "Done", failed: "Failed", cancelled: "Stopped", interrupted: "Interrupted",
  stop: "Stop", stopping: "Stopping after the current step…", del: "Delete", delConfirm: "Delete this audit and its saved source files?",
  download: "Download", waiting: "waiting", working: "working", calls: "{n} tool calls", tokens: "{n} tokens",
  fromCache: "from cache", foundN: "{n} found", activity: "Activity",
  failedText: "The audit didn't finish, so an empty list here doesn't mean the contract is fine.",
  interruptedText: "The server was stopped while this audit was running.",
  cancelledText: "This audit was stopped early. The findings below are only what had been submitted by then.",
  warnings: "Warnings", findings: "Findings", noFindings: "No findings.", noMatch: "Nothing matches these filters.",
  noFindingsHint: "That's not a guarantee. Static analyzers miss logic bugs, and models miss things too.",
  hideRejected: "Hide rejected", hideKnown: "Hide known", lines: "lines {a}–{b}", line: "line {a}",
  confirmed: "confirmed", plausible: "plausible", rejected: "rejected", unreviewed: "not reviewed", known: "known",
  critical: "Critical", high: "High", medium: "Medium", low: "Low", informational: "Info",
  reason: "Why", scenario: "How it could be abused", fix: "Fix", criticSays: "Critic", scores: "correct {c}/9, severe {s}/9, profitable {p}/9",
  codeCheck: "Code check", supported: "Supported",
  sources: "Reported by", howItRan: "How it ran", agent: "Agent", turns: "Turns", toolUse: "Tool calls", tokenCol: "Tokens", time: "Time",
  noSource: "The source isn't part of a report file. This is the code quoted in the finding.", noCode: "This finding quotes no code.",
  badReport: "That isn't an aptchecker JSON report.", offline: "Can't reach the server. Is “aptchecker serve” still running?",
  showLine: "Show finding on line {n}", local: "Runs on this machine only",
  skipped: "{n} other file(s) skipped (only .sol, remappings.txt and foundry.toml are used).", tooMuch: "Too many files at once ({n}). Add just the contracts and what they import.",
};

function t(key, values = {}) {
  return (TEXTS[key] ?? key).replace(/\{(\w+)\}/g, (_, name) => values[name] ?? "");
}
