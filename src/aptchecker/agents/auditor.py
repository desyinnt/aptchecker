"""Auditor agent. Reads the contract, maybe runs slither/mythril, submits findings."""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from ..control import RunControl, WarmUp
from ..llm.base import GenerationConfig, LLMProvider, ToolSpec
from ..models import AgentTrace, Finding
from ..prompts import Lens, auditor_role, auditor_system_prompt, auditor_task
from ..taxonomy import CATEGORIES
from ..tools.locate import WHOLE_CONTRACT, attach_source, known_names
from ..tools.workspace import ContractWorkspace
from .base import run_agent

SEVERITIES = ["critical", "high", "medium", "low", "informational"]

SUBMIT_FINDINGS_SCHEMA = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "function_name": {"type": "string",
                                      "description": "Affected function or modifier, plain name. If it isn't about "
                                                     "one function: the name of the state variable, or "
                                                     f"{WHOLE_CONTRACT} for the contract as a whole"},
                    "file": {"type": "string",
                             "description": "Imported file the function is in, as shown in the listing; "
                                            "empty string for the audited file"},
                    "vulnerability": {"type": "string", "description": "Short title of the vulnerability"},
                    "category": {"type": "string", "enum": [c.id for c in CATEGORIES]},
                    "severity": {"type": "string", "enum": SEVERITIES},
                    "lines": {"type": "array", "items": {"type": "integer"}},
                    "reason": {"type": "string", "description": "Why this is a vulnerability"},
                    "exploit_scenario": {"type": "string", "description": "How it could be abused"},
                    "recommendation": {"type": "string", "description": "How to fix it"},
                },
                "required": ["function_name", "file", "vulnerability", "category", "severity", "lines", "reason",
                             "exploit_scenario", "recommendation"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["findings"],
    "additionalProperties": False,
}


class FindingsSubmission:
    # With a workspace, findings get their code from it. Those with a name it doesn't know are sent back, but only
    # once: the function may come from an import we don't have.
    def __init__(self, source: str, top_k: int, ws: ContractWorkspace | None = None):
        self.spec = ToolSpec("submit_findings", "Submit your final list of findings (most severe first). "
                             "Call exactly once when you are done.", SUBMIT_FINDINGS_SCHEMA)
        self._source = source
        self._top_k = top_k
        self._ws = ws
        self._asked: list[int] | None = None  # positions of the findings that were sent back
        self._findings: list[Finding] | None = None

    def accept(self, arguments: dict[str, Any]) -> tuple[bool, str]:
        raw = arguments.get("findings")
        if not isinstance(raw, list):
            return False, "`findings` must be a list (it may be empty)."
        parsed, errors = [], []
        for i, item in enumerate(raw):
            if not isinstance(item, dict):
                errors.append(f"item {i} is not an object")
                continue
            try:
                parsed.append(Finding(**{**item, "source": self._source,
                                         "evidence": [self._source]}))
            except ValidationError as exc:
                errors.append(f"item {i}: {exc.errors()[0].get('msg')} at {exc.errors()[0].get('loc')}")
        if errors:
            return False, "Submission rejected: " + "; ".join(errors[:5]) + ". Fix these and submit again."
        self._findings = self._with_answers(parsed)[: self._top_k]
        problems = {}
        if self._ws is not None:
            found = ((i, attach_source(f, self._ws)) for i, f in enumerate(self._findings))
            problems = {i: problem for i, problem in found if problem}
        if problems and self._asked is None:
            self._asked = list(problems)
            return False, (
                f"{len(self._findings) - len(problems)} finding(s) recorded, but these don't match the source: "
                + "; ".join(f"finding {i + 1}: {problem}" for i, problem in problems.items())
                + f". Known functions and modifiers: {known_names(self._ws)}. Call submit_findings again with only "
                f"these findings and the right names; a state variable or {WHOLE_CONTRACT} is fine too. Send a finding "
                "again unchanged if its code is in a file that isn't available here.")
        return True, f"Accepted {len(self._findings)} finding(s)."

    def _with_answers(self, parsed: list[Finding]) -> list[Finding]:
        """Put corrected findings where the ones we asked about were. A longer list replaces everything."""
        if not self._asked or len(parsed) > len(self._asked):
            return parsed
        answers = iter(parsed)
        merged = [next(answers, None) if i in self._asked else f for i, f in enumerate(self._findings or [])]
        return [f for f in merged if f is not None]

    @property
    def settled(self) -> bool:
        # nothing is lost if the model never answers our question: it's about names, the findings are here
        return self._findings is not None

    def result(self) -> list[Finding]:
        return list(self._findings or [])

    def has_result(self) -> bool:
        return self._findings is not None


def run_auditor(provider: LLMProvider, ws: ContractWorkspace, lens: Lens, *, top_k: int, static_tools: list[str],
                static_mode: str, gen: GenerationConfig, max_turns: int,
                notes: list[str] | None = None, control: RunControl | None = None,
                warm_up: WarmUp | None = None) -> tuple[list[Finding], AgentTrace]:
    agent_tools = list(static_tools) if static_mode == "agent" else []
    summaries = None
    if static_mode == "prompt" and static_tools:
        from ..tools.static import summarize_for_agent

        summaries = [summarize_for_agent(ws.static(t)) for t in static_tools]
    system = auditor_system_prompt(top_k, list(static_tools), static_mode)
    shared = auditor_task(ws.name, ws.source.pragma, ws.render_sources(), len(ws.source.lines), summaries,
                          imported=ws.imported_files, notes=notes)
    submission = FindingsSubmission(source=f"auditor:{lens.id}", top_k=top_k, ws=ws)
    trace = run_agent(provider, name=f"auditor:{lens.id}", system=system, shared=shared, task=auditor_role(lens),
                      tools=ws.tools(agent_tools), submission=submission, gen=gen, max_turns=max_turns,
                      control=control, warm_up=warm_up, sources=ws.fingerprint())
    return submission.result(), trace
