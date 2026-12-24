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
from ..tools.solidity import normalize_function_name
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
                                      "description": "Affected function or modifier, plain name, or "
                                                     "Contract.function when several contracts define that name. If "
                                                     "it isn't about one function: the name of the state variable, "
                                                     f"or {WHOLE_CONTRACT} for the contract as a whole"},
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


def _likeness(new: Finding, old: Finding, questioned: bool) -> int:
    """How surely `new` is `old` sent again, 0 for no. A name we questioned may have changed."""
    title = new.vulnerability.lower().split() == old.vulnerability.lower().split()
    function = normalize_function_name(new.function_name) == normalize_function_name(old.function_name)
    category = new.category == old.category
    if not (title or category) or not (function or questioned):
        return 0
    return 8 * title + 4 * function + 2 * category + bool(set(new.lines) & set(old.lines))


def _match_answers(answers: list[Finding], old: list[Finding], asked: list[int]) -> dict[int, int]:
    """Position in `old` -> position in `answers`, best matches first."""
    pairs = sorted((-_likeness(new, f, i in asked), n, i) for i, f in enumerate(old) for n, new in enumerate(answers))
    match: dict[int, int] = {}
    for score, n, i in pairs:
        if score and i not in match and n not in match.values():
            match[i] = n
    if len(answers) == len(asked) and set(match) <= set(asked):
        # exactly as many as we asked for, so the others are answers too, with another title and category
        rest = [n for n in range(len(answers)) if n not in match.values()]
        match.update(zip([i for i in asked if i not in match], rest, strict=True))
    return match


class FindingsSubmission:
    # With a workspace, findings get their code from it. Those with a name that doesn't lead to one place are sent
    # back, but only once: the function may come from an import we don't have.
    def __init__(self, source: str, top_k: int, ws: ContractWorkspace | None = None):
        self.spec = ToolSpec("submit_findings", "Submit your final list of findings (most severe first). "
                             "Call exactly once when you are done.", SUBMIT_FINDINGS_SCHEMA)
        self._source = source
        self._top_k = top_k
        self._ws = ws
        self._asked: list[int] | None = None  # positions of the findings sent back and not answered yet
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
                f"{len(self._findings) - len(problems)} finding(s) recorded, but it's unclear where these are: "
                + "; ".join(f"finding {i + 1}: {problem}" for i, problem in problems.items())
                + f". Known functions and modifiers: {known_names(self._ws)}. Call submit_findings again with only "
                "these findings, the same titles and the right names: Contract.function if several contracts have it, "
                f"with the lines if it is overloaded; a state variable or {WHOLE_CONTRACT} is fine too. Send a finding "
                "again unchanged if its code is in a file that isn't available here.")
        return True, f"Accepted {len(self._findings)} finding(s)."

    def _with_answers(self, parsed: list[Finding]) -> list[Finding]:
        """Put answers in place of the findings we asked about. Unanswered ones stay, unless the list is empty."""
        if self._asked is None or self._findings is None:
            return parsed
        old, asked = self._findings, self._asked
        recorded = [i for i in range(len(old)) if i not in asked]
        if not parsed:
            self._asked = []
            return [old[i] for i in recorded]
        match = _match_answers(parsed, old, asked)
        self._asked = [i for i in asked if i not in match]
        if len(parsed) > len(asked) and len(parsed) >= len(old) and all(i in match for i in recorded):
            self._asked = []
            return parsed  # the whole list once more, not only the answers
        return ([parsed[match[i]] if i in match else f for i, f in enumerate(old)]
                + [new for n, new in enumerate(parsed) if n not in match.values()])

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
    shared = auditor_task(ws.shown_name, ws.source.pragma, ws.render_sources(), len(ws.source.lines), summaries,
                          imported=[ws.shown_names[name] for name in ws.imported_files], notes=notes)
    submission = FindingsSubmission(source=f"auditor:{lens.id}", top_k=top_k, ws=ws)
    trace = run_agent(provider, name=f"auditor:{lens.id}", system=system, shared=shared, task=auditor_role(lens),
                      tools=ws.tools(agent_tools), submission=submission, gen=gen, max_turns=max_turns,
                      control=control, warm_up=warm_up, sources=ws.fingerprint())
    return submission.result(), trace
