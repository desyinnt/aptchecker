"""Critic agent. Scores each candidate by id: correctness, severity, profitability."""

from __future__ import annotations

from typing import Any, Collection

from pydantic import ValidationError

from ..control import RunControl, WarmUp
from ..llm.base import GenerationConfig, LLMProvider, ToolSpec
from ..models import AgentTrace, CriticReview, Finding
from ..prompts import CRITIC_SYSTEM_PROMPT, critic_contract, critic_task
from ..tools.textscan import quoted, short_path, shown_names
from ..tools.workspace import ContractWorkspace
from .base import run_agent

_SCORE = {"type": "integer", "enum": list(range(10))}

SUBMIT_REVIEWS_SCHEMA = {
    "type": "object",
    "properties": {
        "reviews": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "finding_id": {"type": "string"},
                    "correctness": _SCORE,
                    "severity": _SCORE,
                    "profitability": _SCORE,
                    "verdict": {"type": "string", "enum": ["confirmed", "plausible", "rejected"]},
                    "criticism": {"type": "string"},
                },
                "required": ["finding_id", "correctness", "severity", "profitability", "verdict", "criticism"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["reviews"],
    "additionalProperties": False,
}


class ReviewsSubmission:
    # Reviews can arrive over several calls: keep the valid ones, ask again for the rest.
    def __init__(self, expected_ids: list[str]):
        self.spec = ToolSpec("submit_reviews", "Submit your scores. Every candidate id must be reviewed exactly once.",
                             SUBMIT_REVIEWS_SCHEMA)
        self._expected = list(expected_ids)
        self._reviews: dict[str, CriticReview] = {}

    def accept(self, arguments: dict[str, Any]) -> tuple[bool, str]:
        raw = arguments.get("reviews")
        if not isinstance(raw, list):
            return False, "`reviews` must be a list."
        unknown, errors = [], []
        for i, item in enumerate(raw):
            if not isinstance(item, dict):
                errors.append(f"item {i} is not an object")
                continue
            fid = str(item.get("finding_id", "")).strip().strip("[]")
            if fid not in self._expected:
                unknown.append(fid or f"item {i}")
                continue
            try:
                self._reviews[fid] = CriticReview(**{**item, "finding_id": fid})
            except ValidationError as exc:
                errors.append(f"{fid}: {exc.errors()[0].get('msg')}")
        missing = [fid for fid in self._expected if fid not in self._reviews]
        problems = []
        if unknown:
            problems.append(f"unknown ids {', '.join(unknown[:10])}")
        if errors:
            problems.append("; ".join(errors[:5]))
        if missing:
            problems.append(f"still missing reviews for {', '.join(missing)}")
            return False, (f"Recorded {len(self._reviews)} review(s); " + "; ".join(problems)
                           + ". Call submit_reviews again for the missing ids only.")
        return True, f"Accepted reviews for all {len(self._expected)} candidates."

    def result(self) -> list[CriticReview]:
        return [self._reviews[fid] for fid in self._expected if fid in self._reviews]

    def has_result(self) -> bool:
        return bool(self._reviews)


def format_candidates(findings: list[Finding], max_code_lines: int = 40, shown: Collection[str] = (),
                      names: dict[str, str] | None = None) -> str:
    """`shown`: files (as in Finding.file) the critic gets in full anyway, so their code isn't repeated here.
    `names`: ContractWorkspace.shown_names"""
    names = names or shown_names(f.file for f in findings)
    blocks = []
    for f in findings:
        lines = f"lines {f.lines[0]}-{f.lines[-1]}" if f.lines else "lines unknown"
        code = "" if f.file in shown else "\n".join(f.code.splitlines()[:max_code_lines])
        if code and len(f.code.splitlines()) > max_code_lines:
            code += "\n... (truncated; use get_function to read the rest)"
        where = quoted(f.function_name, 120) + (f" in `{names.get(f.file) or short_path(f.file)}`" if f.file else "")
        blocks.append(
            f"[{f.id}] function {where} ({lines}), reported by {f.source}\n"
            f"vulnerability: {f.vulnerability}\ncategory: {f.category}; claimed severity: {f.severity}\n"
            f"reason: {f.reason}\n" + (f"exploit scenario: {f.exploit_scenario}\n" if f.exploit_scenario else "")
            + (f"automatic code check (it only reads the text and can be wrong, so verify it): {f.claim.text}\n"
               if f.claim else "")
            + (f"code:\n```solidity\n{code}\n```" if code else ""))
    return "\n\n---\n\n".join(blocks)


def run_critic(provider: LLMProvider, ws: ContractWorkspace, findings: list[Finding], *, gen: GenerationConfig,
               max_turns: int, name: str = "critic", control: RunControl | None = None,
               warm_up: WarmUp | None = None) -> tuple[list[CriticReview], AgentTrace]:
    submission = ReviewsSubmission([f.id for f in findings])
    shown = [ws.canonical_file(name) for name in ws.shown_files()]
    trace = run_agent(provider, name=name, system=CRITIC_SYSTEM_PROMPT,
                      shared=critic_contract(ws.shown_name, ws.render_sources()),
                      task=critic_task(format_candidates(findings, shown=shown, names=ws.shown_names)),
                      tools=ws.tools(),
                      submission=submission, gen=gen, max_turns=max_turns, control=control, warm_up=warm_up,
                      sources=ws.fingerprint())
    return submission.result(), trace
