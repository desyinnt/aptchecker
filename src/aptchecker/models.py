"""Pydantic models used across the package."""

from __future__ import annotations

import re
from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator

from .taxonomy import CATEGORY_IDS

Severity = Literal["critical", "high", "medium", "low", "informational"]
Confidence = Literal["", "high", "medium", "low"]
Verdict = Literal["confirmed", "plausible", "rejected"]
STATIC_SOURCES = ("builtin", "slither", "mythril")


class ClaimCheck(BaseModel):
    # what the parsed code says about a finding (agents/claims.py)
    result: Literal["supported", "unknown"] = "unknown"
    note: str = ""

    @property
    def text(self) -> str:
        return f"supported, {self.note}" if self.result == "supported" else self.note


class Finding(BaseModel):
    # a possible bug, from an auditor or from a static tool
    id: str = ""
    function_name: str
    file: str = ""  # imported file the finding is in; empty means the audited file itself
    vulnerability: str = Field(description="Short title of the vulnerability")
    category: str = "other"
    severity: Severity = "medium"
    confidence: Confidence = ""  # how sure the static tool is; empty for auditors and in older reports
    lines: list[int] = Field(default_factory=list)
    code: str = ""
    reason: str = ""
    exploit_scenario: str = ""
    recommendation: str = ""
    source: str = "llm"
    evidence: list[str] = Field(default_factory=list)
    claim: Optional[ClaimCheck] = None  # empty if the check had nothing to say

    @property
    def is_static(self) -> bool:
        """Reported by one of the static tools rather than by an auditor."""
        return self.source.startswith(STATIC_SOURCES)

    @property
    def line_blocks(self) -> list[tuple[int, int]]:
        """(first, last) of each run of consecutive lines."""
        blocks: list[tuple[int, int]] = []
        for n in self.lines:
            if blocks and n == blocks[-1][1] + 1:
                blocks[-1] = (blocks[-1][0], n)
            else:
                blocks.append((n, n))
        return blocks

    @property
    def line_text(self) -> str:
        """'5, 12-14', or '' without lines."""
        return ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in self.line_blocks)

    @field_validator("category", mode="before")
    @classmethod
    def _normalize_category(cls, value: object) -> str:
        text = str(value or "other").strip().lower().replace("-", "_").replace(" ", "_")
        return text if text in CATEGORY_IDS else "other"

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, value: object) -> str:
        text = str(value or "medium").strip().lower()
        aliases = {"info": "informational", "information": "informational", "warning": "low",
                   "optimization": "informational", "crit": "critical"}
        text = aliases.get(text, text)
        return text if text in {"critical", "high", "medium", "low", "informational"} else "medium"

    @field_validator("confidence", mode="before")
    @classmethod
    def _normalize_confidence(cls, value: object) -> str:
        text = str(value or "").strip().lower()
        return text if text in ("high", "medium", "low") else ""

    @field_validator("lines", mode="before")
    @classmethod
    def _normalize_lines(cls, value: object) -> list[int]:
        if value is None:
            return []
        if isinstance(value, (int, str)):
            value = [value]
        out: list[int] = []
        for item in value:  # type: ignore[union-attr]
            try:
                out.append(int(item))
            except (TypeError, ValueError):
                continue
        return sorted(set(out))


_SEVERITY_POINTS = {"critical": 9, "high": 7, "medium": 5, "low": 3, "informational": 1}
# Roughly "sure", "probably" and "a coin flip". With these a doubtful High ranks below a certain Medium.
_CONFIDENCE_FACTOR = {"high": 1.0, "medium": 0.75, "low": 0.5, "": 1.0}


def claimed_score(f: Finding) -> float:
    """Severity as claimed, on the critic's 0-9 scale, discounted by the tool's own confidence."""
    confidence = f.confidence
    if not confidence:  # results stored before the field existed have it in the title: "(High impact, Low confidence)"
        m = re.search(r"\((?:\w+) impact, (high|medium|low) confidence\)", f.vulnerability, re.IGNORECASE)
        confidence = m.group(1).lower() if m else ""
    return _SEVERITY_POINTS[f.severity] * _CONFIDENCE_FACTOR[confidence]


def sort_static(findings: list[Finding]) -> list[Finding]:
    """Order for the output of a static tool: highest claimed score first, then by line."""
    return sorted(findings, key=lambda f: (-claimed_score(f), f.lines[:1] or [0]))


class CriticReview(BaseModel):
    # scores are 0-9, same scale as GPTLens
    finding_id: str
    correctness: int = Field(ge=0, le=9)
    severity: int = Field(ge=0, le=9)
    profitability: int = Field(ge=0, le=9)
    verdict: Verdict = "plausible"
    criticism: str = ""

    @field_validator("correctness", "severity", "profitability", mode="before")
    @classmethod
    def _clamp(cls, value: object) -> int:
        try:
            number = int(round(float(value)))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return 0
        return max(0, min(9, number))


class RankedFinding(BaseModel):
    rank: int
    score: float
    finding: Finding
    review: Optional[CriticReview] = None
    supporting_sources: list[str] = Field(default_factory=list)
    merged_ids: list[str] = Field(default_factory=list)
    known: bool = False  # already in the --baseline report


class TokenUsage(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_input_tokens: int = 0
    cache_creation_input_tokens: int = 0
    requests: int = 0

    def add(self, other: "TokenUsage") -> None:
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_read_input_tokens += other.cache_read_input_tokens
        self.cache_creation_input_tokens += other.cache_creation_input_tokens
        self.requests += other.requests


class AgentTrace(BaseModel):
    agent: str
    turns: int = 0
    tool_calls: list[str] = Field(default_factory=list)
    code_read: list[dict] = Field(default_factory=list)  # arguments of its get_function and read_lines calls
    error: Optional[str] = None
    usage: TokenUsage = Field(default_factory=TokenUsage)
    duration_s: float = 0.0
    cached: bool = False  # reused from --cache-dir instead of calling the model


class StaticRun(BaseModel):
    tool: str
    ok: bool
    error: Optional[str] = None
    solc_version: Optional[str] = None
    findings: list[Finding] = Field(default_factory=list)
    duration_s: float = 0.0
    cached: bool = False  # reused from an earlier run, see tools/static_cache.py

    @property
    def label(self) -> str:
        return self.tool if self.tool == "builtin" else f"{self.tool} (solc {self.solc_version or '?'})"


class AuditReport(BaseModel):
    contract: str
    provider: str
    model: str
    config: dict = Field(default_factory=dict)
    static_runs: list[StaticRun] = Field(default_factory=list)
    candidates: list[Finding] = Field(default_factory=list)
    reviews: list[CriticReview] = Field(default_factory=list)
    ranked: list[RankedFinding] = Field(default_factory=list)
    traces: list[AgentTrace] = Field(default_factory=list)
    usage: TokenUsage = Field(default_factory=TokenUsage)
    duration_s: float = 0.0
    errors: list[str] = Field(default_factory=list)
