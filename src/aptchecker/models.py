"""Pydantic models used across the package."""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator

from .taxonomy import CATEGORY_IDS

Severity = Literal["critical", "high", "medium", "low", "informational"]
Verdict = Literal["confirmed", "plausible", "rejected"]


class Finding(BaseModel):
    # a possible bug, from an auditor or from slither/mythril
    id: str = ""
    function_name: str
    file: str = ""  # imported file the finding is in; empty means the audited file itself
    vulnerability: str = Field(description="Short title of the vulnerability")
    category: str = "other"
    severity: Severity = "medium"
    lines: list[int] = Field(default_factory=list)
    code: str = ""
    reason: str = ""
    exploit_scenario: str = ""
    recommendation: str = ""
    source: str = "llm"
    evidence: list[str] = Field(default_factory=list)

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
