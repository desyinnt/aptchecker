"""Ranker: deterministic score fusion and de-duplication of reviewed findings."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..models import CriticReview, Finding, RankedFinding
from ..tools.solidity import normalize_function_name

_SEVERITY_POINTS = {"critical": 9, "high": 7, "medium": 5, "low": 3, "informational": 1}


@dataclass
class RankerConfig:
    """Score = w_c * correctness + w_s * severity + w_p * profitability (GPTLens weights by default)."""

    w_correctness: float = 0.5
    w_severity: float = 0.25
    w_profitability: float = 0.25
    dedupe: bool = True
    drop_rejected: bool = False
    min_score: float = 0.0


def score(review: CriticReview | None, finding: Finding, cfg: RankerConfig) -> float:
    if review is None:
        # Without a critic, fall back to the claimed severity on the same 0-9 scale.
        return float(_SEVERITY_POINTS.get(finding.severity, 3))
    return round(cfg.w_correctness * review.correctness + cfg.w_severity * review.severity
                 + cfg.w_profitability * review.profitability, 4)


def _dedupe_key(f: Finding) -> tuple[str, str]:
    func = normalize_function_name(f.function_name)
    if f.category != "other":
        return func, f.category
    words = re.findall(r"[a-z]+", f.vulnerability.lower())
    return func, " ".join(sorted(set(words))[:4])


def rank(findings: list[Finding], reviews: list[CriticReview], cfg: RankerConfig | None = None) -> list[RankedFinding]:
    cfg = cfg or RankerConfig()
    by_id = {r.finding_id: r for r in reviews}
    order = {f.id: i for i, f in enumerate(findings)}
    scored = []
    for f in findings:
        review = by_id.get(f.id)
        if cfg.drop_rejected and review is not None and review.verdict == "rejected":
            continue
        s = score(review, f, cfg)
        if s < cfg.min_score:
            continue
        scored.append((s, f, review))
    # Highest score first; ties prefer critic-reviewed, then auditor findings, then original order.
    scored.sort(key=lambda t: (-t[0], t[2] is None, t[1].source.startswith(("slither", "mythril")), order[t[1].id]))

    groups: dict[tuple[str, str], RankedFinding] = {}
    ranked: list[RankedFinding] = []
    for s, f, review in scored:
        key = _dedupe_key(f) if cfg.dedupe else (f.id, "")
        if key in groups:
            head = groups[key]
            head.merged_ids.append(f.id)
            if f.source not in head.supporting_sources:
                head.supporting_sources.append(f.source)
            continue
        item = RankedFinding(rank=len(ranked) + 1, score=s, finding=f, review=review,
                             supporting_sources=[f.source], merged_ids=[f.id])
        groups[key] = item
        ranked.append(item)
    return ranked
