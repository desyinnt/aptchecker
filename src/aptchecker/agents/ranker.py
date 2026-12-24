"""Ranker: critic scores -> sorted, de-duplicated list. No LLM involved."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Callable, Hashable, Iterable

from ..models import CriticReview, Finding, RankedFinding, claimed_score
from ..tools.solidity import normalize_function_name


@dataclass
class RankerConfig:
    # score = w_c*correctness + w_s*severity + w_p*profitability, weights from GPTLens
    w_correctness: float = 0.5
    w_severity: float = 0.25
    w_profitability: float = 0.25
    dedupe: bool = True
    drop_rejected: bool = False
    min_score: float = 0.0


def score(review: CriticReview | None, finding: Finding, cfg: RankerConfig) -> float:
    if review is None:
        # no critic review: go by the claimed severity, and by how sure a static tool was
        return claimed_score(finding)
    return round(cfg.w_correctness * review.correctness + cfg.w_severity * review.severity
                 + cfg.w_profitability * review.profitability, 4)


def needs_review(f: Finding) -> bool:
    """Every review costs tokens, which is too much for the minor findings of the built-in detectors: they are listed
    unreviewed."""
    return f.source != "builtin" or f.severity not in ("low", "informational")


def finding_key(f: Finding) -> tuple[str, str, str]:
    """Two findings with the same key are the same issue."""
    func = normalize_function_name(f.function_name)
    if f.category != "other":
        return f.file, func, f.category
    words = re.findall(r"[a-z]+", f.vulnerability.lower())
    return f.file, func, " ".join(sorted(set(words))[:4])


def _fitting(homes: Iterable[Hashable | None], place: Hashable | None) -> list[Hashable | None]:
    """The ones that can be the same as `place`, best first. None is a contract we don't know, it can be any."""
    homes = list(homes)
    return [h for h in homes if h == place] or [h for h in homes if h is None or place is None]


def rank(findings: list[Finding], reviews: list[CriticReview], cfg: RankerConfig | None = None,
         home: Callable[[Finding], Hashable | None] = lambda f: None) -> list[RankedFinding]:
    """`home` says which contract a finding is about (tools/locate.py), None if that's unknown. Safe.withdraw and
    Bank.withdraw in one file have the same key, but are two issues."""
    cfg = cfg or RankerConfig()
    by_id = {r.finding_id: r for r in reviews}
    order = {f.id: i for i, f in enumerate(findings)}
    # Once there are reviews, what wasn't meant to get one must not take the place of the same issue with a review,
    # even if that was rejected. So these are merged last.
    minor = {f.id for f in findings if by_id and f.id not in by_id and not needs_review(f)}
    dropped: dict[tuple[str, ...], list[Hashable | None]] = defaultdict(list)  # key -> homes
    scored = []
    for f in findings:
        review = by_id.get(f.id)
        s = score(review, f, cfg)
        if s < cfg.min_score or cfg.drop_rejected and review is not None and review.verdict == "rejected":
            if review is not None:
                dropped[finding_key(f)].append(home(f))
            continue
        scored.append((s, f, review))
    # best first; on ties prefer reviewed > auditor > earlier
    scored.sort(key=lambda t: (t[1].id in minor, -t[0], t[2] is None, t[1].is_static, order[t[1].id]))

    groups: dict[tuple[str, ...], dict[Hashable | None, RankedFinding]] = defaultdict(dict)  # key -> home -> the best
    ranked: list[RankedFinding] = []
    for s, f, review in scored:
        key, place = (finding_key(f), home(f)) if cfg.dedupe else ((f.id, ""), None)
        same = groups[key]
        if fitting := _fitting(same, place):
            head = same[fitting[0]]
            if fitting[0] is None:
                same[place] = same.pop(None)  # now we know
            head.merged_ids.append(f.id)
            if f.source not in head.supporting_sources:
                head.supporting_sources.append(f.source)
            continue
        if cfg.dedupe and f.id in minor and _fitting(dropped[key], place):
            continue
        item = RankedFinding(rank=0, score=s, finding=f, review=review,
                             supporting_sources=[f.source], merged_ids=[f.id])
        same[place] = item
        ranked.append(item)
    ranked.sort(key=lambda r: -r.score)
    for i, item in enumerate(ranked, 1):
        item.rank = i
    return ranked
