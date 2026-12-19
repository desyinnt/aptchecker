"""Matching ranked findings against ground-truth labels, and top-k metrics.

A finding *matches* a sample when
  1. its category set intersects the label's accepted categories, where the
     category set is the finding's own ``category`` field plus every category
     whose keywords occur in its title (``vulnerability``), falling back to the
     first sentence of its reasoning when the title matches nothing; and
  2. when the label names specific functions, the finding is located in one of
     them (by function name, or because its quoted code defines one of them).

The rule is deliberately simple so that every method (LLM agents, static
analyzers, the legacy pipeline) is judged by exactly the same yardstick.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, Sequence

from ..taxonomy import CATEGORY_IDS, classify_text
from ..tools.solidity import normalize_function_name
from .dataset import Sample


@dataclass
class FindingView:
    """The minimum the matcher needs; works for new reports and legacy JSON alike."""

    function_name: str
    vulnerability: str
    category: str = "other"
    reason: str = ""
    code: str = ""
    source: str = ""


def finding_categories(f: FindingView) -> set[str]:
    cats = {f.category} if f.category in CATEGORY_IDS and f.category != "other" else set()
    title_cats = classify_text(f.vulnerability)
    if not title_cats and not cats:
        first_sentence = re.split(r"(?<=[.!?])\s", (f.reason or "").strip(), maxsplit=1)[0]
        title_cats = classify_text(first_sentence)
    return cats | title_cats


def location_matches(f: FindingView, functions: Sequence[str]) -> bool:
    if not functions:
        return True
    wanted = {normalize_function_name(fn) for fn in functions}
    if normalize_function_name(f.function_name) in wanted:
        return True
    for fn in functions:
        if re.search(rf"\b(function|modifier)\s+{re.escape(fn)}\s*\(", f.code or ""):
            return True
    return False


def matches(f: FindingView, sample: Sample) -> bool:
    return bool(finding_categories(f) & sample.categories) and location_matches(f, sample.functions)


@dataclass
class SampleResult:
    sample_id: str
    source: str
    n_findings: int
    first_hit_rank: int | None  # 1-based rank of the first matching finding
    failed: bool = False

    def hit_at(self, k: int) -> bool:
        return self.first_hit_rank is not None and self.first_hit_rank <= k


def evaluate_ranking(sample: Sample, ranked: Iterable[FindingView], failed: bool = False) -> SampleResult:
    ranked = list(ranked)
    first = next((i for i, f in enumerate(ranked, 1) if matches(f, sample)), None)
    return SampleResult(sample.id, sample.source, len(ranked), first, failed)


@dataclass
class Summary:
    n: int
    hit_at: dict[int, float] = field(default_factory=dict)
    hits_at: dict[int, int] = field(default_factory=dict)
    any_hit: float = 0.0
    mrr: float = 0.0
    mean_findings: float = 0.0
    failed: int = 0


def summarize(results: Sequence[SampleResult], ks: Sequence[int] = (1, 3, 5)) -> Summary:
    n = len(results)
    if n == 0:
        return Summary(n=0)
    s = Summary(n=n)
    for k in ks:
        s.hits_at[k] = sum(r.hit_at(k) for r in results)
        s.hit_at[k] = s.hits_at[k] / n
    s.any_hit = sum(r.first_hit_rank is not None for r in results) / n
    s.mrr = sum(1.0 / r.first_hit_rank for r in results if r.first_hit_rank) / n
    s.mean_findings = sum(r.n_findings for r in results) / n
    s.failed = sum(r.failed for r in results)
    return s


def summarize_by_source(results: Sequence[SampleResult], ks: Sequence[int] = (1, 3, 5)) -> dict[str, Summary]:
    groups: dict[str, list[SampleResult]] = {"all": list(results)}
    for r in results:
        groups.setdefault(r.source, []).append(r)
    return {name: summarize(rs, ks) for name, rs in groups.items()}
