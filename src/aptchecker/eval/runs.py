"""Scoring whole bench runs, and putting several of them side by side."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from ..models import AuditReport
from .dataset import Sample
from .metrics import FindingView, SampleResult, Summary, evaluate_ranking, summarize_by_source

SUBSET_ORDER = ("all", "swc", "cve", "solidifi")


@dataclass
class RunScore:
    name: str
    results: list[SampleResult]
    summaries: dict[str, Summary]
    tokens: int = 0
    missing: list[str] = field(default_factory=list)  # samples without a report in the run folder


def score_run(run_dir: str | Path, samples: Sequence[Sample], *, unranked: bool = False,
              ks: Sequence[int] = (1, 3, 5), name: str | None = None) -> RunScore:
    run_dir = Path(run_dir)
    results, missing, tokens = [], [], 0
    for sample in samples:
        path = run_dir / f"{sample.id}.json"
        if not path.exists():
            missing.append(sample.id)
            continue
        report = AuditReport.model_validate_json(path.read_text())
        tokens += report.usage.input_tokens + report.usage.output_tokens
        if unranked:  # auditor findings in submission order, before critic and ranker
            findings = [f for f in report.candidates if not f.source.startswith(("slither", "mythril"))]
        else:
            findings = [r.finding for r in report.ranked]
        views = [FindingView(f.function_name, f.vulnerability, f.category, f.reason, f.code, f.source)
                 for f in findings]
        failed = bool(report.errors) and not report.ranked
        results.append(evaluate_ranking(sample, views, failed=failed))
    return RunScore(name=name or run_dir.name, results=results, summaries=summarize_by_source(results, ks),
                    tokens=tokens, missing=missing)


def _pct(x: float) -> str:
    return f"{100 * x:.1f}"


def comparison_table(scores: Sequence[RunScore], ks: Sequence[int] = (1, 3, 5), *, subset: str = "all",
                     fmt: str = "md") -> str:
    """One row per run. The best value in each metric column is bold (fewest findings counts as best)."""
    header = ["Run", "n", *[f"hit@{k}" for k in ks], "any", "MRR", "findings", "tokens"]
    rows, raw = [], []
    for score in scores:
        s = score.summaries.get(subset, Summary(n=0))
        values = [*[s.hit_at.get(k, 0.0) for k in ks], s.any_hit, s.mrr, s.mean_findings]
        raw.append(values)
        rows.append([score.name, str(s.n), *[_pct(v) for v in values[:-2]], f"{values[-2]:.3f}",
                     f"{values[-1]:.1f}", f"{score.tokens:,}"])
    if len(scores) > 1:
        for col in range(len(raw[0])):
            column = [r[col] for r in raw]
            best = min(column) if col == len(raw[0]) - 1 else max(column)
            for r, row in zip(raw, rows, strict=True):
                if r[col] == best:
                    cell = row[2 + col]
                    row[2 + col] = f"**{cell}**" if fmt == "md" else f"\\textbf{{{cell}}}"
    if fmt == "latex":
        lines = [f"% {' & '.join(header)}  (subset: {subset}; hit@k and any in %)"]
        lines += [" & ".join(c.replace("_", "\\_").replace(",", "{,}") for c in row) + " \\\\" for row in rows]
        return "\n".join(lines) + "\n"
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join(lines) + "\n"


def subsets_present(scores: Sequence[RunScore]) -> list[str]:
    seen = {name for score in scores for name in score.summaries}
    return [name for name in SUBSET_ORDER if name in seen] + sorted(seen - set(SUBSET_ORDER))
