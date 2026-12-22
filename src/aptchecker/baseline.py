"""Comparing an audit with an earlier one, so CI only complains about what's new."""

from __future__ import annotations

from pathlib import Path

from .agents.ranker import finding_key
from .models import AuditReport

Baseline = dict[str, set[tuple[str, str, str]]]  # contract file name -> keys of the findings it had


def load_baseline(path: str | Path) -> Baseline:
    """Read one JSON report, or every JSON report in a folder."""
    path = Path(path)
    files = sorted(path.glob("*.json")) if path.is_dir() else [path]
    out: Baseline = {}
    for file in files:
        try:
            report = AuditReport.model_validate_json(file.read_text(encoding="utf-8"))
        except ValueError as exc:
            if path.is_dir():
                continue  # config.json, metrics.json and friends
            raise ValueError(f"{file} is not an aptchecker JSON report") from exc
        keys = out.setdefault(Path(report.contract).name, set())
        # a finding the critic rejected back then isn't "known": if it's confirmed now, that's news
        keys |= {finding_key(r.finding) for r in report.ranked if not (r.review and r.review.verdict == "rejected")}
    if not out:
        raise ValueError(f"no aptchecker JSON reports in {path}")
    return out


def mark_known(report: AuditReport, baseline: Baseline) -> int:
    """Set `known` on findings the baseline already has (same file, function and category)."""
    known = baseline.get(Path(report.contract).name, set())
    for r in report.ranked:
        r.known = finding_key(r.finding) in known
    return sum(r.known for r in report.ranked)
