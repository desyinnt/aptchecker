"""Turning a report into a pass/fail answer, for CI."""

from __future__ import annotations

from .models import AuditReport, RankedFinding

SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def blocking_findings(report: AuditReport, threshold: str) -> list[RankedFinding]:
    """Findings at `threshold` severity or above that the critic didn't reject.

    Without a critic review a finding counts as-is: better a false alarm in CI than a silent pass.
    """
    floor = SEVERITY_RANK[threshold]
    return [r for r in report.ranked
            if SEVERITY_RANK.get(r.finding.severity, 0) >= floor and not (r.review and r.review.verdict == "rejected")]
