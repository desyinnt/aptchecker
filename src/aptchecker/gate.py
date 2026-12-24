"""Turning a report into a pass/fail answer, for CI."""

from __future__ import annotations

from .models import AuditReport, RankedFinding

SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def blocking_findings(report: AuditReport, threshold: str) -> list[RankedFinding]:
    """Findings at `threshold` severity or above that are new and that the critic didn't reject.

    Without a critic review a finding counts as-is: better a false alarm in CI than a silent pass.
    """
    floor = SEVERITY_RANK[threshold]
    return [r for r in report.ranked
            if SEVERITY_RANK.get(r.finding.severity, 0) >= floor and not r.known
            and not (r.review and r.review.verdict == "rejected")]


def audit_failed(report: AuditReport) -> bool:
    """True if nothing actually looked at the contract: every auditor (or, in static-only mode, every
    analyzer) failed. An empty list of findings means nothing then, so CI shouldn't read it as a pass."""
    auditors = [t for t in report.traces if t.agent.startswith("auditor:")]
    if auditors:
        return all(t.error for t in auditors)
    # The built-in detectors run on anything, so they don't make up for a tool that was asked for and failed or
    # isn't installed.
    external = [run.ok for run in report.static_runs if run.tool != "builtin"]
    if external or set(report.config.get("static_tools", ())) - {"builtin"}:
        return not any(external)
    return not any(run.ok for run in report.static_runs)
