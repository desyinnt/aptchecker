"""Report output: markdown, json and sarif (sarif is what GitHub code scanning reads)."""

from __future__ import annotations

import json
from pathlib import Path

from . import __version__
from .models import AuditReport
from .taxonomy import CATEGORIES

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "informational": "note"}


def _md_escape(text: str) -> str:
    return (text or "").replace("|", "\\|").replace("\n", " ")


def to_markdown(report: AuditReport, limit: int | None = None) -> str:
    name = Path(report.contract).name
    ranked = report.ranked[:limit] if limit else report.ranked
    out = [f"# APTChecker audit: `{name}`", "",
           f"- Model: `{report.provider}:{report.model}`",
           f"- Candidates: {len(report.candidates)} (after de-duplication: {len(report.ranked)})",
           f"- Tokens: {report.usage.input_tokens:,} in / {report.usage.output_tokens:,} out "
           f"({report.usage.requests} requests), {report.duration_s:.0f}s"]
    reused = sum(t.cached for t in report.traces)
    if reused:
        out.append(f"- Reused from cache: {reused} of {len(report.traces)} agent runs")
    out.append("")
    for run in report.static_runs:
        status = f"{len(run.findings)} finding(s)" if run.ok else f"failed: {run.error}"
        out.append(f"- {run.tool} (solc {run.solc_version or '?'}): {status}")
    if report.errors:
        out += ["", "**Warnings**", *[f"- {e}" for e in report.errors]]
    out += ["", "## Ranked findings", "",
            "| # | Score | Verdict | Function | Vulnerability | Sources |", "|---|---|---|---|---|---|"]
    for r in ranked:
        verdict = r.review.verdict if r.review else "unreviewed"
        out.append(f"| {r.rank} | {r.score:.2f} | {verdict} | `{_md_escape(r.finding.function_name)}` | "
                   f"{_md_escape(r.finding.vulnerability)} | {', '.join(r.supporting_sources)} |")
    for r in ranked:
        f = r.finding
        out += ["", f"### {r.rank}. {f.vulnerability}", "",
                f"- Function: `{f.function_name}`" + (f" in `{f.file}`" if f.file else "")
                + (f" (lines {f.lines[0]}-{f.lines[-1]})" if f.lines else ""),
                f"- Category: {f.category}; claimed severity: {f.severity}"]
        if r.review:
            out.append(f"- Critic: correctness {r.review.correctness}/9, severity {r.review.severity}/9, "
                       f"profitability {r.review.profitability}/9 ({r.review.verdict})")
        out += ["", f"**Reason.** {f.reason}"]
        if f.exploit_scenario:
            out += ["", f"**Scenario.** {f.exploit_scenario}"]
        if f.recommendation:
            out += ["", f"**Fix.** {f.recommendation}"]
        if r.review and r.review.criticism:
            out += ["", f"**Critic.** {r.review.criticism}"]
    return "\n".join(out) + "\n"


def to_sarif(report: AuditReport) -> dict:
    rules = [{"id": c.id, "name": c.title, "shortDescription": {"text": c.title}} for c in CATEGORIES]
    uri = Path(report.contract).name
    results = []
    for r in report.ranked:
        f = r.finding
        result = {
            "ruleId": f.category,
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.vulnerability}: {f.reason}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file or uri},
                                                "region": {"startLine": f.lines[0] if f.lines else 1,
                                                           "endLine": f.lines[-1] if f.lines else 1}}}],
            "properties": {"rank": r.rank, "score": r.score, "sources": r.supporting_sources,
                           "verdict": r.review.verdict if r.review else None},
        }
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "APTChecker", "version": __version__, "rules": rules}},
                  "results": results}],
    }


def write_report(report: AuditReport, out_dir: str | Path, formats: tuple[str, ...] = ("json", "md")) -> list[Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = Path(report.contract).stem
    written = []
    if "json" in formats:
        p = out_dir / f"{stem}.json"
        p.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        written.append(p)
    if "md" in formats:
        p = out_dir / f"{stem}.md"
        p.write_text(to_markdown(report), encoding="utf-8")
        written.append(p)
    if "sarif" in formats:
        p = out_dir / f"{stem}.sarif"
        p.write_text(json.dumps(to_sarif(report), indent=2), encoding="utf-8")
        written.append(p)
    return written
