"""Report output: markdown, json, html and sarif (sarif is what GitHub code scanning reads)."""

from __future__ import annotations

import html
import json
from pathlib import Path

from . import __version__
from .models import AuditReport, Finding
from .taxonomy import CATEGORIES

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "informational": "note"}


def _md_escape(text: str) -> str:
    return (text or "").replace("|", "\\|").replace("\n", " ")


def _lines(f: Finding) -> str:
    return f"line{'s' if len(f.lines) > 1 else ''} {f.line_text}"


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
        out.append(f"- {run.label}: {status}")
    if report.errors:
        out += ["", "**Warnings**", *[f"- {e}" for e in report.errors]]
    out += ["", "## Ranked findings", "",
            "| # | Score | Verdict | Function | Vulnerability | Sources |", "|---|---|---|---|---|---|"]
    for r in ranked:
        verdict = (r.review.verdict if r.review else "unreviewed") + (", known" if r.known else "")
        out.append(f"| {r.rank} | {r.score:.2f} | {verdict} | `{_md_escape(r.finding.function_name)}` | "
                   f"{_md_escape(r.finding.vulnerability)} | {', '.join(r.supporting_sources)} |")
    for r in ranked:
        f = r.finding
        out += ["", f"### {r.rank}. {f.vulnerability}", "",
                f"- Function: `{f.function_name}`" + (f" in `{f.file}`" if f.file else "")
                + (f" ({_lines(f)})" if f.lines else ""),
                f"- Category: {f.category}; claimed severity: {f.severity}"]
        if r.review:
            out.append(f"- Critic: correctness {r.review.correctness}/9, severity {r.review.severity}/9, "
                       f"profitability {r.review.profitability}/9 ({r.review.verdict})")
        if f.claim:
            out.append(f"- Code check: {f.claim.text}")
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
        first, last = f.line_blocks[0] if f.lines else (1, 1)  # a region can't have gaps
        result = {
            "ruleId": f.category,
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.vulnerability}: {f.reason}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file or uri},
                                                "region": {"startLine": first, "endLine": last}}}],
            "properties": {"rank": r.rank, "score": r.score, "sources": r.supporting_sources,
                           "verdict": r.review.verdict if r.review else None},
        }
        if r.known:
            result["baselineState"] = "unchanged"
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "APTChecker", "version": __version__, "rules": rules}},
                  "results": results}],
    }


_HTML_STYLE = """
body { font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; max-width: 980px; margin: 2rem auto;
       padding: 0 1rem; color: #1f2328; background: #fff; }
h1 { font-size: 1.5rem; } h2 { font-size: 1.15rem; margin-top: 2rem; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 14px; }
th, td { text-align: left; padding: .35rem .5rem; border-bottom: 1px solid #d0d7de; vertical-align: top; }
td.num { font-variant-numeric: tabular-nums; }
.sev { font-size: 12px; padding: 1px 7px; border-radius: 10px; color: #fff; white-space: nowrap; }
.critical { background: #82071e; } .high { background: #cf222e; } .medium { background: #9a6700; }
.low { background: #57606a; } .informational { background: #8c959f; }
details { border: 1px solid #d0d7de; border-radius: 6px; padding: .5rem .9rem; margin: .7rem 0; }
summary { cursor: pointer; font-weight: 600; }
pre { background: #f6f8fa; padding: .7rem; overflow-x: auto; font-size: 13px; border-radius: 6px; }
.muted { color: #59636e; } .warn { color: #9a6700; }
@media (prefers-color-scheme: dark) {
  body { background: #0d1117; color: #e6edf3; } th, td, details { border-color: #30363d; }
  pre { background: #161b22; } .muted { color: #9198a1; } .warn { color: #d29922; }
}
"""


def to_html(report: AuditReport) -> str:
    """One self-contained page, no scripts. Everything from the model or the contract is escaped:
    a hostile contract shouldn't be able to put markup into the report."""
    e = html.escape
    name = Path(report.contract).name
    reused = sum(t.cached for t in report.traces)
    meta = (f"{e(report.provider)}:{e(report.model)} &middot; {len(report.candidates)} candidates, "
            f"{len(report.ranked)} after de-duplication &middot; {report.usage.input_tokens:,} tokens in / "
            f"{report.usage.output_tokens:,} out &middot; {report.duration_s:.0f}s"
            + (f" &middot; {reused} agent run(s) from cache" if reused else ""))
    out = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f"<title>APTChecker: {e(name)}</title><style>{_HTML_STYLE}</style></head><body>",
           f"<h1>APTChecker audit: <code>{e(name)}</code></h1>", f'<p class="muted">{meta}</p>']
    if report.static_runs:
        out.append("<ul>")
        for run in report.static_runs:
            status = f"{len(run.findings)} finding(s)" if run.ok else f"failed: {e(run.error or '')}"
            out.append(f"<li>{e(run.label)}: {status}</li>")
        out.append("</ul>")
    if report.errors:
        out.append('<p class="warn"><strong>Warnings</strong></p><ul class="warn">')
        out += [f"<li>{e(err)}</li>" for err in report.errors]
        out.append("</ul>")
    out += ["<h2>Ranked findings</h2>",
            '<div class="scroll"><table><thead><tr><th>#</th><th>Score</th><th>Verdict</th>'
            "<th>Severity</th><th>Where</th><th>Vulnerability</th><th>Sources</th></tr></thead><tbody>"]
    for r in report.ranked:
        f = r.finding
        where = e(f.function_name) + (f' <span class="muted">({e(f.file)})</span>' if getattr(f, "file", "") else "")
        out.append(f'<tr><td class="num">{r.rank}</td><td class="num">{r.score:.2f}</td>'
                   f"<td>{e(r.review.verdict if r.review else 'unreviewed')}{', known' if r.known else ''}</td>"
                   f'<td><span class="sev {e(f.severity)}">{e(f.severity)}</span></td><td><code>{where}</code></td>'
                   f'<td><a href="#f{r.rank}">{e(f.vulnerability)}</a></td>'
                   f'<td>{e(", ".join(r.supporting_sources))}</td></tr>')
    out.append("</tbody></table></div>")
    if not report.ranked:
        out.append('<p class="muted">No findings.</p>')
    for r in report.ranked:
        f = r.finding
        lines = f" ({_lines(f)})" if f.lines else ""
        out.append(f'<details id="f{r.rank}"{" open" if r.rank <= 3 else ""}><summary>{r.rank}. {e(f.vulnerability)} '
                   f'<span class="sev {e(f.severity)}">{e(f.severity)}</span></summary>')
        out.append(f'<p class="muted"><code>{e(f.function_name)}</code>{e(lines)} &middot; {e(f.category)}')
        if r.review:
            out.append(f" &middot; critic: correctness {r.review.correctness}/9, severity {r.review.severity}/9, "
                       f"profitability {r.review.profitability}/9 ({e(r.review.verdict)})")
        out.append("</p>")
        for label, text in (("Reason", f.reason), ("Scenario", f.exploit_scenario), ("Fix", f.recommendation),
                            ("Critic", r.review.criticism if r.review else ""),
                            ("Code check", f.claim.text if f.claim else "")):
            if text:
                out.append(f"<p><strong>{label}.</strong> {e(text)}</p>")
        if f.code:
            out.append(f"<pre><code>{e(f.code)}</code></pre>")
        out.append("</details>")
    out.append("</body></html>")
    return "\n".join(out) + "\n"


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
    if "html" in formats:
        p = out_dir / f"{stem}.html"
        p.write_text(to_html(report), encoding="utf-8")
        written.append(p)
    if "sarif" in formats:
        p = out_dir / f"{stem}.sarif"
        p.write_text(json.dumps(to_sarif(report), indent=2), encoding="utf-8")
        written.append(p)
    return written
