"""Run the static tools over a labelled dataset and score them the same way as the agents.

    python scripts/static_baseline.py --tools builtin slither --jobs 6

Prints one table per subset: every tool alone, Slither in its old order (impact, then line), and all tools merged
by the ranker, which is what `aptchecker audit --static-only` shows. Slither and Mythril results are cached in
<out>/<tool>/; delete a file to re-run that contract. The built-in detectors always run, they take milliseconds.
"""

from __future__ import annotations

import argparse
import functools
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from aptchecker.agents.ranker import rank  # noqa: E402
from aptchecker.eval import (FindingView, SampleResult, evaluate_ranking, load_dataset, matches,  # noqa: E402
                             summarize_by_source)
from aptchecker.models import Finding, StaticRun, sort_static  # noqa: E402
from aptchecker.tools.injection import scan_files  # noqa: E402
from aptchecker.tools.solidity import SoliditySource  # noqa: E402
from aptchecker.tools.static import DEFAULT_STATIC_TOOLS, STATIC_TOOLS  # noqa: E402

_IMPACT_ORDER = ("critical", "high", "medium", "low", "informational")


def run_one(tool: str, sample, out_dir: Path, options: dict) -> StaticRun:
    cache = out_dir / f"{sample.id}.json"
    if cache.exists() and tool != "builtin":
        return StaticRun.model_validate_json(cache.read_text())
    source = SoliditySource.from_file(sample.path)
    run = STATIC_TOOLS[tool](sample.path, source, **options)
    cache.write_text(run.model_dump_json(indent=2))
    if tool != "builtin" or not run.ok:
        status = f"{len(run.findings)} findings" if run.ok else f"FAILED: {run.error}"
        print(f"[{tool}] {sample.id}: {status} ({run.duration_s:.0f}s)", flush=True)
    return run


def view(f: Finding) -> FindingView:
    return FindingView(f.function_name, f.vulnerability, f.category, f.reason, f.code, f.source)


def score(samples: list, findings: list[list[Finding]], failed: list[bool]) -> list[SampleResult]:
    return [evaluate_ranking(sample, map(view, found), failed=bad)
            for sample, found, bad in zip(samples, findings, failed, strict=True)]


def by_impact(findings: list[Finding]) -> list[Finding]:
    """The order used before findings had a confidence."""
    return sorted(findings, key=lambda f: (_IMPACT_ORDER.index(f.severity), f.lines[:1] or [0]))


def merged(sample, runs: list[StaticRun]) -> list[Finding]:
    """What --static-only reports: all tools and the injection scan through the ranker."""
    source = SoliditySource.from_file(sample.path)
    candidates = [f.model_copy() for run in runs for f in run.findings] + scan_files({sample.path.name: source})
    for i, f in enumerate(candidates, 1):
        f.id = f"F{i}"
    return [r.finding for r in rank(candidates, [])]


def count_partial(samples: list, runs: dict[str, list[StaticRun]]) -> dict[str, dict[str, int]]:
    """{subset: {tool: contracts it failed on while another tool didn't}}"""
    out: dict[str, dict[str, int]] = {"all": {}}
    for i, sample in enumerate(samples):
        failed = [tool for tool, results in runs.items() if not results[i].ok]
        for subset in ("all", sample.source) if len(failed) < len(runs) else ():
            for tool in failed:
                counts = out.setdefault(subset, {})
                counts[tool] = counts.get(tool, 0) + 1
    return out


def print_tables(rows: dict[str, list[SampleResult]], partial: dict[str, dict[str, int]]) -> None:
    summaries = {name: summarize_by_source(results) for name, results in rows.items()}
    for subset in next(iter(summaries.values())):
        print(f"\n{subset:<26} n   hit@1  hit@3  hit@5  any    MRR    findings  failed")
        for name, summary in summaries.items():
            s = summary[subset]
            # the merged list of such a contract is only as good as the tools that did work
            missing = ", ".join(f"{n} without {tool}" for tool, n in partial.get(subset, {}).items())
            note = f" ({missing})" if missing and " + " in name else ""
            print(f"  {name:<24} {s.n:<3} " + "  ".join(f"{s.hit_at[k]:.3f}" for k in (1, 3, 5))
                  + f"  {s.any_hit:.3f}  {s.mrr:.3f}  {s.mean_findings:<8.1f}  {s.failed}{note}")


def check_table(samples: list, runs: list[StaticRun]) -> dict[str, dict[str, int]]:
    """Per check: findings, contracts it fires on, and contracts where one of its findings is the labelled bug."""
    table: dict[str, dict[str, int]] = {}
    for sample, run in zip(samples, runs, strict=True):
        found: dict[str, list[Finding]] = {}
        for f in run.findings:
            found.setdefault(f.evidence[0] if f.evidence else f.source, []).append(f)
        for check, items in found.items():
            row = table.setdefault(check, {"findings": 0, "contracts": 0, "label": 0})
            row["findings"] += len(items)
            row["contracts"] += 1
            row["label"] += any(matches(view(f), sample) for f in items)
    return dict(sorted(table.items(), key=lambda kv: -kv[1]["contracts"]))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="data")
    ap.add_argument("--out", default="results/static")
    ap.add_argument("--tools", nargs="+", default=list(DEFAULT_STATIC_TOOLS), choices=list(STATIC_TOOLS))
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--mythril-execution-timeout", type=int, default=300,
                    help="seconds of symbolic execution per contract")
    args = ap.parse_args()

    samples = load_dataset(args.dataset)
    runs: dict[str, list[StaticRun]] = {}
    rows: dict[str, list[SampleResult]] = {}
    tools = [tool for tool in STATIC_TOOLS if tool in args.tools]  # the order the pipeline uses; it decides ties
    for tool in tools:
        out_dir = Path(args.out) / tool
        out_dir.mkdir(parents=True, exist_ok=True)
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            options = ({"execution_timeout": args.mythril_execution_timeout,
                        "timeout": args.mythril_execution_timeout * 3} if tool == "mythril" else {})
            runs[tool] = list(pool.map(functools.partial(run_one, tool, out_dir=out_dir, options=options), samples))
        failed = [not run.ok for run in runs[tool]]
        if tool == "slither":
            rows["slither, old order"] = score(samples, [by_impact(r.findings) for r in runs[tool]], failed)
        # sorted again because stored results may still be in the old order
        rows[tool] = score(samples, [sort_static(r.findings) for r in runs[tool]], failed)
        Path(args.out, f"{tool}_metrics.json").write_text(json.dumps(
            {"tool": tool, "summary": {name: vars(s) for name, s in summarize_by_source(rows[tool]).items()},
             "per_sample": [vars(r) for r in rows[tool]]}, indent=2))
    if len(tools) > 1:
        per_sample = list(zip(*runs.values(), strict=True))
        rows[" + ".join(tools)] = score(samples, [merged(s, r) for s, r in zip(samples, per_sample, strict=True)],
                                             [not any(run.ok for run in r) for r in per_sample])
    partial = count_partial(samples, runs) if len(tools) > 1 else {}
    print_tables(rows, partial)
    checks = {tool: check_table(samples, tool_runs) for tool, tool_runs in runs.items()}
    for tool, table in checks.items():
        print(f"\n{tool + ' checks':<44} findings  contracts  labelled bug")
        for check, row in table.items():
            print(f"  {check:<42} {row['findings']:<9} {row['contracts']:<10} {row['label']}")
    Path(args.out, "comparison.json").write_text(json.dumps(
        {"rows": {name: {subset: vars(s) for subset, s in summarize_by_source(results).items()}
                  for name, results in rows.items()}, "partly_failed": partial, "checks": checks}, indent=2))


if __name__ == "__main__":
    main()
