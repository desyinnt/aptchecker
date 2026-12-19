"""Run slither (or mythril) over the benchmark and score it the same way as the agents.

    python scripts/static_baseline.py --tools slither --jobs 6

Results are cached in results/static/<tool>/; delete a file to re-run that contract.
"""

from __future__ import annotations

import argparse
import functools
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from aptchecker.eval import FindingView, evaluate_ranking, load_dataset, summarize_by_source  # noqa: E402
from aptchecker.models import StaticRun  # noqa: E402
from aptchecker.tools.solidity import SoliditySource  # noqa: E402
from aptchecker.tools.static import run_mythril, run_slither  # noqa: E402

RUNNERS = {"slither": run_slither, "mythril": run_mythril}


def run_one(tool: str, sample, out_dir: Path, options: dict) -> StaticRun:
    cache = out_dir / f"{sample.id}.json"
    if cache.exists():
        return StaticRun.model_validate_json(cache.read_text())
    source = SoliditySource.from_file(sample.path)
    run = RUNNERS[tool](sample.path, source, **options)
    cache.write_text(run.model_dump_json(indent=2))
    status = f"{len(run.findings)} findings" if run.ok else f"FAILED: {run.error}"
    print(f"[{tool}] {sample.id}: {status} ({run.duration_s:.0f}s)", flush=True)
    return run


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="data")
    ap.add_argument("--out", default="results/static")
    ap.add_argument("--tools", nargs="+", default=["slither"], choices=list(RUNNERS))
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--mythril-execution-timeout", type=int, default=300,
                    help="seconds of symbolic execution per contract")
    args = ap.parse_args()

    samples = load_dataset(args.dataset)
    for tool in args.tools:
        out_dir = Path(args.out) / tool
        out_dir.mkdir(parents=True, exist_ok=True)
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            options = ({"execution_timeout": args.mythril_execution_timeout,
                        "timeout": args.mythril_execution_timeout * 3} if tool == "mythril" else {})
            runs = list(pool.map(functools.partial(run_one, tool, out_dir=out_dir, options=options), samples))
        results = []
        for sample, run in zip(samples, runs, strict=True):
            views = [FindingView(f.function_name, f.vulnerability, f.category, f.reason, f.code, f.source)
                     for f in run.findings]
            results.append(evaluate_ranking(sample, views, failed=not run.ok))
        summary = {name: vars(s) for name, s in summarize_by_source(results).items()}
        per_sample = [vars(r) for r in results]
        Path(args.out, f"{tool}_metrics.json").write_text(
            json.dumps({"tool": tool, "summary": summary, "per_sample": per_sample}, indent=2))
        s = summary["all"]
        print(f"{tool}: n={s['n']} failed={s['failed']} hit@1={s['hit_at'][1]:.3f} hit@3={s['hit_at'][3]:.3f} "
              f"hit@5={s['hit_at'][5]:.3f} any={s['any_hit']:.3f} mean_findings={s['mean_findings']:.1f}")


if __name__ == "__main__":
    main()
