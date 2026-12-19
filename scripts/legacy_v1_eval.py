"""Re-score the 2024 APTChecker v1 outputs (GPT-4 Turbo) with the v2 matcher.

The v1 pipeline ran the full Auditor -> Critic -> Ranker flow on 11 SWC-registry
contracts with four candidate sources: GPTLens-style LLM auditing ("gptlens"),
LLM auditing with Mythril output in the prompt ("apt"), raw Mythril findings,
and Slither findings re-formatted by the LLM. Its outputs are kept verbatim in
results/legacy_v1/raw/. This script reports, per source and for the fused list:
  * hit@k in the auditor's original order,
  * hit@k after sorting by the critic's score (0.5 C + 0.25 S + 0.25 P),
and checks how well critic scores separate label-matching findings from the rest.
"""

from __future__ import annotations

import json
import re
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from aptchecker.eval import FindingView, evaluate_ranking, load_dataset, matches, summarize  # noqa: E402
from aptchecker.eval.metrics import finding_categories  # noqa: E402
from aptchecker.tools.solidity import normalize_function_name  # noqa: E402

RAW = Path("results/legacy_v1/raw")
SOURCES = ["gptlens", "apt", "mythril", "slither"]


def _load_or_none(path: Path):
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError:
        return None


def view(item: dict) -> FindingView:
    return FindingView(function_name=item.get("function_name", ""), vulnerability=item.get("vulnerability", ""),
                       category="other", reason=item.get("reason", ""), code=item.get("code", ""),
                       source=item.get("source", ""))


def total(item: dict) -> float:
    return 0.5 * item["correctness"] + 0.25 * item["severity_point"] + 0.25 * item["profitability"]


def fmt(summary) -> dict:
    return {"n": summary.n, "hit@1": summary.hits_at[1], "hit@3": summary.hits_at[3], "hit@5": summary.hits_at[5],
            "any": round(summary.any_hit * summary.n), "mrr": round(summary.mrr, 3),
            "mean_findings": round(summary.mean_findings, 2)}


def main() -> None:
    samples = {s.id: s for s in load_dataset("data")}
    merged_files = sorted((RAW / "critic_merged").glob("*_merged.json"))
    ids = [p.name.replace("_merged.json", "") for p in merged_files]
    out: dict = {"contracts": ids, "per_source": {}, "fused": {}}

    per_source_orig = {s: [] for s in SOURCES}
    per_source_critic = {s: [] for s in SOURCES}
    fused_orig, fused_ranked = [], []
    match_scores, other_scores = [], []
    mention_ok = mention_total = 0
    top5_duplicates = []
    for sid, path in zip(ids, merged_files):
        sample = samples[sid]
        items = json.loads(path.read_text())
        ranked = json.loads((RAW / "ranker" / f"{sid}_merged_ranker.json").read_text())
        for src in SOURCES:
            mine = [it for it in items if it.get("source") == src]
            per_source_orig[src].append(evaluate_ranking(sample, map(view, mine)))
            by_score = sorted(mine, key=total, reverse=True)  # stable: ties keep the original order
            per_source_critic[src].append(evaluate_ranking(sample, map(view, by_score)))
        fused_orig.append(evaluate_ranking(sample, map(view, items)))
        fused_ranked.append(evaluate_ranking(sample, map(view, ranked)))
        keys = []
        for it in ranked[:5]:
            cats = sorted(finding_categories(view(it))) or [it.get("vulnerability", "").lower()]
            keys.append((normalize_function_name(it.get("function_name", "")), cats[0]))
        top5_duplicates.append(len(keys) - len(set(keys)))
        for it in items:
            (match_scores if matches(view(it), sample) else other_scores).append(total(it))
            name = normalize_function_name(it.get("function_name", ""))
            if name and name not in ("fallback", "constructor", "(contract)", "unknown function"):
                mention_total += 1
                mention_ok += bool(re.search(re.escape(name), it.get("criticism", ""), re.IGNORECASE))

    for src in SOURCES:
        out["per_source"][src] = {"original_order": fmt(summarize(per_source_orig[src])),
                                  "critic_order": fmt(summarize(per_source_critic[src]))}
    out["fused"] = {"original_order": fmt(summarize(fused_orig)), "ranker": fmt(summarize(fused_ranked))}
    out["critic_separation"] = {
        "n_matching": len(match_scores), "n_other": len(other_scores),
        "mean_score_matching": round(statistics.mean(match_scores), 3) if match_scores else None,
        "mean_score_other": round(statistics.mean(other_scores), 3) if other_scores else None,
        # probability that a random label-matching finding outranks a random other finding (ties = 0.5)
        "auc": round(sum((m > o) + 0.5 * (m == o) for m in match_scores for o in other_scores)
                     / (len(match_scores) * len(other_scores)), 3) if match_scores and other_scores else None,
    }
    out["criticism_mentions_function"] = {"mentions": mention_ok, "total": mention_total}
    out["ranker_top5_duplicates"] = {"per_contract": top5_duplicates,
                                     "contracts_with_duplicates": sum(d > 0 for d in top5_duplicates),
                                     "total_duplicate_slots": sum(top5_duplicates)}

    # Failure accounting for the wider v1 runs (beyond the 11 fully processed contracts).
    failures = {}
    for src in ("gptlens", "apt"):  # raw auditor outputs kept in the repository
        files = sorted((RAW / f"auditor_{src}").glob("*.json"))
        empty = [f.stem for f in files if not _load_or_none(f)]
        failures[src] = {"files": len(files), "empty": len(empty)}
    out["auditor_output_files"] = failures
    Path("results/legacy_v1/metrics.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
