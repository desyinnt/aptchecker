"""Writes the paper's tables and number macros (paper/generated/) from results/.

    python scripts/make_tables.py            (or: cd paper && make tables)

Don't type numbers into the paper by hand - regenerate them with this.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from aptchecker.eval import load_dataset  # noqa: E402
from aptchecker.prompts import CRITIC_SYSTEM_PROMPT, LENSES, auditor_role, auditor_system_prompt  # noqa: E402
from aptchecker.taxonomy import CATEGORIES, label_categories  # noqa: E402

SUBSETS = [("swc", "SWC Registry"), ("cve", "CVE contracts"), ("solidifi", "SolidiFI"), ("all", "All")]
FAMILIES = ["Integer over/underflow", "Access control", "Business logic", "Bad randomness / timestamp",
            "Reentrancy", "tx.origin", "Unchecked calls / DoS", "Other SWC weaknesses"]


BUSINESS_LOGIC_LABELS = {"wrong logic", "incorrect comparison in transferfrom", "token devalue",
                         "arbitrary token transfer"}


def family(label: str) -> str:
    cats = label_categories(label)
    if " ".join(label.lower().split()) in BUSINESS_LOGIC_LABELS:
        return "Business logic"
    if cats == {"integer_overflow"}:
        return "Integer over/underflow"
    if "reentrancy" in cats:
        return "Reentrancy"
    if "tx_origin" in cats:
        return "tx.origin"
    if cats & {"bad_randomness", "timestamp_dependency"}:
        return "Bad randomness / timestamp"
    if cats & {"unchecked_call", "dos", "hardcoded_gas"}:
        return "Unchecked calls / DoS"
    if cats & {"access_control", "constructor_naming", "unprotected_withdrawal", "unprotected_selfdestruct"}:
        return "Access control"
    if cats & {"logic_error", "token_inflation", "price_manipulation"}:
        return "Business logic"
    return "Other SWC weaknesses"


def pct(x: float) -> str:
    return f"{100 * x:.1f}"


def macro(name: str, value) -> str:
    return f"\\newcommand{{\\{name}}}{{{value}}}"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--paper", default="paper")
    args = ap.parse_args()
    out = Path(args.paper) / "generated"
    out.mkdir(parents=True, exist_ok=True)
    samples = load_dataset("data")
    by_id = {s.id: s for s in samples}
    macros = [macro("NumContracts", len(samples)), macro("NumCategories", len(CATEGORIES) - 1)]

    # dataset
    loc = {s.id: len(s.path.read_text(encoding="utf-8", errors="replace").splitlines()) for s in samples}
    rows = []
    for key, name in SUBSETS:
        group = [s for s in samples if key == "all" or s.source == key]
        locs = sorted(loc[s.id] for s in group)
        labels = len({s.label.lower() for s in group})
        with_fn = sum(bool(s.functions) for s in group)
        rows.append(f"{name} & {len(group)} & {labels} & {sum(locs) // len(locs)} & {locs[len(locs) // 2]} & "
                    f"{locs[0]}--{locs[-1]} & {with_fn} \\\\")
        macros.append(macro(f"Num{key.capitalize()}", len(group)))
    (out / "tab_dataset.tex").write_text("\n".join(rows[:-1]) + "\n\\midrule\n" + rows[-1] + "\n")
    fam_counts = Counter(family(s.label) for s in samples)
    (out / "tab_families.tex").write_text("\n".join(f"{f} & {fam_counts.get(f, 0)} \\\\" for f in FAMILIES) + "\n")

    # static tools
    static = {}
    for tool in ("slither", "mythril"):
        path = Path("results/static") / f"{tool}_metrics.json"
        if path.exists():
            static[tool] = json.loads(path.read_text())
    rows = []
    for tool, data in static.items():
        for i, (key, name) in enumerate(SUBSETS):
            s = data["summary"].get(key)
            if not s:
                continue
            n = s["n"]
            hits = s["hits_at"]
            any_hits = round(s["any_hit"] * n)
            label = tool.capitalize() if i == 0 else ""
            rows.append(f"{label} & {name} & {n} & {s['failed']} & {hits['1']} ({pct(hits['1'] / n)}) & "
                        f"{hits['3']} ({pct(hits['3'] / n)}) & {hits['5']} ({pct(hits['5'] / n)}) & "
                        f"{any_hits} ({pct(any_hits / n)}) & {s['mean_findings']:.1f} \\\\")
            if key == "all":
                cap = tool.capitalize()
                macros += [macro(f"{cap}HitOne", pct(hits["1"] / n)), macro(f"{cap}HitThree", pct(hits["3"] / n)),
                           macro(f"{cap}HitFive", pct(hits["5"] / n)), macro(f"{cap}Any", pct(any_hits / n)),
                           macro(f"{cap}AnyCount", any_hits), macro(f"{cap}Failed", s["failed"]),
                           macro(f"{cap}MeanFindings", f"{s['mean_findings']:.1f}")]
            elif key in ("swc", "cve", "solidifi"):
                cap, sub = tool.capitalize(), key.capitalize()
                macros += [macro(f"{cap}{sub}HitFive", pct(hits["5"] / n)), macro(f"{cap}{sub}Any", pct(any_hits / n)),
                           macro(f"{cap}{sub}MeanFindings", f"{s['mean_findings']:.1f}")]
        rows.append("\\midrule")
    (out / "tab_static.tex").write_text("\n".join(rows[:-1]) + "\n")

    # any-hit per family
    fam_hits = {tool: defaultdict(int) for tool in static}
    for tool, data in static.items():
        for r in data["per_sample"]:
            if r["first_hit_rank"] is not None:
                fam_hits[tool][family(by_id[r["sample_id"]].label)] += 1
    union = defaultdict(int)
    if len(static) == 2:
        firsts = {tool: {r["sample_id"]: r["first_hit_rank"] for r in data["per_sample"]}
                  for tool, data in static.items()}
        for s in samples:
            if any(firsts[t].get(s.id) is not None for t in firsts):
                union[family(s.label)] += 1
        macros.append(macro("StaticUnionAny", sum(union.values())))
        macros.append(macro("StaticUnionAnyPct", pct(sum(union.values()) / len(samples))))
    rows = []
    for f in FAMILIES:
        n = fam_counts.get(f, 0)
        cells = [str(fam_hits[t].get(f, 0)) for t in static]
        if len(static) == 2:
            cells.append(str(union.get(f, 0)))
        rows.append(f"{f} & {n} & " + " & ".join(cells) + " \\\\")
    (out / "tab_static_family.tex").write_text("\n".join(rows) + "\n")
    overflow_n = fam_counts.get("Integer over/underflow", 0)
    macros.append(macro("NumOverflow", overflow_n))
    for tool in static:
        macros.append(macro(f"{tool.capitalize()}OverflowAny", fam_hits[tool].get("Integer over/underflow", 0)))

    # built-in detectors: only the half they weren't tuned on says anything about new contracts
    comparison = json.loads(Path("results/static/comparison.json").read_text())["rows"]
    rows = []
    for half, title in (("held out", "Held out"), ("tuned on", "Tuned on")):
        for i, (key, name, short) in enumerate((("slither", "Slither", "Slither"), ("builtin", "Built-in", "Builtin"),
                                                ("builtin + slither", "Both, merged", "Merged"))):
            s = comparison[key][half]
            n, any_hits = s["n"], round(s["any_hit"] * s["n"])
            rows.append(f"{f'{title} ({n})' if i == 0 else ''} & {name} & "
                        + " & ".join(f"{s['hits_at'][k]} ({pct(s['hit_at'][k])})" for k in "135")
                        + f" & {any_hits} ({pct(any_hits / n)}) & {s['mrr']:.2f} & {s['mean_findings']:.1f} \\\\")
            prefix = short + ("Held" if half == "held out" else "Tuned")
            macros += [macro(f"{prefix}HitOne", pct(s["hit_at"]["1"])),
                       macro(f"{prefix}HitFive", pct(s["hit_at"]["5"])),
                       macro(f"{prefix}Any", pct(any_hits / n))]
        macros.append(macro("Num" + title.replace(" ", "").replace("out", "Out").replace("on", "On"), n))
        rows.append("\\midrule")
    (out / "tab_builtin.tex").write_text("\n".join(rows[:-1]) + "\n")

    # old v1 pilot
    legacy_path = Path("results/legacy_v1/metrics.json")
    if legacy_path.exists():
        lg = json.loads(legacy_path.read_text())
        names = {"gptlens": "LLM auditor (GPTLens-style)", "apt": "LLM auditor + Mythril in prompt (APT)",
                 "mythril": "Mythril (raw)", "slither": "Slither (LLM-reformatted)"}
        rows = []
        for src in ("gptlens", "apt", "mythril", "slither"):
            o, c = lg["per_source"][src]["original_order"], lg["per_source"][src]["critic_order"]
            rows.append(f"{names[src]} & {o['mean_findings']:.1f} & {o['hit@1']} & {o['hit@3']} & {o['any']} & "
                        f"{c['hit@1']} & {c['hit@3']} \\\\")
        fo, fr = lg["fused"]["original_order"], lg["fused"]["ranker"]
        rows.append("\\midrule")
        rows.append(f"Fused (all four sources) & {fo['mean_findings']:.1f} & {fo['hit@1']} & {fo['hit@3']} & "
                    f"{fo['any']} & {fr['hit@1']} & {fr['hit@3']} \\\\")
        (out / "tab_legacy.tex").write_text("\n".join(rows) + "\n")
        sep = lg["critic_separation"]
        macros += [macro("LegacyN", len(lg["contracts"])),
                   macro("LegacyFusedRankerHitOne", fr["hit@1"]), macro("LegacyFusedRankerHitThree", fr["hit@3"]),
                   macro("LegacyFusedOrigHitOne", fo["hit@1"]), macro("LegacyFusedOrigHitThree", fo["hit@3"]),
                   macro("LegacyFusedAny", fo["any"]), macro("LegacyCandidates",
                                                              round(fo["mean_findings"] * fo["n"])),
                   macro("LegacyAUC", f"{sep['auc']:.2f}"), macro("LegacyNMatching", sep["n_matching"]),
                   macro("LegacyNOther", sep["n_other"]),
                   macro("LegacyMeanMatching", f"{sep['mean_score_matching']:.2f}"),
                   macro("LegacyMeanOther", f"{sep['mean_score_other']:.2f}")]
        for src in ("gptlens", "apt", "mythril", "slither"):
            o, c = lg["per_source"][src]["original_order"], lg["per_source"][src]["critic_order"]
            cap = src.capitalize()
            macros += [macro(f"Legacy{cap}OrigHitOne", o["hit@1"]), macro(f"Legacy{cap}CriticHitOne", c["hit@1"]),
                       macro(f"Legacy{cap}Any", o["any"])]
        dup = lg["ranker_top5_duplicates"]
        macros += [macro("LegacyDupContracts", dup["contracts_with_duplicates"]),
                   macro("LegacyDupSlots", dup["total_duplicate_slots"]),
                   macro("LegacyDupMax", max(dup["per_contract"]))]
        files = lg["auditor_output_files"]
        macros += [macro("LegacyGptlensFiles", files["gptlens"]["files"]),
                   macro("LegacyGptlensEmpty", files["gptlens"]["empty"]),
                   macro("LegacyMentionOK", lg["criticism_mentions_function"]["mentions"]),
                   macro("LegacyMentionTotal", lg["criticism_mentions_function"]["total"])]

    # appendix: dump the real prompts so the paper can't drift from the code
    import textwrap

    def verbatim(text: str) -> str:
        lines = []
        for para in text.strip().split("\n"):
            lines += textwrap.wrap(para, 96, subsequent_indent="  " if para.startswith("-") else "") or [""]
        return ("\\begin{footnotesize}\n\\begin{verbatim}\n" + "\n".join(lines)
                + "\n\\end{verbatim}\n\\end{footnotesize}\n")

    auditor = (auditor_system_prompt(5, ["builtin", "slither", "mythril"], "agent") + "\n"
               + auditor_role(LENSES["generalist"]))
    (out / "prompt_auditor.tex").write_text(verbatim(auditor))
    (out / "prompt_critic.tex").write_text(verbatim(CRITIC_SYSTEM_PROMPT))
    lens_items = []
    for lens in LENSES.values():
        lens_id = lens.id.replace("_", "\\_")
        lens_items.append(f"\\item[\\code{{{lens_id}}}] {lens.focus}")
    (out / "lenses.tex").write_text("\n".join(lens_items) + "\n")

    (out / "numbers.tex").write_text("% generated by scripts/make_tables.py, do not edit\n" + "\n".join(macros) + "\n")
    print(f"wrote {len(list(out.iterdir()))} files to {out}")


if __name__ == "__main__":
    main()
