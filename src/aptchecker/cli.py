"""aptchecker command line: audit, serve, bench, eval, compare, static, doctor."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import __version__
from .agents.ranker import RankerConfig
from .baseline import load_baseline, mark_known
from .control import RunControl
from .gate import audit_failed, blocking_findings
from .llm import PROVIDERS, LLMError, get_provider
from .pipeline import AuditConfig, audit_contract
from .prompts import LENSES
from .report import to_markdown, write_report
from .tools.static import DEFAULT_STATIC_TOOLS, STATIC_TOOLS


def _load_env() -> None:
    try:
        from dotenv import load_dotenv
    except ImportError:  # pragma: no cover
        return
    load_dotenv()


def _add_static_cache_option(p) -> None:
    p.add_argument("--no-static-cache", action="store_true",
                   help="run slither/mythril even if there is a result for the same files, versions and options "
                        "(kept in ~/.cache/aptchecker, or in --cache-dir)")


def _add_audit_options(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("model")
    g.add_argument("--provider", default=os.environ.get("APTCHECKER_PROVIDER", "anthropic"), choices=PROVIDERS)
    g.add_argument("--model", default=None,
                   help="model id (default: claude-opus-5-6 for anthropic; it needs 30-day data retention, so use "
                        "claude-opus-5-5 if your organisation has zero data retention)")
    g.add_argument("--base-url", default=None, help="override the API base URL (OpenAI-compatible providers)")
    g.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"],
                   help="Claude effort level (ignored by other providers)")
    g.add_argument("--max-tokens", type=int, default=32000)
    a = p.add_argument_group("agents")
    a.add_argument("--auditors", type=int, default=2, help="number of auditor agents (each uses a different lens)")
    a.add_argument("--lenses", nargs="+", default=list(LENSES), choices=list(LENSES))
    a.add_argument("--top-k", type=int, default=5, help="max findings per auditor")
    a.add_argument("--max-turns", type=int, default=16)
    a.add_argument("--cache-dir", default=None,
                   help="keep finished agent runs and static-analysis results here and reuse them (free re-runs, "
                        "controlled ablations)")
    a.add_argument("--token-budget", type=int, default=None,
                   help="soft limit on tokens per contract; agents over it get one last turn to submit")
    a.add_argument("--second-look", action="store_true",
                   help="run one more auditor on risky functions the others never mentioned; costs an extra agent "
                        "run, and whether it finds more has not been measured yet")
    a.add_argument("--no-critic", action="store_true", help="skip the critic agent (ablation)")
    a.add_argument("--no-dedupe", action="store_true", help="do not merge duplicate findings in the ranker")
    a.add_argument("--auditor-temperature", type=float, default=0.7)
    s = p.add_argument_group("static analysis")
    s.add_argument("--static", dest="static_tools", nargs="*", default=list(DEFAULT_STATIC_TOOLS),
                   choices=list(STATIC_TOOLS),
                   help="static analyzers to use (pass --static with no value to disable)")
    s.add_argument("--static-mode", default="agent", choices=["agent", "prompt", "off"],
                   help="agent: auditors call tools on demand; prompt: results pasted into the prompt; off")
    _add_static_cache_option(s)
    s.add_argument("--no-static-candidates", action="store_true",
                   help="do not send raw static-analysis findings to the critic")


def _config_from_args(args: argparse.Namespace) -> AuditConfig:
    return AuditConfig(
        provider=args.provider, model=args.model, base_url=args.base_url, lenses=tuple(args.lenses),
        num_auditors=args.auditors, top_k=args.top_k, static_tools=tuple(args.static_tools or ()),
        static_mode=args.static_mode if args.static_tools else "off",
        static_candidates=bool(args.static_tools) and not args.no_static_candidates,
        use_critic=not args.no_critic, max_turns=args.max_turns, max_tokens=args.max_tokens, effort=args.effort,
        auditor_temperature=args.auditor_temperature, cache_dir=args.cache_dir,
        static_cache=not args.no_static_cache, token_budget=args.token_budget,
        static_only=getattr(args, "static_only", False),
        second_look=args.second_look, ranker=RankerConfig(dedupe=not args.no_dedupe))


# folders we don't descend into when given a directory: dependencies, tests and build output
_SKIP_DIRS = {"node_modules", "lib", "test", "tests", "mocks", "out", "cache", "artifacts", "build"}


def expand_contract_paths(paths: list[str]) -> list[Path]:
    """Files stay as they are; a directory becomes every .sol file under it (minus deps/tests)."""
    out: list[Path] = []
    for p in map(Path, paths):
        if not p.is_dir():
            out.append(p)
            continue
        for f in sorted(p.rglob("*.sol")):
            folders = f.relative_to(p).parts[:-1]
            if not any(part in _SKIP_DIRS or part.startswith(".") for part in folders):
                out.append(f)
    return out


def print_progress(kind: str, data: dict) -> None:
    """One short stderr line per event, so a long audit doesn't look stuck."""
    who = data.get("agent") or data.get("tool", "")
    if kind == "tool_call":
        line = data["call"]
    elif kind == "agent_done":
        line = data["error"] or ("reused from cache" if data["cached"] else
                                 f"done, {data['turns']} turns, {data['tokens']:,} tokens")
    elif kind == "static_done":
        line = f"{data['findings']} finding(s)" if data["ok"] else f"failed: {data['error']}"
        line += ", reused from cache" if data["cached"] else ""
    elif kind in ("agent_start", "static_start"):
        line = "started"
    else:
        return
    print(f"  {who:<20} {line}", file=sys.stderr, flush=True)


def cmd_audit(args: argparse.Namespace) -> int:
    cfg = _config_from_args(args)
    provider = None if cfg.static_only else get_provider(cfg.provider, cfg.model, base_url=cfg.base_url)
    contracts = expand_contract_paths(args.contracts)
    if not contracts:
        print("error: no .sol files found", file=sys.stderr)
        return 2
    baseline = None
    if args.baseline:  # read it first: --out may well be the same folder
        try:
            baseline = load_baseline(args.baseline)
        except (OSError, ValueError) as exc:
            print(f"error: --baseline: {exc}", file=sys.stderr)
            return 2
    progress = sys.stderr.isatty() if args.progress is None else args.progress
    blocking, failed = [], []
    for contract in contracts:
        how = provider.describe() if provider else "static analysis only"
        print(f"Auditing {contract} with {how} ...", file=sys.stderr)
        report = audit_contract(contract, cfg, provider, control=RunControl(print_progress if progress else None))
        if baseline is not None:
            known = mark_known(report, baseline)
            print(f"{known} of {len(report.ranked)} finding(s) were already in the baseline", file=sys.stderr)
        paths = write_report(report, args.out, tuple(args.format))
        if args.print:
            print(to_markdown(report, limit=10))
        print("Wrote " + ", ".join(str(p) for p in paths), file=sys.stderr)
        for err in report.errors:
            print(f"warning: {err}", file=sys.stderr)
        if audit_failed(report):
            failed.append(Path(contract).name)
        if args.fail_on:
            blocking += [(Path(contract).name, r) for r in blocking_findings(report, args.fail_on)]
    if blocking:
        print(f"\n--fail-on {args.fail_on}: {len(blocking)} finding(s) at that severity or above:", file=sys.stderr)
        for name, r in blocking:
            print(f"  {name}: [{r.finding.severity}] {r.finding.vulnerability} in {r.finding.function_name}",
                  file=sys.stderr)
        return 1
    if args.fail_on and failed:
        print(f"\n--fail-on {args.fail_on}: no result for {', '.join(failed)}, the audit itself failed (see the "
              "warnings above)", file=sys.stderr)
        return 2
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    from .eval import load_dataset

    cfg = _config_from_args(args)
    provider = get_provider(cfg.provider, cfg.model, base_url=cfg.base_url)
    samples = load_dataset(args.dataset)
    if args.only:
        samples = [s for s in samples if s.id in set(args.only)]
    if args.limit:
        samples = samples[: args.limit]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "config.json").write_text(json.dumps({**cfg.to_dict(), "model": provider.model}, indent=2))

    def one(sample):
        target = out / f"{sample.id}.json"
        if target.exists() and not args.overwrite:
            return sample.id, "cached"
        try:
            report = audit_contract(sample.path, cfg, provider)
        except LLMError as exc:
            return sample.id, f"error: {exc}"
        target.write_text(report.model_dump_json(indent=2))
        return sample.id, f"{len(report.ranked)} ranked, {report.usage.input_tokens + report.usage.output_tokens:,} tok"

    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for sid, status in pool.map(one, samples):
            print(f"{sid}: {status}", flush=True)
    print(f"Done. Score with: aptchecker eval {out} --dataset {args.dataset}")
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    from .eval import load_dataset
    from .eval.runs import score_run

    run_dir = Path(args.run_dir)
    score = score_run(run_dir, load_dataset(args.dataset), unranked=args.unranked, ks=tuple(args.k))
    summary = score.summaries
    payload = {"run_dir": str(run_dir), "summary": {k: vars(v) for k, v in summary.items()},
               "per_sample": [vars(r) for r in score.results]}
    (run_dir / ("metrics_unranked.json" if args.unranked else "metrics.json")).write_text(json.dumps(payload, indent=2))
    print(f"{'subset':<10} {'n':>4} " + " ".join(f"{'hit@' + str(k):>7}" for k in args.k) + f" {'MRR':>6} {'#find':>6}")
    for name, s in summary.items():
        print(f"{name:<10} {s.n:>4} " + " ".join(f"{s.hit_at.get(k, 0):>7.3f}" for k in args.k)
              + f" {s.mrr:>6.3f} {s.mean_findings:>6.1f}")
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    from .eval import load_dataset
    from .eval.runs import comparison_table, score_run, subsets_present

    if args.names and len(args.names) != len(args.run_dirs):
        print("error: give one --names entry per run folder", file=sys.stderr)
        return 2
    samples = load_dataset(args.dataset)
    names = args.names or [None] * len(args.run_dirs)
    scores = [score_run(d, samples, unranked=args.unranked, ks=tuple(args.k), name=n)
              for d, n in zip(args.run_dirs, names, strict=True)]
    subsets = subsets_present(scores) if args.subset == "each" else [args.subset]
    parts = []
    for subset in subsets:
        table = comparison_table(scores, tuple(args.k), subset=subset, fmt=args.format)
        parts.append(table if len(subsets) == 1 else
                     (f"### {subset}\n\n{table}" if args.format == "md" else f"% --- {subset}\n{table}"))
    text = "\n".join(parts)
    for score in scores:
        if score.missing:
            print(f"note: {score.name} has no report for {len(score.missing)} contract(s)", file=sys.stderr)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"Wrote {args.out}", file=sys.stderr)
    else:
        print(text, end="")
    return 0


def cmd_static(args: argparse.Namespace) -> int:
    from .tools.static import summarize_for_agent
    from .tools.static_cache import open_static_cache
    from .tools.workspace import ContractWorkspace

    ws = ContractWorkspace.load(args.contract)  # so imports and remappings work here too
    ws.static_cache = open_static_cache(None, not args.no_static_cache)
    for tool in args.tools:
        run = ws.static(tool)
        print(run.model_dump_json(indent=2) if args.json else summarize_for_agent(run, max_items=100))
    return 0


def cmd_doctor(_: argparse.Namespace) -> int:
    from .tools.static import tool_available

    checks = {
        "slither": tool_available("slither"),
        "mythril (myth)": tool_available("myth"),
        "solc-select": tool_available("solc-select"),
        "ANTHROPIC_API_KEY set": bool(os.environ.get("ANTHROPIC_API_KEY")),
        "OPENAI_API_KEY set": bool(os.environ.get("OPENAI_API_KEY")),
        "DEEPSEEK_API_KEY set": bool(os.environ.get("DEEPSEEK_API_KEY")),
    }
    for name, ok in checks.items():
        print(f"[{'ok' if ok else '--'}] {name}")
    if not checks["ANTHROPIC_API_KEY set"]:
        print("Note: Claude can also authenticate with `ant auth login` (no key needed).")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from .web import serve

    try:
        return serve(args.port, args.root, cache_dir=args.cache_dir, static_cache=not args.no_static_cache,
                     open_browser=args.open)
    except OSError as exc:
        print(f"error: can't listen on port {args.port}: {exc.strerror}", file=sys.stderr)
        return 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aptchecker", description="Multi-agent LLM auditor for Solidity contracts")
    p.add_argument("--version", action="version", version=f"aptchecker {__version__}")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("audit", help="audit one or more contracts")
    a.add_argument("contracts", nargs="+", help=".sol files or folders (imports are followed)")
    a.add_argument("--out", default="aptchecker-report")
    a.add_argument("--format", nargs="+", default=["json", "md"], choices=["json", "md", "html", "sarif"])
    a.add_argument("--print", action="store_true", help="also print the Markdown report")
    a.add_argument("--fail-on", default=None, choices=["critical", "high", "medium", "low"],
                   help="exit with status 1 if a finding at this severity or above isn't rejected by the critic")
    a.add_argument("--baseline", default=None, metavar="REPORT",
                   help="earlier JSON report (or a folder of them): findings already in it are marked as known and "
                        "don't count for --fail-on")
    a.add_argument("--static-only", action="store_true",
                   help="no model, no API key: just the static analyzers and the injection scan")
    a.add_argument("--progress", action=argparse.BooleanOptionalAction, default=None,
                   help="print what the agents are doing (default: only in a terminal)")
    _add_audit_options(a)
    a.set_defaults(func=cmd_audit)

    w = sub.add_parser("serve", help="open the web UI (only reachable from this machine)")
    w.add_argument("--port", type=int, default=8765)
    w.add_argument("--root", default="aptchecker-report/web", help="folder where audits and their sources are kept")
    w.add_argument("--cache-dir", default=None, help="reuse finished agent runs from this folder")
    _add_static_cache_option(w)
    w.add_argument("--open", action="store_true", help="open the page in your browser")
    w.set_defaults(func=cmd_serve)

    b = sub.add_parser("bench", help="audit every contract of a labelled dataset")
    b.add_argument("--dataset", default="data")
    b.add_argument("--out", required=True)
    b.add_argument("--jobs", type=int, default=4)
    b.add_argument("--limit", type=int, default=0)
    b.add_argument("--only", nargs="*", default=[])
    b.add_argument("--overwrite", action="store_true")
    _add_audit_options(b)
    b.set_defaults(func=cmd_bench)

    e = sub.add_parser("eval", help="score a bench run against the labels")
    e.add_argument("run_dir")
    e.add_argument("--dataset", default="data")
    e.add_argument("--k", nargs="+", type=int, default=[1, 3, 5])
    e.add_argument("--unranked", action="store_true", help="score auditor output in original order (no critic/ranker)")
    e.set_defaults(func=cmd_eval)

    c = sub.add_parser("compare", help="put several bench runs side by side (Markdown or LaTeX table)")
    c.add_argument("run_dirs", nargs="+")
    c.add_argument("--names", nargs="+", default=[], help="row labels, one per run folder")
    c.add_argument("--dataset", default="data")
    c.add_argument("--k", nargs="+", type=int, default=[1, 3, 5])
    c.add_argument("--subset", default="all", help="all, swc, cve, solidifi, or 'each' for one table per subset")
    c.add_argument("--format", default="md", choices=["md", "latex"])
    c.add_argument("--unranked", action="store_true", help="use the auditors' own order (no critic/ranker)")
    c.add_argument("--out", default=None, help="write the table to a file instead of stdout")
    c.set_defaults(func=cmd_compare)

    s = sub.add_parser("static", help="run the static analyzers only")
    s.add_argument("contract")
    s.add_argument("--tools", nargs="+", default=list(DEFAULT_STATIC_TOOLS), choices=list(STATIC_TOOLS))
    s.add_argument("--json", action="store_true")
    _add_static_cache_option(s)
    s.set_defaults(func=cmd_static)

    d = sub.add_parser("doctor", help="check which tools and credentials are available")
    d.set_defaults(func=cmd_doctor)
    return p


def main(argv: list[str] | None = None) -> int:
    _load_env()
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING, format="%(levelname)s %(message)s")
    try:
        return args.func(args)
    except LLMError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
