"""The whole audit: static tools -> auditors -> critic -> ranker."""

from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from .agents import second_look
from .agents.auditor import run_auditor
from .agents.claims import check_claims
from .agents.critic import run_critic
from .agents.ranker import RankerConfig, needs_review, rank
from .cache import AgentCache, CachedProvider
from .control import RunControl, WarmUp
from .llm import GenerationConfig, LLMProvider, get_provider
from .models import AuditReport, Finding, TokenUsage
from .prompts import LENSES
from .tools.facts import facts_for
from .tools.injection import injection_note, scan_files
from .tools.locate import home
from .tools.static import DEFAULT_STATIC_TOOLS, tool_available
from .tools.static_cache import open_static_cache
from .tools.textscan import GaveUp
from .tools.workspace import ContractWorkspace

log = logging.getLogger("aptchecker")

_STATIC_EXECUTABLE = {"builtin": None, "slither": "slither", "mythril": "myth"}  # None: nothing to install


@dataclass
class AuditConfig:
    provider: str = "anthropic"
    model: str | None = None
    base_url: str | None = None
    lenses: tuple[str, ...] = ("generalist", "economic", "low_level")
    num_auditors: int = 2
    top_k: int = 5
    static_tools: tuple[str, ...] = DEFAULT_STATIC_TOOLS
    static_mode: str = "agent"  # agent: tools the auditors may call | prompt: results pasted in | off
    static_candidates: bool = True  # also pass raw static findings to the critic (as APTChecker v1 did)
    injection_scan: bool = True  # flag comments/strings aimed at LLM reviewers, and warn the auditors
    second_look: bool = False  # one more auditor for risky functions nobody mentioned (agents/second_look.py)
    use_critic: bool = True
    critic_batch_size: int = 20
    max_turns: int = 16
    max_tokens: int = 32000
    effort: str | None = "high"
    cache_dir: str | None = None  # reuse finished agent runs from this folder (see cache.py)
    static_cache: bool | None = None  # reuse slither/mythril results too; None: only if there is a cache_dir
    token_budget: int | None = None  # soft limit per contract; agents over it get one last turn to submit
    static_only: bool = False  # no model at all: static tools and the injection scan
    auditor_temperature: float = 0.7  # only used by providers that accept sampling parameters
    critic_temperature: float = 0.0
    ranker: RankerConfig = field(default_factory=RankerConfig)
    static_options: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["lenses"] = list(self.lenses)
        data["static_tools"] = list(self.static_tools)
        return data


def _available_static(cfg: AuditConfig, errors: list[str]) -> list[str]:
    if cfg.static_mode == "off" and not cfg.static_candidates:
        return []
    tools = []
    for tool in cfg.static_tools:
        if tool not in _STATIC_EXECUTABLE:
            errors.append(f"unknown static tool {tool!r}")
        elif _STATIC_EXECUTABLE[tool] is None or tool_available(_STATIC_EXECUTABLE[tool]):
            tools.append(tool)
        else:
            errors.append(f"{tool} is not installed; continuing without it")
    return tools


def _warm_up(provider: LLMProvider | None, agents: int) -> WarmUp | None:
    return WarmUp() if provider is not None and provider.warm_up_first and agents > 1 else None


def _try(errors: list[str], name: str, step: Callable, *args: Any) -> Any:
    """Run a step the audit can do without: a source it trips over shouldn't cost the agents' work."""
    try:
        return step(*args)
    except GaveUp as exc:
        errors.append(f"{name}: {exc}")
    except Exception as exc:
        log.exception("%s failed", name)
        errors.append(f"{name}: {type(exc).__name__}: {exc}")
    return None


def audit_contract(path: str | Path, cfg: AuditConfig | None = None, provider: LLMProvider | None = None, *,
                   control: RunControl | None = None, confine_to: str | Path | None = None) -> AuditReport:
    """Audit one contract. `control` reports progress and can cancel; `confine_to` keeps imports in a folder."""
    cfg = cfg or AuditConfig()
    started = time.time()
    if not cfg.static_only:
        provider = provider or get_provider(cfg.provider, cfg.model, base_url=cfg.base_url)
        if cfg.cache_dir and not isinstance(provider, CachedProvider):
            provider = CachedProvider(provider, AgentCache(cfg.cache_dir))
    control = control or RunControl()
    if control.token_budget is None:
        control.token_budget = cfg.token_budget
    ws = ContractWorkspace.load(path, cfg.static_options, confine_to=confine_to)
    ws.on_event = control.emit
    ws.stop = lambda: control.cancelled
    ws.static_cache = open_static_cache(cfg.cache_dir, cfg.static_cache)
    errors: list[str] = []
    static_tools = _available_static(cfg, errors)
    agent_static = static_tools if cfg.static_mode in ("agent", "prompt") else []
    flagged = scan_files(ws.files) if cfg.injection_scan else []
    notes = [injection_note(flagged, ws.shown_names)] if flagged else None

    lenses = [LENSES[cfg.lenses[i % len(cfg.lenses)]] for i in range(max(1, cfg.num_auditors))]
    if cfg.static_only:
        lenses = []
    auditor_gen = GenerationConfig(max_tokens=cfg.max_tokens, temperature=cfg.auditor_temperature, effort=cfg.effort)
    critic_gen = GenerationConfig(max_tokens=cfg.max_tokens, temperature=cfg.critic_temperature, effort=cfg.effort)
    control.emit("start", contract=ws.path.name, files=list(ws.files), unresolved=ws.unresolved_imports,
                 auditors=[f"auditor:{lens.id}" for lens in lenses], static=static_tools,
                 critic=cfg.use_critic and not cfg.static_only, flagged=len(flagged))

    # If we need static output anyway (critic, prompt or static-only mode), start it now. Runs
    # are cached, so an auditor asking for the same tool meanwhile just waits for it.
    prestart = static_tools if (cfg.static_candidates or cfg.static_only or cfg.static_mode == "prompt") else []
    warm_up = _warm_up(provider, len(lenses))
    with ThreadPoolExecutor(max_workers=max(1, len(lenses) + len(prestart))) as pool:
        static_futures = [pool.submit(ws.static, t) for t in prestart]
        auditor_futures = [pool.submit(run_auditor, provider, ws, lens, top_k=cfg.top_k,
                                       static_tools=agent_static, static_mode=cfg.static_mode,
                                       gen=auditor_gen, max_turns=cfg.max_turns, notes=notes,
                                       control=control, warm_up=warm_up) for lens in lenses]
        audits = [f.result() for f in auditor_futures]
        for f in static_futures:
            f.result()

    candidates: list[Finding] = []
    traces = []
    for findings, trace in audits:
        traces.append(trace)
        if trace.error:
            errors.append(f"{trace.agent}: {trace.error}")
        candidates.extend(findings)
    static_runs = ws.static_runs()
    for run in static_runs:
        if not run.ok:
            errors.append(f"{run.tool}: {run.error}")
        elif cfg.static_candidates or cfg.static_only:
            candidates.extend(run.findings)
    facts = _try(errors, "code facts", facts_for, ws)
    if cfg.second_look and facts and any(t.error is None for t in traces):
        lens = _try(errors, "second look", second_look.lens_for, facts, candidates, traces)
        if lens:
            findings, trace = run_auditor(provider, ws, lens, top_k=cfg.top_k, static_tools=agent_static,
                                          static_mode=cfg.static_mode, gen=auditor_gen, max_turns=cfg.max_turns,
                                          notes=notes, control=control)
            traces.append(trace)
            if trace.error:
                errors.append(f"{trace.agent}: {trace.error}")
            candidates.extend(findings)
    candidates.extend(flagged)
    for i, f in enumerate(candidates, 1):
        f.id = f"F{i}"
    if facts:
        _try(errors, "claim check", check_claims, candidates, facts)

    to_review = [f for f in candidates if needs_review(f)] if cfg.use_critic and not cfg.static_only else []
    reviews = []
    if to_review:
        batches = [to_review[i:i + cfg.critic_batch_size] for i in range(0, len(to_review), cfg.critic_batch_size)]
        warm_up = _warm_up(provider, len(batches))
        with ThreadPoolExecutor(max_workers=len(batches)) as pool:
            futures = [pool.submit(run_critic, provider, ws, batch, gen=critic_gen, max_turns=cfg.max_turns,
                                   name=f"critic:{n}" if len(batches) > 1 else "critic", control=control,
                                   warm_up=warm_up)
                       for n, batch in enumerate(batches, 1)]
            for fut in futures:
                batch_reviews, trace = fut.result()
                reviews.extend(batch_reviews)
                traces.append(trace)
                if trace.error:
                    errors.append(f"{trace.agent}: {trace.error}")

    if to_review:
        reviewed = {r.finding_id for r in reviews}
        missing = [f.id for f in to_review if f.id not in reviewed]
        if missing:
            errors.append(f"critic did not review {len(missing)} candidate(s): {', '.join(missing[:20])}; "
                          "they are ranked by claimed severity")

    ranked = rank(candidates, reviews, cfg.ranker, home=lambda f: home(f, ws))
    usage = TokenUsage()
    for t in traces:
        usage.add(t.usage)
    control.emit("done", candidates=len(candidates), ranked=len(ranked), errors=len(errors))
    return AuditReport(contract=str(ws.path), provider=provider.name if provider else "none",
                       model=provider.model if provider else "static-only", config=cfg.to_dict(),
                       static_runs=static_runs, candidates=candidates, reviews=reviews, ranked=ranked,
                       traces=traces, usage=usage, duration_s=round(time.time() - started, 2), errors=errors)
