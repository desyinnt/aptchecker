"""Audits started from the web UI: checking the upload, running it, keeping it on disk.

Every audit gets its own folder, so the history survives a restart:

    <root>/<id>/src/...       the uploaded files
    <root>/<id>/report.json   the finished report
    <root>/<id>/meta.json     name, settings, status
"""

from __future__ import annotations

import functools
import json
import logging
import re
import secrets
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..control import RunControl
from ..gate import audit_failed
from ..llm import PROVIDERS, LLMProvider, get_provider
from ..models import AuditReport
from ..pipeline import AuditConfig, audit_contract
from ..prompts import LENSES
from ..tools.static import DEFAULT_STATIC_TOOLS, STATIC_TOOLS

log = logging.getLogger("aptchecker.web")

ID_PATTERN = re.compile(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{6}")
_SEGMENT = re.compile(r"[\w@][\w@.+ ()-]*")
_CONFIG_FILES = {"remappings.txt", "foundry.toml"}  # not Solidity, but needed to resolve imports
MAX_FILES = 400
MAX_TOTAL_CHARS = 2_000_000
EFFORTS = ("low", "medium", "high", "xhigh", "max")
FINISHED = ("done", "failed", "cancelled", "interrupted")


def check_files(raw: Any) -> dict[str, str]:
    """Validate an upload. Names become paths below the audit's folder, so they're checked strictly."""
    if not isinstance(raw, list) or not raw:
        raise ValueError("Add at least one .sol file.")
    if len(raw) > MAX_FILES:
        raise ValueError(f"Too many files ({len(raw)}); the limit is {MAX_FILES}.")
    files: dict[str, str] = {}
    for item in raw:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not isinstance(
                item.get("content"), str):
            raise ValueError("Each file needs a name and its text.")
        name = item["name"].replace("\\", "/").strip()
        parts = name.split("/")
        if len(name) > 200 or not all(_SEGMENT.fullmatch(part) for part in parts):
            raise ValueError(f"Can't use {name[:80]!r} as a file name.")
        if not name.endswith(".sol") and parts[-1] not in _CONFIG_FILES:
            raise ValueError(f"{name!r} is not a .sol file.")
        if name.casefold() in {known.casefold() for known in files}:  # macOS and Windows would merge them
            raise ValueError(f"{name!r} is there twice.")
        files[name] = item["content"]
    if any(other.startswith(name + "/") for name in files for other in files):
        raise ValueError("One of the files has the same name as a folder.")
    if sum(map(len, files.values())) > MAX_TOTAL_CHARS:
        raise ValueError(f"That's more than {MAX_TOTAL_CHARS:,} characters of source.")
    return files


def _pick(options: dict, key: str, allowed: tuple, default: Any) -> Any:
    value = options.get(key, default)
    if value not in allowed:
        raise ValueError(f"{key} has to be one of {', '.join(map(str, allowed))}.")
    return value


def _number(options: dict, key: str, low: int, high: int, default: int | None) -> int | None:
    value = options.get(key, default)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError(f"{key} has to be a whole number from {low:,} to {high:,}.")
    return value


def config_from_options(options: Any, cache_dir: str | None = None, static_cache: bool | None = None) -> AuditConfig:
    """Settings the page may choose. Anything else, like the API base URL, stays with whoever starts the server."""
    if not isinstance(options, dict):
        raise ValueError("options has to be an object.")
    tools = options.get("static_tools", list(DEFAULT_STATIC_TOOLS))
    if not isinstance(tools, list) or not set(map(str, tools)) <= set(STATIC_TOOLS):
        raise ValueError(f"static_tools can only contain {', '.join(STATIC_TOOLS)}.")
    mode = _pick(options, "mode", ("static", "agents"), "static")
    if mode == "static" and not tools:
        raise ValueError("Pick at least one analyzer.")
    model = options.get("model") or None
    if model is not None and (not isinstance(model, str) or not re.fullmatch(r"[\w.:/@-]{1,100}", model)):
        raise ValueError("That doesn't look like a model id.")
    return AuditConfig(
        provider=_pick(options, "provider", PROVIDERS, "anthropic"), model=model,
        num_auditors=_number(options, "auditors", 1, len(LENSES), 2) or 1,
        static_tools=tuple(tools), static_mode="agent" if tools else "off", static_candidates=bool(tools),
        use_critic=bool(options.get("critic", True)), effort=_pick(options, "effort", EFFORTS, "high"),
        token_budget=_number(options, "token_budget", 1_000, 100_000_000, None),
        second_look=bool(options.get("second_look", False)),
        static_only=mode == "static", cache_dir=cache_dir, static_cache=static_cache)


@dataclass
class Job:
    id: str
    name: str  # the audited file, relative to src/
    created: float
    options: dict
    status: str = "queued"  # queued | running | done | failed | cancelled | interrupted
    error: str | None = None
    counts: dict[str, int] = field(default_factory=dict)  # findings per severity, for the history list
    events: list[dict] = field(default_factory=list)
    control: RunControl | None = None
    started: float = 0.0

    def summary(self) -> dict:
        return {"id": self.id, "name": self.name, "created": self.created, "status": self.status,
                "error": self.error, "counts": self.counts, "options": self.options}


class JobStore:
    def __init__(self, root: str | Path, *, provider_factory: Callable[..., LLMProvider] = get_provider,
                 cache_dir: str | None = None, static_cache: bool | None = None, workers: int = 2):
        self.root = Path(root).resolve()
        self._provider_factory = provider_factory
        self._cache_dir = cache_dir
        self._static_cache = static_cache
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="audit")
        self._lock = threading.Lock()
        self._jobs: dict[str, Job] = {}
        self._load()

    def _load(self) -> None:
        for meta in sorted(self.root.glob("*/meta.json")):
            if not ID_PATTERN.fullmatch(meta.parent.name):
                continue
            try:
                data = json.loads(meta.read_text(encoding="utf-8"))
                job = Job(id=meta.parent.name, name=data["name"], created=data["created"], options=data["options"],
                          status=data["status"], error=data.get("error"), counts=data.get("counts", {}))
            except (OSError, ValueError, KeyError, TypeError):
                log.warning("skipping unreadable %s", meta)
                continue
            if job.status not in FINISHED:
                job.status = "interrupted"  # the server was stopped while it ran
            self._jobs[job.id] = job

    def folder(self, job: Job) -> Path:
        return self.root / job.id

    def _save(self, job: Job, **changes: Any) -> None:
        path = self.folder(job) / "meta.json"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(job.summary() | changes, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(path)

    def submit(self, files: Any, main: Any, options: Any) -> Job:
        checked = check_files(files)
        if not isinstance(main, str) or main not in checked or not main.endswith(".sol"):
            raise ValueError("Pick the .sol file to audit.")
        cfg = config_from_options(options, self._cache_dir, self._static_cache)
        shown = {"mode": "static" if cfg.static_only else "agents", "provider": cfg.provider, "model": cfg.model,
                 "auditors": cfg.num_auditors, "critic": cfg.use_critic, "static_tools": list(cfg.static_tools),
                 "effort": cfg.effort, "token_budget": cfg.token_budget, "second_look": cfg.second_look}
        job = Job(id=time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3), name=main, created=time.time(),
                  options=shown)
        job.control = RunControl(functools.partial(self._record, job), token_budget=cfg.token_budget)
        src = self.folder(job) / "src"
        for name, content in checked.items():
            path = src / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        self._save(job)
        with self._lock:
            self._jobs[job.id] = job
        self._pool.submit(self._run, job, cfg)
        return job

    def _record(self, job: Job, kind: str, data: dict) -> None:
        with self._lock:
            job.events.append({"kind": kind, "at": round(time.time() - job.started, 1), **data})

    def _run(self, job: Job, cfg: AuditConfig) -> None:
        control = job.control
        job.started = time.time()
        status, error = "cancelled", None
        try:
            if control.cancelled:
                return
            job.status = "running"
            self._save(job)
            src = self.folder(job) / "src"
            provider = None if cfg.static_only else self._provider_factory(cfg.provider, cfg.model)
            report = audit_contract(src / job.name, cfg, provider, control=control, confine_to=src)
            report.contract = job.name  # not the absolute path: reports get shared
            (self.folder(job) / "report.json").write_text(report.model_dump_json(indent=2), encoding="utf-8")
            for r in report.ranked:
                job.counts[r.finding.severity] = job.counts.get(r.finding.severity, 0) + 1
            if audit_failed(report) and not control.cancelled:
                # e.g. no API key: there is a report, but nothing looked at the contract
                status, error = "failed", "; ".join(dict.fromkeys(report.errors))
            elif not control.cancelled:
                status = "done"
        except Exception as exc:  # whatever went wrong, the page should say so instead of waiting forever
            log.exception("audit %s failed", job.id)
            status, error = "failed", f"{type(exc).__name__}: {exc}"
        finally:
            # saved first: whoever sees a finished job may restart the server or delete the folder right away
            try:
                self._save(job, status=status, error=error)
            except OSError:
                log.exception("could not save the result of audit %s", job.id)
            job.error, job.status = error, status

    def get(self, job_id: str) -> Job | None:
        return self._jobs.get(job_id)

    def list(self) -> list[Job]:
        with self._lock:
            return sorted(self._jobs.values(), key=lambda j: j.created, reverse=True)

    def events(self, job: Job, after: int = 0) -> list[dict]:
        with self._lock:
            return job.events[after:]

    def report(self, job: Job) -> AuditReport | None:
        path = self.folder(job) / "report.json"
        if job.status not in FINISHED or not path.exists():
            return None
        return AuditReport.model_validate_json(path.read_text(encoding="utf-8"))

    def sources(self, job: Job) -> dict[str, str]:
        src = self.folder(job) / "src"
        return {p.relative_to(src).as_posix(): p.read_text(encoding="utf-8", errors="replace")
                for p in sorted(src.rglob("*.sol")) if p.is_file()}

    def cancel(self, job: Job) -> None:
        if job.control and job.status not in FINISHED:
            job.control.cancel()

    def delete(self, job: Job) -> None:
        if job.status not in FINISHED:
            raise ValueError("Stop the audit first.")
        with self._lock:
            self._jobs.pop(job.id, None)
        shutil.rmtree(self.folder(job), ignore_errors=True)

    def close(self) -> None:
        for job in self.list():
            self.cancel(job)
        self._pool.shutdown(wait=False, cancel_futures=True)
