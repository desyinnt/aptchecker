"""Keep finished agent runs on disk so they can be reused.

The key covers everything that goes into a run: provider and model, generation
settings, system prompt, task, every loaded source file, tool definitions and the
turn limit. Change any of it and you get a fresh run.

Two things this buys:
  * re-running a benchmark after a crash or a config typo costs nothing, and
  * ablations stay controlled: `--no-critic` reuses the exact auditor output of the
    full run instead of drawing a new (different) sample from the model.

Runs that ended in an error are never stored.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import secrets
from pathlib import Path

from .llm.base import ChatSession, GenerationConfig, LLMProvider, ToolSpec

log = logging.getLogger("aptchecker")

CACHE_VERSION = 1


class DiskCache:
    """One JSON file per entry. Also used for the static tools, see tools/static_cache.py."""

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def key(self, **parts) -> str:
        blob = json.dumps({"v": CACHE_VERSION, **parts}, sort_keys=True, ensure_ascii=False, default=str)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def _path(self, key: str) -> Path:
        return self.root / key[:2] / f"{key}.json"

    def get(self, key: str) -> dict | None:
        path = self._path(key)
        if not path.exists():
            return None
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return None  # a half-written or corrupted entry is just a miss
        return value if isinstance(value, dict) else None

    def put(self, key: str, value: dict) -> None:
        path = self._path(key)
        tmp = path.with_suffix(f".{secrets.token_hex(4)}.tmp")  # two runs may be writing the same entry
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
            tmp.replace(path)  # atomic, so parallel runs never see a partial file
        except OSError as exc:  # disk full, read-only folder: no reason to lose the audit
            log.warning("could not write to the cache: %s", exc)
            with contextlib.suppress(OSError):
                tmp.unlink()


class AgentCache(DiskCache):
    """Finished agent runs."""


class CachedProvider(LLMProvider):
    """Wraps a provider and carries the cache; run_agent checks for it."""

    def __init__(self, inner: LLMProvider, cache: AgentCache):
        super().__init__(inner.model)
        self.inner = inner
        self.cache = cache
        self.name = inner.name
        self.warm_up_first = inner.warm_up_first

    def start(self, system: str, tools: list[ToolSpec], gen: GenerationConfig) -> ChatSession:
        return self.inner.start(system, tools, gen)

    def describe(self) -> str:
        return self.inner.describe()
