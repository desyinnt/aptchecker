"""The handle on a running audit: progress out, cancel and token budget in."""

from __future__ import annotations

import logging
import threading
from typing import Any, Callable

from .models import TokenUsage

log = logging.getLogger("aptchecker")

EventSink = Callable[[str, dict[str, Any]], None]


def billable_tokens(usage: TokenUsage) -> int:
    # cache reads are left out: they cost next to nothing and would dominate the count in long loops
    return usage.input_tokens + usage.cache_creation_input_tokens + usage.output_tokens


class RunControl:
    """Shared by all agents of one audit, which run in parallel, hence the lock."""

    def __init__(self, on_event: EventSink | None = None, token_budget: int | None = None):
        self.token_budget = token_budget
        self._on_event = on_event
        self._spent = 0
        self._lock = threading.Lock()
        self._cancelled = threading.Event()

    def emit(self, kind: str, **data: Any) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event(kind, data)
        except Exception:  # a broken progress display must not take the audit down
            log.exception("progress callback failed on %r", kind)

    def cancel(self) -> None:
        self._cancelled.set()

    @property
    def cancelled(self) -> bool:
        return self._cancelled.is_set()

    def charge(self, tokens: int) -> None:
        with self._lock:
            self._spent += tokens

    @property
    def spent(self) -> int:
        return self._spent

    @property
    def over_budget(self) -> bool:
        return self.token_budget is not None and self._spent >= self.token_budget
