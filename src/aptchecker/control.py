"""The handle on a running audit: progress out, cancel and token budget in."""

from __future__ import annotations

import logging
import threading
import time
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


class WarmUp:
    """Lets one of several parallel agents go first, so the others can reuse the prompt it cached.

    Their requests start with the same tools, system prompt and contract, but the API can only read that back
    from its cache once the first reply has started. Whoever gets here first leads; the rest wait for `done`,
    and stop waiting when the audit is cancelled or `limit` seconds are over. Going too early only costs money.
    """

    def __init__(self, limit: float = 30.0):
        self.limit = limit
        self._lock = threading.Lock()
        self._led = False
        self._done = threading.Event()

    def enter(self, control: RunControl) -> bool:
        """True for the leader, who has to call `done` in the end, whatever happens. False after waiting."""
        with self._lock:
            leads, self._led = not self._led, True
        if not leads:
            deadline = time.monotonic() + self.limit
            while not control.cancelled and time.monotonic() < deadline and not self._done.wait(0.1):
                pass
        return leads

    def done(self) -> None:
        self._done.set()
