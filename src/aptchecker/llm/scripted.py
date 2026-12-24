"""Fake provider for tests: a policy function decides every reply.

policy(role, system, transcript) -> AssistantTurn. role is "auditor" or "critic",
guessed from which submit tool the session was given.
"""

from __future__ import annotations

import itertools
from typing import Callable

from .base import AssistantTurn, ChatSession, GenerationConfig, LLMProvider, ToolResult, ToolSpec

Policy = Callable[[str, str, list[dict]], AssistantTurn]


class ScriptedSession(ChatSession):
    _ids = itertools.count(1)

    def __init__(self, policy: Policy, role: str, system: str):
        super().__init__()
        self._policy = policy
        self.role = role
        self.system = system
        self.transcript: list[dict] = []

    def add_user(self, text: str, shared: str = "") -> None:
        self.transcript.append({"type": "user", "text": f"{shared}\n\n{text}" if shared else text})

    def add_tool_results(self, results: list[ToolResult], note: str | None = None) -> None:
        for r in results:
            self.transcript.append({"type": "tool_result", "call_id": r.call_id, "content": r.content,
                                    "is_error": r.is_error})
        if note:
            self.transcript.append({"type": "user", "text": note})

    def send(self) -> AssistantTurn:
        self.usage.requests += 1
        turn = self._policy(self.role, self.system, self.transcript)
        self._reply_started()
        for call in turn.tool_calls:
            if not call.id:
                call.id = f"call_{next(self._ids)}"
        self.transcript.append({"type": "assistant", "text": turn.text,
                                "tool_calls": [(c.name, c.arguments) for c in turn.tool_calls]})
        return turn


class ScriptedProvider(LLMProvider):
    name = "scripted"

    def __init__(self, policy: Policy, model: str = "scripted-v1"):
        super().__init__(model)
        self._policy = policy
        self.sessions: list[ScriptedSession] = []

    def start(self, system: str, tools: list[ToolSpec], gen: GenerationConfig) -> ChatSession:
        names = {t.name for t in tools}
        role = "critic" if "submit_reviews" in names else "auditor" if "submit_findings" in names else "other"
        session = ScriptedSession(self._policy, role, system)
        self.sessions.append(session)
        return session
