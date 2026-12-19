"""Provider-neutral interface for a tool-using chat session.

Each provider keeps the conversation in its own native format (so provider
features such as Claude's thinking blocks are passed back unchanged) and exposes
the same small surface to the agents: add a user message, send, add tool results.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional

from ..models import TokenUsage


@dataclass
class ToolSpec:
    name: str
    description: str
    input_schema: dict


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    parse_error: Optional[str] = None


@dataclass
class ToolResult:
    call_id: str
    content: str
    is_error: bool = False


@dataclass
class AssistantTurn:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    # end_turn | tool_use | max_tokens | refusal | other
    stop_reason: str = "end_turn"
    refusal_category: Optional[str] = None


@dataclass
class GenerationConfig:
    """Per-role generation settings.

    ``temperature`` is only sent to providers/models that accept it (Claude's
    current models do not take sampling parameters); ``effort`` is only sent to
    Anthropic models that support it.
    """

    max_tokens: int = 32000
    temperature: Optional[float] = None
    effort: Optional[str] = "high"


class LLMError(RuntimeError):
    pass


class ChatSession(ABC):
    def __init__(self) -> None:
        self.usage = TokenUsage()

    @abstractmethod
    def add_user(self, text: str) -> None: ...

    @abstractmethod
    def add_tool_results(self, results: list[ToolResult], note: str | None = None) -> None:
        """Append tool results (all of them in one message) and optionally a short user note."""

    @abstractmethod
    def send(self) -> AssistantTurn: ...


class LLMProvider(ABC):
    name: str = "base"

    def __init__(self, model: str):
        self.model = model

    @abstractmethod
    def start(self, system: str, tools: list[ToolSpec], gen: GenerationConfig) -> ChatSession: ...

    def describe(self) -> str:
        return f"{self.name}:{self.model}"
