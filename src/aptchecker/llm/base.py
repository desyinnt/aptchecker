"""What a provider has to implement.

Sessions keep the chat in the provider's own format, so things like Claude's
thinking blocks get sent back untouched.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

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
    # temperature only goes to models that accept it; effort is Claude-only
    max_tokens: int = 32000
    temperature: Optional[float] = None
    effort: Optional[str] = "high"


class LLMError(RuntimeError):
    pass


class ChatSession(ABC):
    def __init__(self) -> None:
        self.usage = TokenUsage()
        self.on_reply_start: Callable[[], None] | None = None  # called when a reply starts to arrive

    def _reply_started(self) -> None:
        if self.on_reply_start is not None:
            self.on_reply_start()

    @abstractmethod
    def add_user(self, text: str, shared: str = "") -> None:
        """`shared` goes before `text`: the part other agents send too, word for word, so it can be cached."""

    @abstractmethod
    def add_tool_results(self, results: list[ToolResult], note: str | None = None) -> None:
        """All results go into one message; `note` is an optional extra line for the model."""

    @abstractmethod
    def send(self) -> AssistantTurn: ...


class LLMProvider(ABC):
    name: str = "base"
    # True if parallel requests can only reuse a common beginning once the first reply has started
    warm_up_first: bool = False

    def __init__(self, model: str):
        self.model = model

    @abstractmethod
    def start(self, system: str, tools: list[ToolSpec], gen: GenerationConfig) -> ChatSession: ...

    def describe(self) -> str:
        return f"{self.name}:{self.model}"
