"""Claude, through the official anthropic SDK."""

from __future__ import annotations

import json
import os

from .base import (AssistantTurn, ChatSession, GenerationConfig, LLMError, LLMProvider, ToolCall, ToolResult,
                   ToolSpec)

FALLBACK_BETA = "server-side-fallback-2026-07-01"
# Security prompts sometimes trip a safety classifier. With `fallbacks` the API retries on
# another model instead of just refusing. Haiku doesn't support it.
_FALLBACK_PREFIXES = ("claude-opus-5", "claude-sonnet-5-5", "claude-sonnet-5-6", "claude-fable-5")
# models that take output_config.effort
_EFFORT_PREFIXES = ("claude-opus-4-5", "claude-opus-4-6", "claude-opus-4-7", "claude-opus-4-8", "claude-opus-5",
                    "claude-sonnet-4-6", "claude-sonnet-5", "claude-haiku-5", "claude-fable", "claude-mythos")

# If the first model is stopped in the middle of a stream, its blocks stay in the reply, before a `fallback` block.
# These must not be sent back, and its tool calls get no result:
# https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback/server-side-fallback/responses#send-the-turn-back
_DECLINED_BLOCKS = ("thinking", "redacted_thinking", "connector_text", "tool_use")

DEFAULT_ANTHROPIC_MODEL = "claude-opus-5-6"
# 5.6 needs 30-day data retention; organisations with zero retention that aren't exempt can still use this one
_NO_RETENTION_MODEL = "claude-opus-5-5"

_CACHE_HERE = {"type": "ephemeral"}


def _without_declined(content: list) -> list:
    """Drop what a declined model left behind. Its text and the `fallback` blocks stay where they are."""
    last = max((i for i, block in enumerate(content) if block.type == "fallback"), default=0)
    return [block for i, block in enumerate(content) if i >= last or block.type not in _DECLINED_BLOCKS]


def _attempts(usage) -> list:
    """The token counts of every model that ran. After a fallback, the totals in `usage` cover only the last one."""
    iterations = getattr(usage, "iterations", None) or []
    return iterations if any(i.type == "fallback_message" for i in iterations) else [usage]


class AnthropicSession(ChatSession):
    def __init__(self, client, model: str, system: str, tools: list[ToolSpec], gen: GenerationConfig,
                 use_fallbacks: bool):
        super().__init__()
        self._client = client
        self._model = model
        self._gen = gen
        self._use_fallbacks = use_fallbacks
        # The API allows four cache breakpoints. We use three: after the system prompt (the same for every
        # contract), after the shared part of the first message, and the automatic one at the end.
        self._system = [{"type": "text", "text": system, "cache_control": _CACHE_HERE}]
        self._tools = [{"name": t.name, "description": t.description, "input_schema": t.input_schema}
                       for t in tools]
        self.messages: list[dict] = []

    def add_user(self, text: str, shared: str = "") -> None:
        content: str | list[dict] = text
        if shared:
            content = [{"type": "text", "text": shared, "cache_control": _CACHE_HERE}, {"type": "text", "text": text}]
        self.messages.append({"role": "user", "content": content})

    def add_tool_results(self, results: list[ToolResult], note: str | None = None) -> None:
        content: list[dict] = [{"type": "tool_result", "tool_use_id": r.call_id, "content": r.content,
                                "is_error": r.is_error} for r in results]
        if note:
            content.append({"type": "text", "text": note})
        self.messages.append({"role": "user", "content": content})

    def _read(self, stream):
        next(stream, None)  # the first event: from here on, other requests can read what this one cached
        self._reply_started()
        return stream.get_final_message()

    def send(self) -> AssistantTurn:
        import anthropic

        # No temperature: current Claude models don't accept sampling params (that's why the
        # auditors differ by lens instead). Streaming keeps big max_tokens under the HTTP timeout.
        kwargs: dict = dict(model=self._model, max_tokens=self._gen.max_tokens, system=self._system,
                            messages=self.messages, cache_control=_CACHE_HERE)
        if self._tools:
            kwargs["tools"] = self._tools
        if self._gen.effort and self._model.startswith(_EFFORT_PREFIXES):
            kwargs["output_config"] = {"effort": self._gen.effort}
        try:
            if self._use_fallbacks:
                with self._client.beta.messages.stream(betas=[FALLBACK_BETA], fallbacks="default",
                                                       **kwargs) as stream:
                    message = self._read(stream)
            else:
                with self._client.messages.stream(**kwargs) as stream:
                    message = self._read(stream)
        except anthropic.AuthenticationError as exc:
            raise LLMError("Anthropic authentication failed: run `ant auth login` or set ANTHROPIC_API_KEY") from exc
        except TypeError as exc:  # what the SDK raises when it finds no credentials at all
            if "authentication" not in str(exc):
                raise
            raise LLMError("No Anthropic credentials found: run `ant auth login` or set ANTHROPIC_API_KEY") from exc
        except anthropic.NotFoundError as exc:
            raise LLMError(f"Unknown Anthropic model {self._model!r}") from exc
        except anthropic.RateLimitError as exc:
            raise LLMError("Anthropic rate limit still exceeded after retries") from exc
        except anthropic.APIStatusError as exc:
            hint = ""
            if exc.status_code == 400 and "data retention" in str(exc.message):
                hint = f" With zero data retention, try --model {_NO_RETENTION_MODEL}."
            raise LLMError(f"Anthropic API error {exc.status_code}: {exc.message}{hint}") from exc
        except anthropic.APIConnectionError as exc:
            raise LLMError(f"Cannot reach the Anthropic API: {exc}") from exc

        for usage in _attempts(message.usage):
            self.usage.input_tokens += usage.input_tokens or 0
            self.usage.output_tokens += usage.output_tokens or 0
            self.usage.cache_read_input_tokens += getattr(usage, "cache_read_input_tokens", 0) or 0
            self.usage.cache_creation_input_tokens += getattr(usage, "cache_creation_input_tokens", 0) or 0
        self.usage.requests += 1

        if message.stop_reason == "refusal":
            details = getattr(message, "stop_details", None)
            return AssistantTurn(stop_reason="refusal", refusal_category=getattr(details, "category", None))

        # apart from a declined model's blocks, the API wants the turn back unchanged, thinking included
        content = _without_declined(message.content)
        self.messages.append({"role": "assistant", "content": content})
        text_parts, calls = [], []
        for block in content:
            if block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                args = block.input
                if not isinstance(args, dict):
                    try:
                        args = json.loads(args)
                    except (TypeError, json.JSONDecodeError):
                        pass
                error = None if isinstance(args, dict) else "tool input was not a JSON object"
                calls.append(ToolCall(id=block.id, name=block.name, arguments={} if error else args,
                                      parse_error=error))
        stop = message.stop_reason if message.stop_reason in ("end_turn", "tool_use", "max_tokens") else "other"
        return AssistantTurn(text="\n".join(text_parts), tool_calls=calls, stop_reason=stop)


class AnthropicProvider(LLMProvider):
    name = "anthropic"
    warm_up_first = True

    def __init__(self, model: str | None = None, *, use_fallbacks: bool | None = None, max_retries: int = 4):
        import anthropic

        super().__init__(model or os.environ.get("APTCHECKER_MODEL") or DEFAULT_ANTHROPIC_MODEL)
        # picks up ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN or an `ant auth login` profile
        self._client = anthropic.Anthropic(max_retries=max_retries)
        self._use_fallbacks = (self.model.startswith(_FALLBACK_PREFIXES) if use_fallbacks is None
                               else use_fallbacks)

    def start(self, system: str, tools: list[ToolSpec], gen: GenerationConfig) -> ChatSession:
        return AnthropicSession(self._client, self.model, system, tools, gen, self._use_fallbacks)
