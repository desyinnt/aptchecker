"""Claude via the official Anthropic Python SDK (Messages API, manual tool loop).

Notes on the request shape (current Claude models):
* No ``temperature``: sampling parameters are not accepted by current models, so
  auditor diversity comes from different audit "lenses", not sampling.
* Adaptive thinking is on by default; depth is set with ``output_config.effort``.
* The assistant's content (including thinking blocks) is appended back verbatim.
* Streaming is used so large ``max_tokens`` values do not hit HTTP timeouts.
* For models that support it, server-side refusal fallback (``fallbacks="default"``)
  is enabled: security analysis can occasionally trip a safety classifier, and the
  fallback re-runs the request on Anthropic's recommended model instead of failing.
"""

from __future__ import annotations

import json
import os

from .base import (AssistantTurn, ChatSession, GenerationConfig, LLMError, LLMProvider, ToolCall, ToolResult,
                   ToolSpec)

FALLBACK_BETA = "server-side-fallback-2026-07-01"
# Models that accept the server-side `fallbacks` parameter (Haiku has no server-side fallback).
_FALLBACK_PREFIXES = ("claude-opus-5", "claude-sonnet-5-5", "claude-fable-5")
# Models that accept output_config.effort.
_EFFORT_PREFIXES = ("claude-opus-4-5", "claude-opus-4-6", "claude-opus-4-7", "claude-opus-4-8", "claude-opus-5",
                    "claude-sonnet-4-6", "claude-sonnet-5", "claude-haiku-5", "claude-fable", "claude-mythos")

DEFAULT_ANTHROPIC_MODEL = "claude-opus-5-5"


class AnthropicSession(ChatSession):
    def __init__(self, client, model: str, system: str, tools: list[ToolSpec], gen: GenerationConfig,
                 use_fallbacks: bool):
        super().__init__()
        self._client = client
        self._model = model
        self._gen = gen
        self._use_fallbacks = use_fallbacks
        self._system = [{"type": "text", "text": system}]
        self._tools = [{"name": t.name, "description": t.description, "input_schema": t.input_schema}
                       for t in tools]
        self.messages: list[dict] = []

    def add_user(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})

    def add_tool_results(self, results: list[ToolResult], note: str | None = None) -> None:
        content: list[dict] = [{"type": "tool_result", "tool_use_id": r.call_id, "content": r.content,
                                "is_error": r.is_error} for r in results]
        if note:
            content.append({"type": "text", "text": note})
        self.messages.append({"role": "user", "content": content})

    def send(self) -> AssistantTurn:
        import anthropic

        kwargs: dict = dict(model=self._model, max_tokens=self._gen.max_tokens, system=self._system,
                            messages=self.messages, cache_control={"type": "ephemeral"})
        if self._tools:
            kwargs["tools"] = self._tools
        if self._gen.effort and self._model.startswith(_EFFORT_PREFIXES):
            kwargs["output_config"] = {"effort": self._gen.effort}
        try:
            if self._use_fallbacks:
                with self._client.beta.messages.stream(betas=[FALLBACK_BETA], fallbacks="default",
                                                       **kwargs) as stream:
                    message = stream.get_final_message()
            else:
                with self._client.messages.stream(**kwargs) as stream:
                    message = stream.get_final_message()
        except anthropic.AuthenticationError as exc:
            raise LLMError("Anthropic authentication failed: run `ant auth login` or set ANTHROPIC_API_KEY") from exc
        except anthropic.NotFoundError as exc:
            raise LLMError(f"Unknown Anthropic model {self._model!r}") from exc
        except anthropic.RateLimitError as exc:
            raise LLMError("Anthropic rate limit still exceeded after retries") from exc
        except anthropic.APIStatusError as exc:
            raise LLMError(f"Anthropic API error {exc.status_code}: {exc.message}") from exc
        except anthropic.APIConnectionError as exc:
            raise LLMError(f"Cannot reach the Anthropic API: {exc}") from exc

        usage = message.usage
        self.usage.input_tokens += usage.input_tokens or 0
        self.usage.output_tokens += usage.output_tokens or 0
        self.usage.cache_read_input_tokens += getattr(usage, "cache_read_input_tokens", 0) or 0
        self.usage.cache_creation_input_tokens += getattr(usage, "cache_creation_input_tokens", 0) or 0
        self.usage.requests += 1

        if message.stop_reason == "refusal":
            details = getattr(message, "stop_details", None)
            return AssistantTurn(stop_reason="refusal", refusal_category=getattr(details, "category", None))

        # Keep the assistant turn exactly as returned (thinking blocks included).
        self.messages.append({"role": "assistant", "content": message.content})
        text_parts, calls = [], []
        for block in message.content:
            if block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                args = block.input if isinstance(block.input, dict) else {}
                error = None
                if not isinstance(block.input, dict):
                    try:
                        args = json.loads(block.input)
                    except (TypeError, json.JSONDecodeError):
                        error = "tool input was not a JSON object"
                calls.append(ToolCall(id=block.id, name=block.name, arguments=args, parse_error=error))
        stop = message.stop_reason if message.stop_reason in ("end_turn", "tool_use", "max_tokens") else "other"
        return AssistantTurn(text="\n".join(text_parts), tool_calls=calls, stop_reason=stop)


class AnthropicProvider(LLMProvider):
    name = "anthropic"

    def __init__(self, model: str | None = None, *, use_fallbacks: bool | None = None, max_retries: int = 4):
        import anthropic

        super().__init__(model or os.environ.get("APTCHECKER_MODEL") or DEFAULT_ANTHROPIC_MODEL)
        # Credentials resolve from ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN or an `ant auth login` profile.
        self._client = anthropic.Anthropic(max_retries=max_retries)
        self._use_fallbacks = (self.model.startswith(_FALLBACK_PREFIXES) if use_fallbacks is None
                               else use_fallbacks)

    def start(self, system: str, tools: list[ToolSpec], gen: GenerationConfig) -> ChatSession:
        return AnthropicSession(self._client, self.model, system, tools, gen, self._use_fallbacks)
