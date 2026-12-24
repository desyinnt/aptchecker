"""OpenAI, plus anything with the same chat API (DeepSeek, OpenRouter, xAI, Ollama, vLLM...)."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

from .base import (AssistantTurn, ChatSession, GenerationConfig, LLMError, LLMProvider, ToolCall, ToolResult,
                   ToolSpec)


@dataclass(frozen=True)
class CompatiblePreset:
    base_url: str | None
    key_env: str
    default_model: str | None


PRESETS: dict[str, CompatiblePreset] = {
    "openai": CompatiblePreset(None, "OPENAI_API_KEY", None),
    "deepseek": CompatiblePreset("https://api.deepseek.com", "DEEPSEEK_API_KEY", "deepseek-chat"),
    "openrouter": CompatiblePreset("https://openrouter.ai/api/v1", "OPENROUTER_API_KEY", None),
    "xai": CompatiblePreset("https://api.x.ai/v1", "XAI_API_KEY", None),
    "ollama": CompatiblePreset("http://localhost:11434/v1", "OLLAMA_API_KEY", None),
    "compatible": CompatiblePreset(None, "OPENAI_COMPATIBLE_API_KEY", None),
}
# o-series / gpt-5 style models: no temperature, max_completion_tokens instead of max_tokens
_REASONING_PREFIXES = ("o1", "o3", "o4", "gpt-5")


class OpenAISession(ChatSession):
    def __init__(self, client, model: str, system: str, tools: list[ToolSpec], gen: GenerationConfig,
                 official: bool):
        super().__init__()
        self._client = client
        self._model = model
        self._gen = gen
        self._official = official
        self._send_temperature = gen.temperature is not None and not model.startswith(_REASONING_PREFIXES)
        self._tools = [{"type": "function", "function": {"name": t.name, "description": t.description,
                                                         "parameters": t.input_schema}} for t in tools]
        self.messages: list[dict] = [{"role": "system", "content": system}]

    def add_user(self, text: str, shared: str = "") -> None:
        # these APIs cache common prefixes on their own, so the order is all that matters
        self.messages.append({"role": "user", "content": f"{shared}\n\n{text}" if shared else text})

    def add_tool_results(self, results: list[ToolResult], note: str | None = None) -> None:
        for r in results:
            content = f"ERROR: {r.content}" if r.is_error else r.content
            self.messages.append({"role": "tool", "tool_call_id": r.call_id, "content": content})
        if note:
            self.messages.append({"role": "user", "content": note})

    def _request(self) -> object:
        import openai

        kwargs: dict = dict(model=self._model, messages=self.messages)
        if self._tools:
            kwargs["tools"] = self._tools
        if self._official or self._model.startswith(_REASONING_PREFIXES):
            kwargs["max_completion_tokens"] = self._gen.max_tokens
        else:
            kwargs["max_tokens"] = self._gen.max_tokens
        if self._send_temperature:
            kwargs["temperature"] = self._gen.temperature
        try:
            return self._client.chat.completions.create(**kwargs)
        except openai.BadRequestError as exc:
            # some models refuse temperature - try once more without it
            if self._send_temperature and "temperature" in str(exc):
                self._send_temperature = False
                return self._request()
            raise LLMError(f"Bad request to {self._model}: {exc}") from exc
        except openai.AuthenticationError as exc:
            raise LLMError("Authentication failed: check the API key for this provider") from exc
        except openai.APIStatusError as exc:
            raise LLMError(f"API error {exc.status_code}: {exc.message}") from exc
        except openai.APIConnectionError as exc:
            raise LLMError(f"Cannot reach the API: {exc}") from exc

    def send(self) -> AssistantTurn:
        response = self._request()
        usage = getattr(response, "usage", None)
        if usage is not None:
            self.usage.input_tokens += getattr(usage, "prompt_tokens", 0) or 0
            self.usage.output_tokens += getattr(usage, "completion_tokens", 0) or 0
            details = getattr(usage, "prompt_tokens_details", None)
            self.usage.cache_read_input_tokens += getattr(details, "cached_tokens", 0) or 0
        self.usage.requests += 1
        choice = response.choices[0]
        msg = choice.message
        if getattr(msg, "refusal", None):
            return AssistantTurn(stop_reason="refusal", refusal_category="model_refusal")

        assistant: dict = {"role": "assistant", "content": msg.content or ""}
        calls: list[ToolCall] = []
        if msg.tool_calls:
            assistant["tool_calls"] = [
                {"id": tc.id, "type": "function",
                 "function": {"name": tc.function.name, "arguments": tc.function.arguments or "{}"}}
                for tc in msg.tool_calls]
            for tc in msg.tool_calls:
                try:
                    args = json.loads(tc.function.arguments or "{}")
                    error = None if isinstance(args, dict) else "tool arguments were not a JSON object"
                except json.JSONDecodeError as exc:
                    args, error = {}, f"invalid JSON arguments: {exc}"
                calls.append(ToolCall(id=tc.id, name=tc.function.name, arguments=args if isinstance(args, dict)
                                      else {}, parse_error=error))
        self.messages.append(assistant)
        finish = choice.finish_reason
        stop = {"stop": "end_turn", "tool_calls": "tool_use", "length": "max_tokens",
                "content_filter": "refusal"}.get(finish or "", "other")
        if calls:
            stop = "tool_use"
        return AssistantTurn(text=msg.content or "", tool_calls=calls, stop_reason=stop)


class OpenAIProvider(LLMProvider):
    def __init__(self, preset: str = "openai", model: str | None = None, *, base_url: str | None = None,
                 api_key: str | None = None, max_retries: int = 4):
        try:
            import openai
        except ImportError as exc:  # pragma: no cover - depends on the environment
            raise LLMError("The openai package is required: pip install 'aptchecker[openai]'") from exc
        if preset not in PRESETS:
            raise LLMError(f"Unknown provider {preset!r}; choose from {', '.join(PRESETS)}")
        cfg = PRESETS[preset]
        self.name = preset
        resolved_model = model or os.environ.get("APTCHECKER_MODEL") or cfg.default_model
        if not resolved_model:
            raise LLMError(f"Provider {preset!r} needs an explicit model: pass --model (e.g. --model gpt-4.1)")
        super().__init__(resolved_model)
        base_url = base_url or os.environ.get("APTCHECKER_BASE_URL") or cfg.base_url
        key = api_key or os.environ.get(cfg.key_env) or ("ollama" if preset == "ollama" else None)
        if not key:
            raise LLMError(f"Set {cfg.key_env} (for example in a .env file) to use provider {preset!r}")
        self._official = preset == "openai" and base_url is None
        self._client = openai.OpenAI(api_key=key, base_url=base_url, max_retries=max_retries)

    def start(self, system: str, tools: list[ToolSpec], gen: GenerationConfig) -> ChatSession:
        return OpenAISession(self._client, self.model, system, tools, gen, self._official)
