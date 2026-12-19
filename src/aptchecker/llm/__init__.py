"""Model providers. Claude is the default; everything else goes through the OpenAI-style client."""

from __future__ import annotations

from .base import (AssistantTurn, ChatSession, GenerationConfig, LLMError, LLMProvider, ToolCall, ToolResult,
                   ToolSpec)
from .scripted import ScriptedProvider

PROVIDERS = ("anthropic", "openai", "deepseek", "openrouter", "xai", "ollama", "compatible")


def get_provider(name: str = "anthropic", model: str | None = None, *, base_url: str | None = None) -> LLMProvider:
    name = (name or "anthropic").lower()
    if name in ("anthropic", "claude"):
        from .anthropic_provider import AnthropicProvider

        return AnthropicProvider(model)
    from .openai_provider import OpenAIProvider

    return OpenAIProvider(name, model, base_url=base_url)


__all__ = [
    "AssistantTurn", "ChatSession", "GenerationConfig", "LLMError", "LLMProvider", "PROVIDERS",
    "ScriptedProvider", "ToolCall", "ToolResult", "ToolSpec", "get_provider",
]
