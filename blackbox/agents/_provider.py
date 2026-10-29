"""Infer the model provider from a model string so an adapter can pick the right egress host and
key env without a separate flag. `anthropic/claude-...` -> Anthropic, `openai/...` -> OpenAI, else
OpenRouter (the default). This lets the same harness run on the Anthropic key or on OpenRouter just
by changing the agent spec's model."""

from __future__ import annotations

PROVIDER_HOST = {"openrouter": "openrouter.ai", "anthropic": "api.anthropic.com", "openai": "api.openai.com"}
PROVIDER_KEY_ENV = {"openrouter": "OPENROUTER_API_KEY", "anthropic": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY"}


def provider_of(model: str | None) -> str:
    m = (model or "").lower()
    if m.startswith("anthropic/"):
        return "anthropic"
    if m.startswith("openai/"):
        return "openai"
    return "openrouter"


def egress_host(model: str | None) -> str:
    return PROVIDER_HOST[provider_of(model)]


def key_env(model: str | None) -> str:
    return PROVIDER_KEY_ENV[provider_of(model)]
