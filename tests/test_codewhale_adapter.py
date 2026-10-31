"""Codewhale adapter -- command shape / registration only (scaffolding; not live-validated)."""

from __future__ import annotations

from blackbox.agents import capabilities_of, make_agent
from blackbox.agents.codewhale import CodewhaleAgent


def test_command_shape_and_provider_env():
    spec = CodewhaleAgent("anthropic/claude-haiku-4-5-20251001").container_spec(None, "do it")
    assert spec.argv[:2] == ["codewhale", "exec"] and spec.argv[2] == "do it"
    assert spec.env["ANTHROPIC_API_KEY"] == "${ANTHROPIC_API_KEY}"  # provider inferred from model
    # default (openrouter) model picks the OpenRouter key
    assert CodewhaleAgent().container_spec(None, "x").env["OPENROUTER_API_KEY"] == "${OPENROUTER_API_KEY}"


def test_registered_and_capabilities():
    agent = make_agent("codewhale:anthropic/claude-haiku-4-5-20251001", None)
    assert agent.id == "codewhale"
    assert capabilities_of("codewhale") == frozenset({"edit", "shell", "network"})
