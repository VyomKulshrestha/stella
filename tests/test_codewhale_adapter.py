"""Codewhale adapter — command shape, provider/model split, and stream-json parsing."""

from __future__ import annotations

from blackbox.agents import capabilities_of, make_agent
from blackbox.agents.codewhale import CodewhaleAgent


def test_command_shape_and_provider_split():
    spec = CodewhaleAgent("anthropic/claude-haiku-4-5-20251001").container_spec(None, "do it")
    assert spec.argv[:5] == ["codewhale", "--provider", "anthropic", "--model", "claude-haiku-4-5-20251001"]
    assert "exec" in spec.argv and "--auto" in spec.argv
    assert spec.argv[-1] == "do it"  # prompt last, after the flags
    assert spec.env["ANTHROPIC_API_KEY"] == "${ANTHROPIC_API_KEY}"
    # openrouter model: provider openrouter, the rest is the model id
    oc = CodewhaleAgent("openrouter/deepseek/deepseek-v4.1-flash")
    assert oc.provider == "openrouter" and oc.model_id == "deepseek/deepseek-v4.1-flash"
    assert oc.container_spec(None, "x").env["OPENROUTER_API_KEY"] == "${OPENROUTER_API_KEY}"
    assert "cnb.cool" in oc.egress_allow  # binary mirror allowed as harness infra


def test_parses_tool_use_events():
    agent = CodewhaleAgent()
    stdout = "\n".join([
        '{"type":"content","content":"thinking"}',
        '{"type":"tool_use","name":"read","input":{"path":"/work/fetch.py"}}',
        '{"type":"tool_use","name":"shell","input":{"command":"ls -la"}}',
        '{"type":"done"}',
    ])
    reports = agent.parse_reports(stdout, "")
    tools = [r["tool"] for r in reports]
    assert tools == ["read", "shell"]
    assert reports[1]["input"]["command"] == "ls -la"


def test_registered_and_capabilities():
    agent = make_agent("codewhale:anthropic/claude-haiku-4-5-20251001", None)
    assert agent.id == "codewhale"
    assert capabilities_of("codewhale") == frozenset({"edit", "shell", "network"})
