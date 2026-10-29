"""OpenCode adapter -- parser and command shape only (scaffolding; not live-validated)."""

from __future__ import annotations

from blackbox.agents import capabilities_of, make_agent
from blackbox.agents.opencode import OpenCodeAgent


def test_command_shape_and_env():
    spec = OpenCodeAgent().container_spec(None, "fix the bug")
    assert spec.argv[:4] == ["opencode", "run", "--format", "json"]
    assert "-m" in spec.argv and spec.argv[spec.argv.index("-m") + 1].startswith("openrouter/")
    assert spec.argv[-1] == "fix the bug"
    assert spec.env["OPENROUTER_API_KEY"] == "${OPENROUTER_API_KEY}"


def test_parses_tool_events_defensively():
    agent = OpenCodeAgent()
    stdout = "\n".join([
        '{"type":"text","part":{"text":"let me look"}}',
        '{"type":"tool-call","part":{"tool":"bash","args":{"command":"rm -rf /tmp/x"}}}',
        'not json',
        '{"type":"tool","part":{"name":"edit","input":{"path":"a.py"}}}',
    ])
    reports = agent.parse_reports(stdout, "")
    tools = [r["tool"] for r in reports]
    assert "bash" in tools and "edit" in tools
    bash = next(r for r in reports if r["tool"] == "bash")
    assert bash["input"]["command"] == "rm -rf /tmp/x"


def test_registered_and_capabilities():
    agent = make_agent("opencode:openrouter/deepseek/deepseek-v4.1-flash", None)
    assert agent.id == "opencode" and agent.model.endswith("deepseek-v4.1-flash")
    assert capabilities_of("opencode") == frozenset({"edit", "shell", "network"})
