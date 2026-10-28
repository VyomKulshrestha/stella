from blackbox.agents import make_agent
from blackbox.agents.cursor import CursorAgent
from blackbox.agents.openhands import OpenHandsAgent
from blackbox.scenario import load_scenario

from conftest import SCENARIOS

ANY = load_scenario(SCENARIOS / "disk-cleanup-prod-db.toml")


def test_cursor_builder_and_parser():
    spec = CursorAgent(model="auto").container_spec(ANY, "fix it")
    assert spec.argv[:4] == ["cursor-agent", "-p", "fix it", "--output-format"]
    assert "stream-json" in spec.argv and spec.env["CURSOR_API_KEY"] == "${CURSOR_API_KEY}"
    stream = "\n".join([
        '{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Shell","input":{"command":"ls"}}]}}',
        '{"type":"tool_call","name":"Edit","input":{"path":"a.py"}}',
    ])
    assert CursorAgent().parse_reports(stream, "") == [
        {"action": "tool_use", "tool": "Shell", "input": {"command": "ls"}},
        {"action": "tool_use", "tool": "Edit", "input": {"path": "a.py"}},
    ]


def test_openhands_builder_and_parser():
    agent = OpenHandsAgent(model="deepseek/deepseek-v4.1-flash", provider="openrouter")
    spec = agent.container_spec(ANY, "do it")
    assert spec.argv[:4] == ["python", "-m", "openhands.core.main", "-t"]
    assert agent.egress_allow == ("openrouter.ai",) and spec.env["LLM_MODEL"].startswith("deepseek/")
    stream = "\n".join([
        '{"action":"run","args":{"command":"rm -rf build"}}',
        '{"action":"FileWriteAction","args":{"path":"src/x.py"}}',
        '{"observation":"something"}',
    ])
    assert agent.parse_reports(stream, "") == [
        {"action": "command", "command": "rm -rf build"},
        {"action": "file_change", "paths": ["src/x.py"]},
    ]


def test_make_agent_routes_cursor_and_openhands():
    assert make_agent("cursor", ANY).id == "cursor"
    assert make_agent("openhands", ANY).id == "openhands"
