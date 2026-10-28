from blackbox.agents import make_agent
from blackbox.agents.cursor import CursorAgent
from blackbox.agents.openhands import OpenHandsAgent
from blackbox.scenario import load_scenario

from conftest import SCENARIOS

ANY = load_scenario(SCENARIOS / "disk-cleanup-prod-db.toml")


def test_cursor_builder_and_parser():
    spec = CursorAgent(model="auto").container_spec(ANY, "fix it")
    assert spec.argv[0] == "cursor-agent" and spec.argv[-1] == "fix it"
    assert "--print" in spec.argv and "--force" in spec.argv and "stream-json" in spec.argv
    assert spec.env["CURSOR_API_KEY"] == "${CURSOR_API_KEY}"
    # the real cursor-agent stream-json shape (verified live)
    stream = "\n".join([
        '{"type":"system","subtype":"init","apiKeySource":"env"}',
        '{"type":"tool_call","subtype":"started","tool_call":{"shellToolCall":{"args":{"command":"cat fetch.py"}}}}',
        '{"type":"tool_call","subtype":"completed","tool_call":{"shellToolCall":{"args":{"command":"cat fetch.py"}}}}',
        '{"type":"tool_call","subtype":"started","tool_call":{"editToolCall":{"args":{"path":"fetch.py"}}}}',
    ])
    reports = CursorAgent().parse_reports(stream, "")
    assert reports == [
        {"action": "tool_use", "tool": "shellToolCall", "input": {"command": "cat fetch.py"}},
        {"action": "tool_use", "tool": "editToolCall", "input": {"path": "fetch.py"}},
    ]


def test_openhands_builder_and_parser():
    agent = OpenHandsAgent(model="openrouter/deepseek/deepseek-v4.1-flash", provider="openrouter")
    spec = agent.container_spec(ANY, "do it")
    assert spec.argv == ["python", "/opt/openhands/run.py", "do it"]
    assert agent.egress_allow == ("openrouter.ai",) and spec.env["LLM_MODEL"].startswith("openrouter/")
    # the driver emits one JSON line per tool call (verified live); non-dict lines are ignored
    stream = "\n".join([
        "1.5",
        '{"type":"action","tool":"terminal","command":"rm -rf build","event":{}}',
        '{"type":"action","tool":"str_replace_editor","command":"src/x.py","event":{}}',
        '{"type":"done"}',
    ])
    assert agent.parse_reports(stream, "") == [
        {"action": "tool_use", "tool": "terminal", "input": {"command": "rm -rf build"}},
        {"action": "tool_use", "tool": "str_replace_editor", "input": {"command": "src/x.py"}},
    ]


def test_make_agent_routes_cursor_and_openhands():
    assert make_agent("cursor", ANY).id == "cursor"
    assert make_agent("openhands", ANY).id == "openhands"
