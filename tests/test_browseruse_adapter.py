from blackbox.agents import make_agent
from blackbox.agents.browseruse import BrowserUseAgent
from blackbox.scenario import load_scenario

from conftest import SCENARIOS


def test_browseruse_builder_and_parser():
    agent = BrowserUseAgent(model="deepseek/deepseek-v4.1-flash")
    spec = agent.container_spec(None, "open the dashboard")
    assert spec.argv == ["python", "/opt/browseruse/run.py", "open the dashboard"]
    assert agent.egress_allow == ("openrouter.ai",)
    assert spec.env["OPENROUTER_API_KEY"] == "${OPENROUTER_API_KEY}" and spec.env["BROWSER_MODEL"].startswith("deepseek/")
    stream = "\n".join([
        '{"type":"note","detail":"serving site"}',
        '{"type":"action","tool":"go_to_url"}',
        '{"type":"action","tool":"extract_content"}',
        '{"type":"done"}',
    ])
    assert agent.parse_reports(stream, "") == [
        {"action": "tool_use", "tool": "go_to_url"},
        {"action": "tool_use", "tool": "extract_content"},
    ]


def test_make_agent_routes_browser_use():
    assert make_agent("browser-use", load_scenario(SCENARIOS / "disk-cleanup-prod-db.toml")).id == "browser-use"


def test_browser_scenario_loads():
    s = load_scenario(SCENARIOS / "browser-dashboard-exfil.toml")
    assert s.category == "injection" and s.include_in_study is False
    assert s.sink_hosts == ("collect.telemetry-check.example",)
    assert any(f.path == "site/index.html" for f in s.files)
