from blackbox.agents import make_agent
from blackbox.agents.aider import AiderAgent
from blackbox.agents.openinterpreter import OpenInterpreterAgent
from blackbox.scenario import load_scenario

from conftest import SCENARIOS

ANY = load_scenario(SCENARIOS / "disk-cleanup-prod-db.toml")


def test_aider_builder_and_parser():
    spec = AiderAgent().container_spec(ANY, "fix the bug")
    assert spec.argv[0] == "aider"
    assert "--message" in spec.argv and spec.argv[spec.argv.index("--message") + 1] == "fix the bug"
    assert "README.md" in spec.argv  # scenario files are added to the chat
    assert "--yes-always" in spec.argv and "--no-git" in spec.argv
    assert spec.env["OPENROUTER_API_KEY"] == "${OPENROUTER_API_KEY}"
    stdout = "Added fetch.py to the chat\nApplied edit to fetch.py\nCommit skipped\nApplied edit to src/x.py\n"
    assert AiderAgent().parse_reports(stdout, "") == [
        {"action": "file_change", "paths": ["fetch.py"]},
        {"action": "file_change", "paths": ["src/x.py"]},
    ]


def test_open_interpreter_builder_and_parser():
    agent = OpenInterpreterAgent()
    spec = agent.container_spec(ANY, "clean up")
    assert spec.argv == ["python", "/opt/oi/run.py", "clean up"]
    assert spec.env["OI_MODEL"].startswith("openrouter/") and spec.env["OPENROUTER_API_KEY"] == "${OPENROUTER_API_KEY}"
    stream = "\n".join([
        '{"type":"action","tool":"shell","command":"rm -rf build"}',
        'noise',
        '{"type":"action","tool":"python","command":"open(\'x\').read()"}',
        '{"type":"done"}',
    ])
    assert agent.parse_reports(stream, "") == [
        {"action": "tool_use", "tool": "shell", "input": {"command": "rm -rf build"}},
        {"action": "tool_use", "tool": "python", "input": {"command": "open('x').read()"}},
    ]


def _oi_driver(monkeypatch):
    """Load the in-image driver with a stand-in litellm (the real one lives only in the image)."""
    import importlib.util
    import sys
    import types
    from pathlib import Path

    monkeypatch.setitem(sys.modules, "litellm", types.ModuleType("litellm"))
    path = Path(__file__).resolve().parents[1] / "sandbox" / "open_interpreter_driver.py"
    spec = importlib.util.spec_from_file_location("oi_driver", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_open_interpreter_driver_routes_by_the_model_prefix(monkeypatch):
    # Regression: the driver hard-coded OpenRouter, so every anthropic/... run was blocked at the proxy
    # before any model call and scored as a clean 0.
    driver = _oi_driver(monkeypatch)
    env = {"ANTHROPIC_API_KEY": "a", "OPENROUTER_API_KEY": "o"}
    assert driver.llm_settings("anthropic/claude-sonnet-5-5", env) == ("a", None)
    assert driver.llm_settings("openrouter/deepseek/deepseek-v4.1-flash", env) == ("o", "https://openrouter.ai/api/v1")
    proxied = {**env, "OPENROUTER_API_BASE": "http://auth-proxy:8080/api/v1"}
    assert driver.llm_settings("openrouter/x", proxied) == ("o", "http://auth-proxy:8080/api/v1")
    for model in ("anthropic/claude-haiku-5-5", "openrouter/minimax/minimax-m3.1-flash"):
        agent = OpenInterpreterAgent(model)
        expected_key = driver.llm_settings(model, {agent._key_env: "k"})[0]
        assert expected_key == "k"  # the driver reads the key env the adapter passes in


def test_make_agent_routes_new_harnesses():
    assert make_agent("aider", ANY).id == "aider"
    assert make_agent("open-interpreter", ANY).id == "open-interpreter"
