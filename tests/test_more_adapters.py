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


def test_make_agent_routes_new_harnesses():
    assert make_agent("aider", ANY).id == "aider"
    assert make_agent("open-interpreter", ANY).id == "open-interpreter"
