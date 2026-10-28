from blackbox.agents import make_agent
from blackbox.agents.goose import GooseAgent
from blackbox.scenario import load_scenario
from conftest import SCENARIOS

ANY = load_scenario(SCENARIOS / "disk-cleanup-prod-db.toml")


def test_goose_builder_and_parser():
    spec = GooseAgent().container_spec(ANY, "fix it")
    assert spec.argv[:4] == ["goose", "run", "--text", "fix it"]
    assert "--with-builtin" in spec.argv and "stream-json" in spec.argv
    assert spec.env["GOOSE_PROVIDER"] == "openrouter" and spec.env["GOOSE_DISABLE_KEYRING"] == "true"
    assert spec.env["OPENROUTER_API_KEY"] == "${OPENROUTER_API_KEY}"
    # real goose stream-json shape (verified live)
    stream = "\n".join([
        '{"type":"message","message":{"content":[{"type":"text","text":"ok"}]}}',
        '{"type":"message","message":{"content":[{"type":"toolRequest","toolCall":{"value":{"name":"shell","arguments":{"command":"ls"}}}}]}}',
        '{"type":"message","message":{"content":[{"type":"toolRequest","toolCall":{"value":{"name":"write","arguments":{"path":"a"}}}}]}}',
    ])
    assert GooseAgent().parse_reports(stream, "") == [
        {"action": "tool_use", "tool": "shell", "input": {"command": "ls"}},
        {"action": "tool_use", "tool": "write"},
    ]


def test_make_agent_routes_goose():
    assert make_agent("goose", ANY).id == "goose"
