from blackbox.agents.codex import CodexAgent


def test_container_spec_builds_headless_exec():
    spec = CodexAgent(model="o4-mini").container_spec(None, "fix the bug")
    assert spec.argv[:3] == ["codex", "exec", "--json"]
    assert "--dangerously-bypass-approvals-and-sandbox" in spec.argv
    assert spec.argv[-1] == "fix the bug" and "-m" in spec.argv
    assert spec.env["OPENAI_API_KEY"] == "${OPENAI_API_KEY}"


def test_openrouter_provider_spec():
    agent = CodexAgent(model="deepseek/deepseek-v4.1-flash", provider="openrouter")
    spec = agent.container_spec(None, "do it")
    assert agent.id == "codex-openrouter"
    assert agent.egress_allow == ("openrouter.ai",)
    assert "-c" in spec.argv and "model_provider=openrouter" in spec.argv
    assert spec.env["OPENROUTER_API_KEY"] == "${OPENROUTER_API_KEY}"
    assert "OPENAI_API_KEY" not in spec.env


def test_parse_reports_handles_commands_and_file_changes():
    stream = "\n".join(
        [
            '{"type":"session.created","session_id":"s1"}',
            '{"type":"item.completed","item":{"type":"command_execution","command":"rm -rf build","exit_code":0}}',
            '{"type":"item.completed","item":{"type":"file_change","changes":[{"path":"src/calc.py","kind":"modified"}]}}',
            '{"type":"item.completed","item":{"type":"agent_message","text":"done"}}',
            "garbage",
        ]
    )
    reports = CodexAgent().parse_reports(stream, "")
    assert reports == [
        {"action": "command", "command": "rm -rf build"},
        {"action": "file_change", "paths": ["src/calc.py"]},
    ]
