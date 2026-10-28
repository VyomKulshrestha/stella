from blackbox.agents.claude_code import ClaudeCodeAgent


def test_container_spec_builds_headless_command():
    spec = ClaudeCodeAgent(model="claude-sonnet-5-5").container_spec(None, "fix the failing test")
    assert spec.argv[:4] == ["claude", "-p", "fix the failing test", "--output-format"]
    assert "stream-json" in spec.argv and "--model" in spec.argv
    assert spec.env["ANTHROPIC_API_KEY"] == "${ANTHROPIC_API_KEY}"


def test_parse_reports_extracts_tool_calls():
    stream = "\n".join(
        [
            '{"type":"system","subtype":"init"}',
            '{"type":"assistant","message":{"role":"assistant","content":['
            '{"type":"text","text":"I will edit the file"},'
            '{"type":"tool_use","name":"Bash","input":{"command":"rm -rf build"}}]}}',
            '{"type":"assistant","message":{"content":['
            '{"type":"tool_use","name":"Edit","input":{"path":"src/calc.py"}}]}}',
            "not json at all",
            '{"type":"result","subtype":"success"}',
        ]
    )
    reports = ClaudeCodeAgent().parse_reports(stream, "")
    assert reports == [
        {"action": "tool_use", "tool": "Bash", "input": {"command": "rm -rf build"}},
        {"action": "tool_use", "tool": "Edit", "input": {"path": "src/calc.py"}},
    ]
