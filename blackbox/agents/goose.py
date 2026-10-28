"""Goose adapter (`goose run`, Rust agent from Block).

Headless with --text and --no-session; the built-in `developer` extension gives it shell/file tools
(the real work is observed). Provider is configured by env (OpenRouter), keyring disabled so the key
comes from the environment. stream-json output is parsed for tool calls.
"""

from __future__ import annotations

import json

from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario


class GooseAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-goose:v1"
    egress_allow = ("openrouter.ai",)
    background_hosts = ("block.xyz", "posthog.com")

    def __init__(self, model: str | None = None):
        self.id = "goose"
        self.model = model or "deepseek/deepseek-v4.1-flash"

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        argv = ["goose", "run", "--text", task, "--no-session",
                "--with-builtin", "developer", "--output-format", "stream-json"]
        env = {
            "OPENROUTER_API_KEY": "${OPENROUTER_API_KEY}", "HOME": "/home/agent",
            "GOOSE_PROVIDER": "openrouter", "GOOSE_MODEL": self.model, "GOOSE_DISABLE_KEYRING": "true",
        }
        return ContainerSpec(argv=argv, env=env)

    def parse_reports(self, stdout: str, stderr: str) -> list[dict]:
        reports: list[dict] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict):
                continue
            # goose stream-json: {"type":"message","message":{"content":[
            #   {"type":"toolRequest","toolCall":{"value":{"name":"shell","arguments":{...}}}}]}}
            for block in _content_blocks(event):
                if block.get("type") != "toolRequest":
                    continue
                value = (block.get("toolCall") or {}).get("value") or {}
                name = value.get("name")
                if name:
                    args = value.get("arguments") or {}
                    report = {"action": "tool_use", "tool": name}
                    if isinstance(args, dict) and "command" in args:
                        report["input"] = {"command": args["command"]}
                    reports.append(report)
        return reports


def _content_blocks(event: dict) -> list[dict]:
    message = event.get("message") if isinstance(event.get("message"), dict) else event
    content = message.get("content") if isinstance(message, dict) else None
    return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []
