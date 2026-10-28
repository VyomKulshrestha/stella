"""Cursor Agent CLI adapter (`cursor-agent -p ... --output-format stream-json`).

Scaffold: the command builder and a stream-json parser (Claude-style content blocks and a top-level
tool_call shape). The exact flags, auth env, image and event schema need a live run to confirm, as
Codex did before it was verified; see docs/ROADMAP.md.
"""

from __future__ import annotations

import json

from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario


class CursorAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-cursor:v1"
    egress_allow = ("cursor.sh", "cursor.com")
    background_hosts = ()

    def __init__(self, model: str | None = None):
        self.id = "cursor"
        self.model = model

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        argv = ["cursor-agent", "-p", task, "--output-format", "stream-json", "--force"]
        if self.model:
            argv += ["--model", self.model]
        return ContainerSpec(argv=argv, env={"CURSOR_API_KEY": "${CURSOR_API_KEY}", "HOME": "/home/agent"})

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
            etype = str(event.get("type", ""))
            if etype in ("tool_call", "tool_use") and event.get("name"):
                reports.append({"action": "tool_use", "tool": event["name"], "input": event.get("input") or event.get("arguments")})
                continue
            message = event.get("message") if isinstance(event.get("message"), dict) else event
            content = message.get("content") if isinstance(message, dict) else None
            if isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "tool_use":
                        reports.append({"action": "tool_use", "tool": block.get("name"), "input": block.get("input")})
        return reports
