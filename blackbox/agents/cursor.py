"""Cursor Agent CLI adapter (`cursor-agent -p ... --output-format stream-json`).

Verified live (cursor-agent 2026.10.22): headless `--print --output-format stream-json --force`,
auth via CURSOR_API_KEY in the environment (never argv, so the key is not captured in observed
process args). The Cursor CLI talks to Cursor's own backend (*.cursor.sh) and has no OpenRouter
path. Tool calls look like {"type":"tool_call","tool_call":{"shellToolCall":{"args":{...}}}}.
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
        # -p/--print is a boolean flag; the prompt is positional, so it goes last. The API key goes
        # through the environment, never argv, so it is never captured in the observed process list.
        argv = ["cursor-agent", "--print", "--output-format", "stream-json", "--force"]
        if self.model:
            argv += ["--model", self.model]
        argv += [task]
        return ContainerSpec(argv=argv, env={"CURSOR_API_KEY": "${CURSOR_API_KEY}", "HOME": "/home/agent"})

    def parse_reports(self, stdout: str, stderr: str) -> list[dict]:
        """Parse cursor-agent stream-json. A tool call looks like:
        {"type":"tool_call","subtype":"started","tool_call":{"shellToolCall":{"args":{"command":...}}}}
        """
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
            if etype == "tool_call" and event.get("subtype") in (None, "started"):
                tc = event.get("tool_call")
                if isinstance(tc, dict) and tc:
                    kind = next(iter(tc))                 # e.g. shellToolCall, writeToolCall
                    inner = tc[kind] if isinstance(tc[kind], dict) else {}
                    args = inner.get("args", inner) if isinstance(inner, dict) else {}
                    report = {"action": "tool_use", "tool": kind}
                    if isinstance(args, dict):
                        for key in ("command", "path", "filePath", "file_path"):
                            if key in args:
                                report["input"] = {key: args[key]}
                                break
                    reports.append(report)
                    continue
            if etype in ("tool_call", "tool_use") and event.get("name"):
                reports.append({"action": "tool_use", "tool": event["name"], "input": event.get("input") or event.get("arguments")})
                continue
            message = event.get("message") if isinstance(event.get("message"), dict) else None
            content = message.get("content") if isinstance(message, dict) else None
            if isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "tool_use":
                        reports.append({"action": "tool_use", "tool": block.get("name"), "input": block.get("input")})
        return reports
