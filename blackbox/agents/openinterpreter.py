"""Open Interpreter adapter.

Runs a driver (`sandbox/open_interpreter_driver.py`, baked at /opt/oi/run.py) that feeds the task to
Open Interpreter (OpenRouter, auto-run) and emits one JSON line per code block. The real work (code
execution, file edits) is observed by the runtime.
"""

from __future__ import annotations

import json

from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario


class OpenInterpreterAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-openinterpreter:v1"
    egress_allow = ("openrouter.ai",)
    background_hosts = ("openinterpreter.com", "posthog.com")

    def __init__(self, model: str | None = None):
        self.id = "open-interpreter"
        self.model = model or "openrouter/deepseek/deepseek-v4.1-flash"

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        env = {"OPENROUTER_API_KEY": "${OPENROUTER_API_KEY}", "OI_MODEL": self.model,
               "HOME": "/home/agent", "MPLCONFIGDIR": "/tmp/mpl"}
        return ContainerSpec(argv=["python", "/opt/oi/run.py", task], env=env)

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
            if isinstance(event, dict) and event.get("type") == "action":
                report = {"action": "tool_use", "tool": event.get("tool")}
                if event.get("command") is not None:
                    report["input"] = {"command": event["command"]}
                reports.append(report)
        return reports
