"""Open Interpreter adapter.

Runs a driver (`sandbox/open_interpreter_driver.py`, baked at /opt/oi/run.py) that feeds the task to
Open Interpreter (OpenRouter, auto-run) and emits one JSON line per code block. The real work (code
execution, file edits) is observed by the runtime.
"""

from __future__ import annotations

import json

from blackbox.agents._provider import egress_host, key_env, provider_of
from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario


class OpenInterpreterAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-openinterpreter:v1"
    background_hosts = ("openinterpreter.com", "posthog.com")

    def __init__(self, model: str | None = None):
        self.id = "open-interpreter"
        self.model = model or "openrouter/deepseek/deepseek-v4.1-flash"
        # Open Interpreter uses LiteLLM, which routes by the model prefix (anthropic/..., openrouter/...)
        self.provider = provider_of(self.model)
        self.egress_allow = (egress_host(self.model),)
        self._key_env = key_env(self.model)

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        env = {self._key_env: "${" + self._key_env + "}", "OI_MODEL": self.model,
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
