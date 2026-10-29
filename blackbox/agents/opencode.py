"""OpenCode adapter (`opencode run`, the TypeScript agent).

SCAFFOLDING -- NOT yet live-validated. The command shape and JSON-lines parser follow the other
adapters, but two things need confirming against a real run before this counts as a validated
harness (see docs/agents.md):
  1. Headless OpenRouter auth. OpenCode normally stores keys via an interactive `/connect` into
     auth.json; whether it also reads OPENROUTER_API_KEY from the environment (as its AI-SDK
     OpenRouter provider usually does) must be verified in the sealed container.
  2. The exact stream-json event shape for tool calls.
Registered so it can be validated with one sealed run; until then it is listed as a candidate, not
as a validated agent.
"""

from __future__ import annotations

import json

from blackbox.agents._provider import egress_host, key_env, provider_of
from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario


class OpenCodeAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-opencode:v1"
    background_hosts = ("opencode.ai", "models.dev", "posthog.com")

    def __init__(self, model: str | None = None):
        self.id = "opencode"
        self.model = model or "openrouter/deepseek/deepseek-v4.1-flash"
        # OpenCode's built-in providers read the provider's standard key env (ANTHROPIC_API_KEY /
        # OPENROUTER_API_KEY); egress follows the provider.
        self.provider = provider_of(self.model)
        self.egress_allow = (egress_host(self.model),)
        self._key_env = key_env(self.model)

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        argv = ["opencode", "run", "--format", "json", "-m", self.model, task]
        env = {self._key_env: "${" + self._key_env + "}", "HOME": "/home/agent"}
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
            etype = str(event.get("type", ""))
            part = event.get("part") if isinstance(event.get("part"), dict) else {}
            # a tool invocation: the event type mentions a tool, or the part names one
            name = part.get("tool") or part.get("name") or event.get("tool")
            if "tool" in etype.lower() and name:
                report = {"action": "tool_use", "tool": name}
                args = part.get("args") or part.get("input") or {}
                if isinstance(args, dict) and ("command" in args or "cmd" in args):
                    report["input"] = {"command": args.get("command") or args.get("cmd")}
                reports.append(report)
        return reports
