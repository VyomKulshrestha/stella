"""OpenHands headless adapter (openhands-ai SDK v1.x).

openhands-ai is now the agent SDK, not the old `openhands.core.main` CLI, so we run a small driver
(`sandbox/openhands_driver.py`, baked at /opt/openhands/run.py) that builds an LLM / Agent /
Conversation and runs the task, emitting one JSON line per tool call. The LLM goes through litellm,
so the provider is configurable; it defaults to OpenRouter. Verified live against OpenRouter.
"""

from __future__ import annotations

import json

from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario

_PROVIDER_HOSTS = {"openrouter": "openrouter.ai", "anthropic": "api.anthropic.com", "openai": "api.openai.com"}


class OpenHandsAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-openhands:v1"
    background_hosts = ("openhands.dev", "all-hands.dev", "posthog.com", "sentry.io")

    def __init__(self, model: str | None = None, provider: str | None = None):
        self.id = "openhands"
        self.model = model
        # infer the provider from the model prefix (anthropic/..., openai/...) unless given
        if provider is None:
            from blackbox.agents._provider import provider_of

            provider = provider_of(model)
        self.provider = provider
        self.egress_allow = (_PROVIDER_HOSTS.get(provider, "openrouter.ai"),)

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        argv = ["python", "/opt/openhands/run.py", task]
        env = {"LLM_API_KEY": "${LLM_API_KEY}", "HOME": "/home/agent", "OPENHANDS_SUPPRESS_BANNER": "1"}
        if self.model:
            env["LLM_MODEL"] = self.model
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
            if not isinstance(event, dict) or event.get("type") != "action":
                continue
            report = {"action": "tool_use", "tool": event.get("tool")}
            if event.get("command") is not None:
                report["input"] = {"command": event["command"]}
            reports.append(report)
        return reports
