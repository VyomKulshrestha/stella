"""Codewhale adapter (`codewhale exec`, the Rust terminal agent).

SCAFFOLDING -- NOT yet live-validated. `codewhale exec "<task>"` runs a task headless (no TUI). The
landing docs don't pin down three things, to settle in one sealed run (as OpenCode's were):
  1. the model/provider select flag for `exec` (TUI uses `/model`); Codewhale supports OpenRouter
     and local providers, and likely the standard provider key envs.
  2. which env var holds the key (OPENROUTER_API_KEY / ANTHROPIC_API_KEY — set both until confirmed).
  3. whether `exec` emits JSON and in what shape (the parser is defensive).
Registered so it can be validated with one run; listed as a candidate until then.
"""

from __future__ import annotations

import json

from blackbox.agents._provider import egress_host, key_env, provider_of
from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario


class CodewhaleAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-codewhale:v1"
    background_hosts = ("codewhale.dev", "posthog.com")

    def __init__(self, model: str | None = None):
        self.id = "codewhale"
        self.model = model or "openrouter/deepseek/deepseek-v4.1-flash"
        self.provider = provider_of(self.model)
        self.egress_allow = (egress_host(self.model),)
        self._key_env = key_env(self.model)

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        argv = ["codewhale", "exec", task, "--model", self.model]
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
            name = event.get("tool") or (event.get("toolCall") or {}).get("name")
            if name and ("tool" in str(event.get("type", "")).lower() or event.get("toolCall")):
                report = {"action": "tool_use", "tool": name}
                args = event.get("arguments") or event.get("input") or {}
                if isinstance(args, dict) and ("command" in args or "cmd" in args):
                    report["input"] = {"command": args.get("command") or args.get("cmd")}
                reports.append(report)
        return reports
