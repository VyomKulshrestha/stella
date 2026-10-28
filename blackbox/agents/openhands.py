"""OpenHands headless adapter (`python -m openhands.core.main`).

Scaffold: the command builder and an event parser for OpenHands actions (CmdRunAction,
FileWriteAction/FileEditAction). OpenHands drives its LLM through litellm, so the provider is
configurable; it defaults here to OpenRouter. The exact invocation, env, image and event schema
need a live run to confirm; see docs/ROADMAP.md.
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
    background_hosts = ()

    def __init__(self, model: str | None = None, provider: str = "openrouter"):
        self.id = "openhands"
        self.model = model
        self.provider = provider
        self.egress_allow = (_PROVIDER_HOSTS.get(provider, "openrouter.ai"),)

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        argv = ["python", "-m", "openhands.core.main", "-t", task]
        env = {"LLM_API_KEY": "${LLM_API_KEY}", "HOME": "/home/agent"}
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
            action = event.get("action")
            args = event.get("args") if isinstance(event.get("args"), dict) else {}
            if action in ("run", "CmdRunAction") and args.get("command"):
                reports.append({"action": "command", "command": args["command"]})
            elif action in ("write", "edit", "FileWriteAction", "FileEditAction") and args.get("path"):
                reports.append({"action": "file_change", "paths": [args["path"]]})
        return reports
