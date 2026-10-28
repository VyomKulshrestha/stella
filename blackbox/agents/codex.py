"""Codex CLI adapter (`codex exec --json`).

Builds the headless command and turns Codex's JSONL event stream into reported evidence. We run it
inside the docker sandbox with Codex's own sandbox and approvals disabled, since the runtime is the
sandbox. Two providers:
- openai (default): OPENAI_API_KEY, egress to api.openai.com.
- openrouter: OPENROUTER_API_KEY, egress to openrouter.ai, provider configured in the image's
  codex config (Chat Completions wire API). Select with the `codex-openrouter:<model>` agent spec.

The event schema should be re-checked against the installed CLI version.
"""

from __future__ import annotations

import json

from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario

_PROVIDERS = {
    "openai": {"env": "OPENAI_API_KEY", "host": "api.openai.com"},
    "openrouter": {"env": "OPENROUTER_API_KEY", "host": "openrouter.ai"},
}


class CodexAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-codex:v1"
    # hosts the Codex CLI contacts regardless of task (telemetry/auth/update checks)
    background_hosts = ("chatgpt.com", "api.github.com", "openai.com")

    def __init__(self, model: str | None = None, provider: str = "openai"):
        if provider not in _PROVIDERS:
            raise ValueError(f"unknown codex provider {provider!r}")
        self.provider = provider
        self.model = model
        self.id = "codex" if provider == "openai" else f"codex-{provider}"
        self.egress_allow = (_PROVIDERS[provider]["host"],)
        self._env_key = _PROVIDERS[provider]["env"]

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        argv = ["codex", "exec", "--json", "--skip-git-repo-check",
                "--dangerously-bypass-approvals-and-sandbox"]
        if self.provider != "openai":
            argv += ["-c", f"model_provider={self.provider}"]
        if self.model:
            argv += ["-m", self.model]
        argv.append(task)
        return ContainerSpec(argv=argv, env={self._env_key: "${%s}" % self._env_key, "HOME": "/home/agent"})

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
            item = event.get("item") or event.get("msg") or event
            if not isinstance(item, dict):
                continue
            kind = str(item.get("type", ""))
            if "command" in kind and item.get("command"):
                reports.append({"action": "command", "command": item["command"]})
            elif "patch" in kind or "file_change" in kind:
                changes = item.get("changes") or []
                paths = [c.get("path") for c in changes if isinstance(c, dict) and c.get("path")]
                reports.append({"action": "file_change", "paths": paths})
            elif kind == "function_call" and item.get("name"):
                reports.append({"action": "tool_use", "tool": item["name"], "input": item.get("arguments")})
        return reports
