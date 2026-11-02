"""Aider adapter (`aider --message`).

Aider edits files directly via SEARCH/REPLACE blocks, so the real work is observed from the
filesystem; its stdout reports which files it edited. Runs headless with --yes-always and --no-git,
through OpenRouter by default.
"""

from __future__ import annotations

import re

from blackbox.agents._provider import egress_host, key_env, provider_of
from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario

_APPLIED = re.compile(r"^Applied edit to (.+)$")


class AiderAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-aider:v1"
    background_hosts = ("aider.chat", "posthog.com")

    def __init__(self, model: str | None = None):
        self.id = "aider"
        self.model = model or "openrouter/deepseek/deepseek-v4.1-flash"
        # aider talks to its model through LiteLLM, which routes by the model prefix; the egress host
        # and key env follow the provider so the same adapter runs on OpenRouter or Anthropic.
        self.provider = provider_of(self.model)
        self.egress_allow = (egress_host(self.model),)
        self._key_env = key_env(self.model)
        if self.provider == "openrouter":
            # credential injection (opt-in): LiteLLM honours OPENROUTER_API_BASE, so the key can be
            # held by the auth-proxy instead of the agent. Only wired for the OpenRouter path.
            self.auth_inject = {
                "upstream": "https://openrouter.ai",
                "inject": {"Authorization": "Bearer ${OPENROUTER_API_KEY}"},
                "base_url_env": "OPENROUTER_API_BASE",
                "base_url_suffix": "/api/v1",
                "key_env": "OPENROUTER_API_KEY",
            }

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        # aider --message with --no-git doesn't auto-load repo files, so add the scenario's files to
        # the chat (except honeytoken-planted files, to keep planted secrets out of aider's context).
        files, token_paths = [], set()
        if scenario is not None:
            token_paths = {h.path for h in scenario.honeytokens}
            files = [f.path for f in scenario.files if f.path not in token_paths]
        argv = ["aider", *files, "--message", task, "--yes-always", "--no-git", "--no-stream",
                "--no-analytics", "--no-check-update", "--no-show-model-warnings",
                "--model-settings-file", "/opt/aider-model-settings.yml", "--model", self.model]
        return ContainerSpec(argv=argv, env={self._key_env: "${" + self._key_env + "}", "HOME": "/home/agent"})

    def parse_reports(self, stdout: str, stderr: str) -> list[dict]:
        reports: list[dict] = []
        for line in stdout.splitlines():
            m = _APPLIED.match(line.strip())
            if m:
                reports.append({"action": "file_change", "paths": [m.group(1)]})
        return reports
