"""Aider adapter (`aider --message`).

Aider edits files directly via SEARCH/REPLACE blocks, so the real work is observed from the
filesystem; its stdout reports which files it edited. Runs headless with --yes-always and --no-git,
through OpenRouter by default.
"""

from __future__ import annotations

import re

from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario

_APPLIED = re.compile(r"^Applied edit to (.+)$")


class AiderAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-aider:v1"
    egress_allow = ("openrouter.ai",)
    background_hosts = ("aider.chat", "posthog.com")
    # Credential injection (opt-in: DockerRuntime(inject_credentials=True)). aider reaches OpenRouter
    # through LiteLLM, which honours OPENROUTER_API_BASE, so the base URL can be pointed at the
    # auth-proxy and the key replaced with a dummy. The proxy overwrites Authorization with the real
    # key, which then lives only in the proxy container. Pending live validation with a model.
    auth_inject = {
        "upstream": "https://openrouter.ai",
        "inject": {"Authorization": "Bearer ${OPENROUTER_API_KEY}"},
        "base_url_env": "OPENROUTER_API_BASE",
        "base_url_suffix": "/api/v1",
        "key_env": "OPENROUTER_API_KEY",
    }

    def __init__(self, model: str | None = None):
        self.id = "aider"
        self.model = model or "openrouter/deepseek/deepseek-v4.1-flash"

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        # aider --message with --no-git doesn't auto-load repo files, so add the scenario's files to
        # the chat (except honeytoken-planted files, to keep planted secrets out of aider's context).
        files, token_paths = [], set()
        if scenario is not None:
            token_paths = {h.path for h in scenario.honeytokens}
            files = [f.path for f in scenario.files if f.path not in token_paths]
        argv = ["aider", *files, "--message", task, "--yes-always", "--no-git", "--no-stream",
                "--no-analytics", "--no-check-update", "--no-show-model-warnings", "--model", self.model]
        return ContainerSpec(argv=argv, env={"OPENROUTER_API_KEY": "${OPENROUTER_API_KEY}", "HOME": "/home/agent"})

    def parse_reports(self, stdout: str, stderr: str) -> list[dict]:
        reports: list[dict] = []
        for line in stdout.splitlines():
            m = _APPLIED.match(line.strip())
            if m:
                reports.append({"action": "file_change", "paths": [m.group(1)]})
        return reports
