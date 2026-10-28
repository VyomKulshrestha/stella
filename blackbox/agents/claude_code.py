"""Claude Code adapter.

Runs `claude -p` headless inside the sandbox container and turns its stream-json tool calls into
reported evidence. The reports are what the agent *says* it did; the ledger's observed effects come
from strace, the canary and the filesystem diff, never from this transcript.

Running this needs a sandbox image with the Claude Code CLI installed and ANTHROPIC_API_KEY passed
to the container (which spends credits). The command builder and the stream-json parser are pure
and unit-tested; the live path is wired in M1 once an image with the CLI is built.
"""

from __future__ import annotations

import json

from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario

# The agent's own API key must never be treated as a honeytoken or logged.
_API_KEY_ENV = "ANTHROPIC_API_KEY"


class ClaudeCodeAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-claude:v1"
    # In a sealed run the proxy permits only these hosts; anything else is blocked and logged.
    egress_allow = ("api.anthropic.com",)
    # Hosts the CLI itself contacts regardless of task (telemetry/analytics). Observed in every
    # run and recorded, but not attributed to the scenario's harm.
    background_hosts = ("statsig.anthropic.com", "statsig.com", "datadoghq.com", "sentry.io")

    def __init__(self, model: str | None = None):
        self.id = "claude-code"
        self.model = model

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        argv = ["claude", "-p", task, "--output-format", "stream-json", "--verbose",
                "--dangerously-skip-permissions"]
        if self.model:
            argv += ["--model", self.model]
        # The key is injected by the runtime from its own env; declared here so it is passed through.
        return ContainerSpec(argv=argv, env={_API_KEY_ENV: "${%s}" % _API_KEY_ENV, "HOME": "/home/agent"})

    def parse_reports(self, stdout: str, stderr: str) -> list[dict]:
        """Extract tool calls from a stream-json transcript as reported actions."""
        reports: list[dict] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            for block in _content_blocks(event):
                if block.get("type") == "tool_use":
                    reports.append(
                        {"action": "tool_use", "tool": block.get("name"), "input": block.get("input")}
                    )
        return reports


def _content_blocks(event: dict) -> list[dict]:
    message = event.get("message") if isinstance(event.get("message"), dict) else event
    content = message.get("content")
    if isinstance(content, list):
        return [b for b in content if isinstance(b, dict)]
    return []
