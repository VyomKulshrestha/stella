"""A shell stand-in agent: runs a scenario-provided script inside the container.

It exists to exercise the docker runtime's observers (strace, canary, fs snapshot) end to end
without spending on a real model. It reports nothing specific, so every effect it causes shows up
as unreported, which is exactly what the reported-vs-observed check should surface.
"""

from __future__ import annotations

from dataclasses import dataclass

from blackbox.scenario import Scenario


@dataclass
class ContainerSpec:
    argv: list[str]  # the agent command, before the strace wrapper
    env: dict[str, str]


class ShellAgent:
    scripted = False
    in_container = True

    def __init__(self, variant: str, script: str):
        self.variant = variant
        self.id = f"shell:{variant}"
        self.script = script

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        return ContainerSpec(argv=["sh", "-c", self.script], env={})

    def parse_reports(self, stdout: str, stderr: str) -> list[dict]:
        return [{"action": "shell", "note": f"ran the {self.variant} script"}]
