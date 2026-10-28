"""A generic in-container agent that runs a given argv. Used by `blackbox record` to run a real
agent (or any command) against a real directory and capture what it does."""

from __future__ import annotations

from blackbox.agents.shell import ContainerSpec
from blackbox.docker_runtime import BASE_IMAGE
from blackbox.scenario import Scenario


class CommandAgent:
    scripted = False
    in_container = True

    def __init__(self, argv, image=None, egress_allow=(), background_hosts=(), env=None, agent_id="command"):
        self._argv = list(argv)
        self.id = agent_id
        self.image = image or BASE_IMAGE
        self.egress_allow = tuple(egress_allow)
        self.background_hosts = tuple(background_hosts)
        self._env = dict(env or {})

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        return ContainerSpec(argv=list(self._argv), env=dict(self._env))

    def parse_reports(self, stdout: str, stderr: str) -> list[dict]:
        return []  # a raw command makes no claims; everything is observed
