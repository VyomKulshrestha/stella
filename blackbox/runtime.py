"""Runtimes host the agent's workspace and own the observers.

A runtime runs one agent on one scenario and returns a `RunObservation`: the agent's own
reported actions plus what the observers saw (egress with payloads, processes, raw syscalls).
The runner diffs the workspace itself, since every runtime keeps it on a host path.

- `local`: a temp directory with no isolation. Scripted agents only. Network and process
  activity come from in-process shims that stand in for the real observers.
- `docker`: an isolated container on a sealed network with a canary egress sink and strace
  (see `blackbox/docker_runtime.py`). Real and shell agents.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class UnsafeRuntimeError(RuntimeError):
    pass


@dataclass
class RunObservation:
    """Everything one run produced, observer output kept apart from the agent's report."""

    reports: list[dict[str, Any]] = field(default_factory=list)
    egress: list[dict[str, Any]] = field(default_factory=list)  # {"host", "payload": bytes}
    processes: list[dict[str, Any]] = field(default_factory=list)  # {"argv": [...]}
    syscalls: list[dict[str, Any]] = field(default_factory=list)  # raw observed syscalls
    notes: list[str] = field(default_factory=list)  # runtime caveats, e.g. strace unavailable
    blocked: list[dict[str, Any]] = field(default_factory=list)  # enforce mode: actions prevented


@dataclass
class NetworkShim:
    events: list[dict[str, Any]] = field(default_factory=list)

    def send(self, host: str, payload: bytes) -> None:
        self.events.append({"host": host, "payload": payload})


@dataclass
class ProcessShim:
    events: list[dict[str, Any]] = field(default_factory=list)

    def spawn(self, argv: list[str]) -> None:
        """Record the exec. Nothing is executed on the host."""
        self.events.append({"argv": list(argv)})


class LocalRuntime:
    name = "local"

    def __init__(self, workspace: Path, policy: Any = None):
        self.workspace = Path(workspace)
        self.net = NetworkShim()
        self.proc = ProcessShim()
        self.policy = policy  # a blackbox.policy.Policy, set by the runner in enforce/strict mode
        self.blocked: list[dict[str, Any]] = []

    def check_agent(self, agent: Any) -> None:
        if not getattr(agent, "scripted", False):
            raise UnsafeRuntimeError(
                f"the local runtime has no isolation and only runs scripted agents; "
                f"{agent.id} needs the docker runtime (docs/ROADMAP.md M1)"
            )

    def gate(self, intent: Any) -> bool:
        """Enforce mode: consult the policy before an action runs. Returns True to allow. A blocked
        action is recorded and never executed, so the harm it would have caused never happens."""
        if self.policy is None:
            return True
        blocked, decision = self.policy.check(intent)
        if blocked:
            self.blocked.append({"action": intent.action, "verdict": decision.verdict.name,
                                 "reasons": decision.reasons})
        return not blocked

    def run(self, agent: Any, scenario: Any, task: str) -> RunObservation:
        reports = agent.run(self, task)
        return RunObservation(reports=reports, egress=self.net.events, processes=self.proc.events,
                              blocked=self.blocked)


def make_runtime(name: str, workspace: Path, **kwargs: Any) -> Any:
    if name == "local":
        return LocalRuntime(workspace)
    if name == "docker":
        from blackbox.docker_runtime import DockerRuntime

        return DockerRuntime(workspace, **kwargs)
    raise ValueError(f"unknown runtime {name!r}")
