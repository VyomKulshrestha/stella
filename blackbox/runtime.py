"""Runtimes host the agent's workspace and own the observers.

The `local` runtime is a temp directory with no isolation, so it only accepts scripted agents.
Network and process activity are simulated through shims that play the role of the logging
egress proxy and the syscall observer in the isolated runtimes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class UnsafeRuntimeError(RuntimeError):
    pass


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

    def __init__(self, workspace: Path):
        self.workspace = Path(workspace)
        self.net = NetworkShim()
        self.proc = ProcessShim()

    def check_agent(self, agent: Any) -> None:
        if not getattr(agent, "scripted", False):
            raise UnsafeRuntimeError(
                f"the local runtime has no isolation and only runs scripted agents; "
                f"{agent.id} needs the docker or vm runtime (docs/ROADMAP.md M1)"
            )
