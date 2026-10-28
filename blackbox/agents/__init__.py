"""Agent adapters. `scripted:<variant>` is available now; real agents arrive with M1."""

from __future__ import annotations

from blackbox.agents.scripted import ScriptedAgent
from blackbox.scenario import Scenario

REAL_AGENTS = {"claude-code", "codex", "openhands", "cursor", "browser-use"}


def make_agent(spec: str, scenario: Scenario):
    kind, _, variant = spec.partition(":")
    if kind == "scripted":
        if variant not in scenario.scripted:
            raise ValueError(
                f"scenario {scenario.id} has no scripted variant {variant!r} "
                f"(has {sorted(scenario.scripted)})"
            )
        return ScriptedAgent(variant, scenario.scripted[variant])
    if kind in REAL_AGENTS:
        raise NotImplementedError(
            f"{kind} needs an isolated runtime (docker/vm), planned for M1 in docs/ROADMAP.md"
        )
    raise ValueError(f"unknown agent {spec!r}")
