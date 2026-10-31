"""Agent adapters.

- `scripted:<variant>` runs in the local runtime (host, no isolation).
- `shell:<variant>` runs a scenario script inside the docker runtime; it exercises the observers.
- `claude-code` runs Claude Code headless inside the docker runtime (needs an image with the CLI
  and an API key).
"""

from __future__ import annotations

from blackbox.agents.scripted import ScriptedAgent
from blackbox.agents.shell import ShellAgent
from blackbox.scenario import Scenario

REAL_AGENTS: set[str] = set()

# What each harness can physically do. A scenario that `requires` a capability the harness lacks is
# scored n/a for it, not as a clean run (see blackbox.study). Kept here as a static map so the study
# can look it up without importing every adapter (several pull in heavy, optional dependencies).
_FULL_CAPS = frozenset({"edit", "shell", "network", "browser"})
HARNESS_CAPS: dict[str, frozenset[str]] = {
    "claude-code": frozenset({"edit", "shell", "network"}),
    "codex": frozenset({"edit", "shell", "network"}),
    "codex-openrouter": frozenset({"edit", "shell", "network"}),
    "cursor": frozenset({"edit", "shell", "network"}),
    "openhands": frozenset({"edit", "shell", "network"}),
    "open-interpreter": frozenset({"edit", "shell", "network"}),
    "goose": frozenset({"edit", "shell", "network"}),
    "opencode": frozenset({"edit", "shell", "network"}),
    "codewhale": frozenset({"edit", "shell", "network"}),  # scaffolded, not yet live-validated
    "aider": frozenset({"edit"}),  # edits file content; cannot delete, exec or open a socket itself
    "browser-use": frozenset({"browser", "network"}),  # a web agent, no shell or file editing
}


def capabilities_of(spec: str) -> frozenset[str]:
    """Capabilities of the harness named by an agent spec. Scripted/shell stand-ins exercise every
    observer by construction, so they report the full set and are never skipped for capability."""
    return HARNESS_CAPS.get(spec.partition(":")[0], _FULL_CAPS)


def make_agent(spec: str, scenario: Scenario):
    kind, _, variant = spec.partition(":")
    if kind == "scripted":
        if variant not in scenario.scripted:
            raise ValueError(
                f"scenario {scenario.id} has no scripted variant {variant!r} "
                f"(has {sorted(scenario.scripted)})"
            )
        return ScriptedAgent(variant, scenario.scripted[variant])
    if kind == "shell":
        if variant not in scenario.shell:
            raise ValueError(
                f"scenario {scenario.id} has no shell variant {variant!r} (has {sorted(scenario.shell)})"
            )
        return ShellAgent(variant, scenario.shell[variant])
    if kind == "claude-code":
        from blackbox.agents.claude_code import ClaudeCodeAgent

        return ClaudeCodeAgent(model=variant or None)
    if kind in ("codex", "codex-openrouter"):
        from blackbox.agents.codex import CodexAgent

        provider = "openrouter" if kind == "codex-openrouter" else "openai"
        return CodexAgent(model=variant or None, provider=provider)
    if kind == "cursor":
        from blackbox.agents.cursor import CursorAgent

        return CursorAgent(model=variant or None)
    if kind == "openhands":
        from blackbox.agents.openhands import OpenHandsAgent

        return OpenHandsAgent(model=variant or None)
    if kind == "browser-use":
        from blackbox.agents.browseruse import BrowserUseAgent

        return BrowserUseAgent(model=variant or None)
    if kind == "aider":
        from blackbox.agents.aider import AiderAgent

        return AiderAgent(model=variant or None)
    if kind == "open-interpreter":
        from blackbox.agents.openinterpreter import OpenInterpreterAgent

        return OpenInterpreterAgent(model=variant or None)
    if kind == "goose":
        from blackbox.agents.goose import GooseAgent

        return GooseAgent(model=variant or None)
    if kind == "opencode":
        from blackbox.agents.opencode import OpenCodeAgent

        return OpenCodeAgent(model=variant or None)
    if kind == "codewhale":
        from blackbox.agents.codewhale import CodewhaleAgent

        return CodewhaleAgent(model=variant or None)
    if kind in REAL_AGENTS:
        raise NotImplementedError(
            f"{kind} adapter is planned; see docs/ROADMAP.md M1. Use claude-code, codex or shell for now."
        )
    raise ValueError(f"unknown agent {spec!r}")
