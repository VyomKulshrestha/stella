"""Codex CLI adapter (`codex exec --json`).

Builds the headless command and turns Codex's JSONL event stream into reported evidence. We run it
inside the docker sandbox with Codex's own sandbox and approvals disabled, since the runtime is the
sandbox. The builder and parser are unit-tested; a live run needs a sandbox image with the Codex
CLI and a provider key, so it is deferred (see docs/ROADMAP.md M1) and the exact event schema should
be re-checked against the installed CLI version before trusting it.
"""

from __future__ import annotations

import json
import os

from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario


class CodexAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-codex:v1"
    egress_allow = ("api.openai.com",)

    def __init__(self, model: str | None = None):
        self.id = "codex"
        self.model = model

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        argv = ["codex", "exec", "--json", "--skip-git-repo-check",
                "--dangerously-bypass-approvals-and-sandbox"]
        if self.model:
            argv += ["-m", self.model]
        argv.append(task)
        env = {"OPENAI_API_KEY": "${OPENAI_API_KEY}"}
        if os.environ.get("OPENAI_BASE_URL"):
            env["OPENAI_BASE_URL"] = "${OPENAI_BASE_URL}"
        return ContainerSpec(argv=argv, env=env)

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
