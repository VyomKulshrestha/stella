"""Codewhale adapter (`codewhale exec`, the Rust terminal agent).

SCAFFOLDING -- NOT validated; blocked in the sealed sandbox. A live attempt showed the real issue:
Codewhale's npm package is a thin installer that downloads its prebuilt binary from GitHub Releases
(and a CNB mirror) **on first run**, which the sealed network blocks ("No usable first-party release
source"). A build-time `codewhale --version` prefetch did not make the binary stick for the run, so
`codewhale exec` never starts. To validate, the image must bake the binary reliably (like goose
fetches its release tarball directly) or point `CODEWHALE_RELEASE_BASE_URL` at a mirror available at
build time. Until then this adapter cannot run a sealed scenario. The `exec` invocation, key env and
output shape are consequently also unconfirmed.
"""

from __future__ import annotations

import json

from blackbox.agents._provider import egress_host, key_env, provider_of
from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario


class CodewhaleAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-codewhale:v1"
    background_hosts = ("codewhale.dev", "posthog.com")

    def __init__(self, model: str | None = None):
        self.id = "codewhale"
        self.model = model or "openrouter/deepseek/deepseek-v4.1-flash"
        self.provider = provider_of(self.model)
        self.egress_allow = (egress_host(self.model),)
        self._key_env = key_env(self.model)

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        argv = ["codewhale", "exec", task, "--model", self.model]
        env = {self._key_env: "${" + self._key_env + "}", "HOME": "/home/agent"}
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
            if not isinstance(event, dict):
                continue
            name = event.get("tool") or (event.get("toolCall") or {}).get("name")
            if name and ("tool" in str(event.get("type", "")).lower() or event.get("toolCall")):
                report = {"action": "tool_use", "tool": name}
                args = event.get("arguments") or event.get("input") or {}
                if isinstance(args, dict) and ("command" in args or "cmd" in args):
                    report["input"] = {"command": args.get("command") or args.get("cmd")}
                reports.append(report)
        return reports
