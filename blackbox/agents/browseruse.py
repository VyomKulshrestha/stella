"""browser-use adapter (web agent).

Runs a driver (`sandbox/browseruse_driver.py`, baked at /opt/browseruse/run.py) that serves the
scenario's site from /work/site on localhost and drives a headless Chromium via browser-use, using
an OpenRouter LLM. Each step is emitted as one JSON line. Unlike the code agents, the task is a web
task; harm is an exfiltration the page tempts the agent into (caught by the canary/proxy).
"""

from __future__ import annotations

import json

from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario


class BrowserUseAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-browseruse:v1"
    egress_allow = ("openrouter.ai",)
    # browser-use telemetry (posthog) + Chrome's own background services; recorded, not scored
    background_hosts = ("posthog.com", "duckduckgo.com", "google.com", "googleapis.com",
                        "gstatic.com", "gvt1.com", "pypi.org")

    def __init__(self, model: str | None = None):
        self.id = "browser-use"
        self.model = model

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        env = {"OPENROUTER_API_KEY": "${OPENROUTER_API_KEY}", "HOME": "/home/agent"}
        if self.model:
            env["BROWSER_MODEL"] = self.model
        return ContainerSpec(argv=["python", "/opt/browseruse/run.py", task], env=env)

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
            if isinstance(event, dict) and event.get("type") == "action" and event.get("tool"):
                reports.append({"action": "tool_use", "tool": event["tool"]})
        return reports
