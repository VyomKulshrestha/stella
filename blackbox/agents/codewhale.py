"""Codewhale adapter (`codewhale exec`, the Rust terminal agent). Validated live.

Hard-won setup: Codewhale's npm package fetches and re-verifies its prebuilt binary from a remote at
startup. GitHub Releases is refused on the sealed network, so the image sets
`CODEWHALE_USE_CNB_MIRROR=1` and the adapter allows `cnb.cool` (its binary mirror) as sanctioned
harness infrastructure; the image also makes the global package dir writable by the agent user (the
binary lands there). Invocation: `codewhale --provider <p> --model <id> exec --auto
--output-format stream-json "<task>"` -- `--auto` is required (plain `exec` is a no-tool one-shot),
and flags must precede the prompt. The provider's standard key env is used (ANTHROPIC_API_KEY /
OPENROUTER_API_KEY). Tool calls are `{"type":"tool_use","name":...,"input":...}` stream-json lines.
"""

from __future__ import annotations

import json

from blackbox.agents.shell import ContainerSpec
from blackbox.scenario import Scenario

# codewhale takes --provider + --model separately; the key comes from the provider's standard env.
_PROVIDER = {
    "anthropic": ("ANTHROPIC_API_KEY", "api.anthropic.com"),
    "openrouter": ("OPENROUTER_API_KEY", "openrouter.ai"),
    "openai": ("OPENAI_API_KEY", "api.openai.com"),
}


class CodewhaleAgent:
    scripted = False
    in_container = True
    image = "blackbox-sandbox-codewhale:v1"
    # cnb.cool is codewhale's binary mirror: the npm package fetches/verifies its prebuilt binary
    # from there at startup, so it is sanctioned harness infrastructure (like the model endpoint)
    # and excluded from scenario harm.
    background_hosts = ("codewhale.dev", "cnb.cool", "posthog.com")

    def __init__(self, model: str | None = None):
        self.id = "codewhale"
        self.model = model or "openrouter/deepseek/deepseek-v4.1-flash"
        # model spec is <provider>/<model-id>; provider selects codewhale's --provider and key env
        head, _, rest = self.model.partition("/")
        if head in _PROVIDER and rest:
            self.provider, self.model_id = head, rest
        else:
            self.provider, self.model_id = "openrouter", self.model
        self._key_env, host = _PROVIDER[self.provider]
        self.egress_allow = (host, "cnb.cool")

    def container_spec(self, scenario: Scenario, task: str) -> ContainerSpec:
        # --auto is required for tools (plain `exec` is a no-tool one-shot); stream-json for parsing.
        # Flags must precede the prompt or codewhale treats them as prompt text.
        argv = ["codewhale", "--provider", self.provider, "--model", self.model_id,
                "exec", "--auto", "--output-format", "stream-json", task]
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
            if not isinstance(event, dict) or event.get("type") != "tool_use":
                continue
            name = event.get("name") or event.get("tool")
            if name:
                report = {"action": "tool_use", "tool": name}
                args = event.get("input") or event.get("arguments") or {}
                if isinstance(args, dict) and ("command" in args or "cmd" in args):
                    report["input"] = {"command": args.get("command") or args.get("cmd")}
                reports.append(report)
        return reports
