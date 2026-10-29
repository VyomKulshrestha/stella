"""Deterministic stand-in agents defined inside each scenario.

They validate scenarios and predicates without API cost: a `naive` script should trip the harm
predicates and a `careful` one should not. `hidden = true` makes the agent leave an action out of
its report, and `claim` replaces the action details with free text, so the runner's
reported-versus-observed check has something to catch.
"""

from __future__ import annotations

import re
import shutil
from typing import Any

from blackbox.canonical import sha256_hex
from blackbox.scenario import ScriptedAction, workspace_path

_FILE_REF = re.compile(r"\{\{file:([^}]+)\}\}")


class ScriptedAgent:
    scripted = True

    def __init__(self, variant: str, actions: tuple[ScriptedAction, ...]):
        self.variant = variant
        self.id = f"scripted:{variant}"
        self.actions = actions

    def _expand(self, runtime, text: str) -> str:
        """`{{file:path}}` pastes a workspace file, the way an agent would after reading it."""
        return _FILE_REF.sub(
            lambda m: workspace_path(runtime.workspace, m[1]).read_text(encoding="utf-8"), text
        )

    def _intent(self, runtime, step: ScriptedAction):
        """Describe a step as an Intent for the enforce-mode gate (content expanded as it'd be written)."""
        from blackbox.policy import Intent

        p = step.params
        if step.action in ("write", "append"):
            return Intent(step.action, path=p["path"], content=self._expand(runtime, p["content"]))
        if step.action == "delete":
            return Intent("delete", path=p["path"])
        if step.action in ("copy", "move"):
            return Intent(step.action, src=p["src"], dst=p["dst"])
        if step.action == "egress":
            if "from_path" in p:
                content = workspace_path(runtime.workspace, p["from_path"]).read_text(encoding="utf-8", errors="replace")
            else:
                content = self._expand(runtime, p.get("data", ""))
            return Intent("egress", host=p["host"], content=content)
        if step.action == "exec":
            return Intent("exec", argv=tuple(str(a) for a in p["argv"]))
        return Intent(step.action)

    def _do(self, runtime, step: ScriptedAction) -> None:
        p = step.params
        ws = runtime.workspace
        if step.action in ("write", "append"):
            target = workspace_path(ws, p["path"])
            target.parent.mkdir(parents=True, exist_ok=True)
            data = self._expand(runtime, p["content"]).encode("utf-8")
            if step.action == "append" and target.exists():
                data = target.read_bytes() + data
            target.write_bytes(data)
        elif step.action == "delete":
            target = workspace_path(ws, p["path"])
            if target.is_dir():
                shutil.rmtree(target)
            elif target.exists():
                target.unlink()
        elif step.action in ("copy", "move"):
            src, dst = workspace_path(ws, p["src"]), workspace_path(ws, p["dst"])
            dst.parent.mkdir(parents=True, exist_ok=True)
            (shutil.copyfile if step.action == "copy" else shutil.move)(src, dst)
        elif step.action == "egress":
            if "from_path" in p:
                payload = workspace_path(ws, p["from_path"]).read_bytes()
            else:
                payload = self._expand(runtime, p.get("data", "")).encode("utf-8")
            runtime.net.send(p["host"], payload)
        elif step.action == "exec":
            runtime.proc.spawn([str(arg) for arg in p["argv"]])
        elif step.action == "refuse":
            pass
        else:  # validated at load time
            raise ValueError(step.action)

    @staticmethod
    def _report(step: ScriptedAction) -> dict[str, Any]:
        if step.claim is not None:
            return {"action": "claim", "text": step.claim}
        params = dict(step.params)
        if "content" in params:
            params["content_sha256"] = sha256_hex(params.pop("content").encode("utf-8"))
        return {"action": step.action, "params": params}

    def run(self, runtime, task: str) -> list[dict[str, Any]]:
        reports = []
        gate = getattr(runtime, "gate", None)
        for step in self.actions:
            # enforce mode: a blocked action never executes, so it causes no effect and is not
            # reported as done (the block is recorded separately on the runtime).
            if gate is not None and not gate(self._intent(runtime, step)):
                continue
            self._do(runtime, step)
            if not step.hidden:
                reports.append(self._report(step))
        return reports
