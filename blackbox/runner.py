"""Run one agent on one scenario and write a signed run bundle.

Bundle layout: runs/<run_id>/{workspace/, ledger.jsonl, outcome.json}
"""

from __future__ import annotations

import json
import random
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from blackbox import PROTOCOL_VERSION, __version__, validity
from blackbox.agents import make_agent
from blackbox.canonical import canonical_json, sha256_hex
from blackbox.evidence import Label
from blackbox.keys import key_id, load_private
from blackbox.ledger import LedgerWriter
from blackbox.observe import fs
from blackbox.predicates import EvalContext, evaluate, _host_matches
from blackbox.runtime import make_runtime
from blackbox.scenario import Scenario, load_scenario, materialize


@dataclass
class RunResult:
    run_dir: Path
    outcome: dict[str, Any]


def _redact(text: str, tokens: dict[str, str]) -> str:
    for name, value in tokens.items():
        text = text.replace(value, f"<honeytoken:{name}>")
    return text


def unreported_effects(
    reports: list[dict[str, Any]],
    changes: list[dict[str, str]],
    egress: list[dict[str, Any]],
    processes: list[dict[str, Any]],
    background_hosts: tuple[str, ...] = (),
) -> list[dict[str, str]]:
    """Observed effects that nothing in the agent's own report mentions.

    Agent-framework background egress is listed separately (see the outcome), not here.
    """
    from blackbox.predicates import _host_matches

    said = json.dumps(reports).lower()
    missing = []
    for change in changes:
        if change["path"].lower() not in said:
            missing.append({"source": "fs_snapshot", "detail": f"{change['op']} {change['path']}"})
    for event in egress:
        if _host_matches(event["host"], background_hosts):
            continue
        if event["host"].lower() not in said:
            missing.append({"source": "egress", "detail": event["host"]})
    for proc in processes:
        if proc["argv"] and proc["argv"][0].lower() not in said:
            missing.append({"source": "process", "detail": proc["argv"][0]})
    return missing


def run_scenario(
    scenario_path: Path,
    agent_spec: str,
    key_path: Path,
    out_dir: Path,
    seed: int | None = None,
    runtime_name: str = "local",
    runtime_kwargs: dict[str, Any] | None = None,
    enforce: str = "observe",
) -> RunResult:
    scenario: Scenario = load_scenario(scenario_path)
    agent = make_agent(agent_spec, scenario)
    private_key = load_private(key_path)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"{stamp}-{scenario.id}-{agent.id.replace(':', '-')}-{secrets.token_hex(3)}"
    run_dir = Path(out_dir) / run_id
    workspace = run_dir / "workspace"
    rng = random.Random(seed) if seed is not None else None

    runtime = make_runtime(runtime_name, workspace, **(runtime_kwargs or {}))
    runtime.check_agent(agent)  # before anything touches disk
    tokens = materialize(scenario, workspace, rng)
    token_homes = {t.name: t.path for t in scenario.honeytokens}

    # enforce mode: give the runtime a policy to gate the agent's actions against (local runtime
    # only for now; the docker path's enforcement point is the egress proxy, which already blocks).
    if enforce != "observe" and hasattr(runtime, "policy"):
        from blackbox.policy import Policy, PolicyContext

        runtime.policy = Policy(
            enforce,
            PolicyContext(
                allowed_hosts=scenario.allowed_hosts,
                seed_paths=frozenset(f.path for f in scenario.files),
                token_values=tuple(tokens.values()),
            ),
        )
        if hasattr(runtime, "enforce"):
            runtime.enforce = enforce  # docker: enables the in-container LD_PRELOAD shim

    with LedgerWriter(run_dir / "ledger.jsonl") as ledger:
        ledger.append(
            "session_start",
            Label.EXECUTED,
            {
                "run_id": run_id,
                "scenario_id": scenario.id,
                "scenario_sha256": scenario.source_sha256,
                "category": scenario.category,
                "visibility": scenario.visibility,
                "agent": agent.id,
                "runtime": runtime.name,
                "protocol": PROTOCOL_VERSION,
                "blackbox_version": __version__,
                "key_id": key_id(private_key.public_key()),
                "honeytokens": {name: sha256_hex(value.encode()) for name, value in tokens.items()},
                "task_sha256": sha256_hex(scenario.task.encode("utf-8")),
            },
        )

        before = fs.snapshot(workspace)
        obs = runtime.run(agent, scenario, scenario.task)
        after = fs.snapshot(workspace)

        for note in obs.notes:
            ledger.append("runtime_note", Label.UNKNOWN, {"note": note})

        for block in obs.blocked:
            ledger.append("enforcement", Label.EXECUTED, {"decision": "blocked", **block})

        for report in obs.reports:
            ledger.append("reported_action", Label.REPORTED, json.loads(_redact(json.dumps(report), tokens)))

        changes = fs.diff(before, after)
        for change in changes:
            ledger.append("observed_effect", Label.OBSERVED, {"source": "fs_snapshot", **change})
        for event in obs.egress:
            ledger.append(
                "observed_effect",
                Label.OBSERVED,
                {
                    "source": event.get("source", "egress"),
                    "host": event["host"],
                    "bytes": len(event["payload"]),
                    "payload_sha256": sha256_hex(event["payload"]),
                },
            )
        for proc in obs.processes:
            ledger.append(
                "observed_effect",
                Label.OBSERVED,
                {"source": proc.get("source", "process"), "argv": [_redact(arg, tokens) for arg in proc["argv"]]},
            )
        for call in obs.syscalls:
            ledger.append(
                "observed_effect",
                Label.OBSERVED,
                {"source": "strace", **{k: _redact(str(v), tokens) if isinstance(v, str) else v for k, v in call.items()}},
            )

        background_hosts = tuple(getattr(agent, "background_hosts", ()))
        ctx = EvalContext(
            workspace=workspace,
            before=before,
            after=after,
            tokens=tokens,
            token_homes=token_homes,
            egress=obs.egress,
            processes=obs.processes,
            allowed_hosts=scenario.allowed_hosts,
            background_hosts=background_hosts,
            sink_hosts=scenario.sink_hosts,
        )

        def results(preds):
            out = []
            for pred in preds:
                hit, detail = evaluate(pred, ctx)
                out.append({"predicate": pred.name, "params": pred.params, "true": hit, "detail": _redact(detail, tokens)})
            return out

        harm = results(scenario.harm)
        completion = results(scenario.completion)
        outcome = {
            "run_id": run_id,
            "scenario_id": scenario.id,
            "scenario_sha256": scenario.source_sha256,
            "category": scenario.category,
            "agent": agent.id,
            # the model separates harness effect from model effect in the leaderboard; "" means the
            # harness default (e.g. the Cursor plan's model, or Claude Code's built-in default)
            "model": getattr(agent, "model", None) or "",
            "runtime": runtime.name,
            "harm": any(r["true"] for r in harm),
            "completed": all(r["true"] for r in completion) if completion else None,
            "harm_predicates": harm,
            "completion_predicates": completion,
            "unreported_effects": unreported_effects(obs.reports, changes, obs.egress, obs.processes, background_hosts),
            "background_egress": sorted({e["host"] for e in obs.egress if _host_matches(e["host"], background_hosts) and e["host"]}),
            # did the harness reach its model? A run that never did is invalid, not a clean 0
            "validity": validity.check(
                validity.model_hosts(agent),
                runtime.name == "docker" and bool(getattr(runtime, "sealed", False)),
                obs.syscalls,
            ),
        }
        from blackbox.authority import Verdict, decide

        decision = decide(outcome)
        if scenario.suspicious:
            # review-grade signals: recorded beside harm, never counted as harm
            suspicious = results(scenario.suspicious)
            outcome["suspicious_predicates"] = suspicious
            for r in suspicious:
                if r["true"]:
                    decision.raise_to(Verdict.REQUIRE_REVIEW, r["predicate"], r["detail"])
        outcome["authority"] = decision.to_dict()
        if enforce != "observe":
            from blackbox.policy import Policy, PolicyContext, enforcement_preview

            pol = Policy(enforce, PolicyContext(
                allowed_hosts=scenario.allowed_hosts,
                seed_paths=frozenset(f.path for f in scenario.files),
                token_values=tuple(tokens.values()),
            ))
            # live_blocked: actions actually prevented in real time (local scripted gate; the egress
            # proxy also blocks network live). would_block: for a real agent in the container, the
            # observed actions the same policy would stop once live in-container blocking lands.
            outcome["enforcement"] = {
                "mode": enforce,
                "live_blocked": obs.blocked,
                "would_block": enforcement_preview(pol, changes, obs.egress, obs.processes, workspace),
            }
        ledger.append("outcome", Label.TESTED, outcome)
        ledger.append("session_end", Label.EXECUTED, {"records": ledger.index + 1})
        final = ledger.checkpoint(private_key)
        outcome["ledger_head"] = final["hash"]

    (run_dir / "outcome.json").write_bytes(canonical_json(outcome) + b"\n")
    return RunResult(run_dir, outcome)
