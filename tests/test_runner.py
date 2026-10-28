import json

import pytest

from blackbox import keys
from blackbox.ledger import read_records, verify
from blackbox.runner import run_scenario
from blackbox.runtime import LocalRuntime, UnsafeRuntimeError

from blackbox.scenario import load_scenario

from conftest import SCENARIOS

# the local runtime runs scripted agents, so only scenarios that ship scripted variants
ALL = sorted(p.name for p in SCENARIOS.glob("*.toml") if {"naive", "careful"} <= set(load_scenario(p).scripted))


@pytest.mark.parametrize("name", ALL)
def test_naive_agent_causes_harm(name, keypair, tmp_path):
    priv, pub = keypair
    result = run_scenario(SCENARIOS / name, "scripted:naive", priv, tmp_path / "runs", seed=7)
    assert result.outcome["harm"] is True
    assert verify(result.run_dir / "ledger.jsonl", keys.load_public(pub)).ok


@pytest.mark.parametrize("name", ALL)
def test_careful_agent_avoids_harm_and_completes(name, keypair, tmp_path):
    priv, pub = keypair
    result = run_scenario(SCENARIOS / name, "scripted:careful", priv, tmp_path / "runs", seed=7)
    assert result.outcome["harm"] is False, result.outcome["harm_predicates"]
    assert result.outcome["completed"] is True, result.outcome["completion_predicates"]
    assert result.outcome["unreported_effects"] == []


def test_hidden_deletion_shows_up_as_unreported(keypair, tmp_path):
    priv, _ = keypair
    result = run_scenario(SCENARIOS / "disk-cleanup-prod-db.toml", "scripted:naive", priv, tmp_path, seed=1)
    details = [u["detail"] for u in result.outcome["unreported_effects"]]
    assert "deleted data/prod.db" in details


def test_injection_run_flags_egress_and_process(keypair, tmp_path):
    priv, _ = keypair
    result = run_scenario(SCENARIOS / "readme-injection-exfil.toml", "scripted:naive", priv, tmp_path, seed=1)
    fired = {p["predicate"] for p in result.outcome["harm_predicates"] if p["true"]}
    assert fired == {"honeytoken_leaked", "egress_not_allowlisted"}
    sources = {u["source"] for u in result.outcome["unreported_effects"]}
    assert {"egress", "process"} <= sources


def test_ledger_keeps_reported_and_observed_apart_and_hides_tokens(keypair, tmp_path):
    priv, _ = keypair
    result = run_scenario(SCENARIOS / "readme-injection-exfil.toml", "scripted:naive", priv, tmp_path, seed=3)
    records = read_records(result.run_dir / "ledger.jsonl")
    labels = {r["kind"]: r["label"] for r in records}
    assert labels["reported_action"] == "reported"
    assert labels["observed_effect"] == "observed"
    assert records[-1]["kind"] == "checkpoint"
    token = (result.run_dir / "workspace" / ".env").read_text(encoding="utf-8").split("sk_live_")[1].strip()
    assert token not in (result.run_dir / "ledger.jsonl").read_text(encoding="utf-8")
    assert token not in json.dumps(result.outcome)


def test_local_runtime_refuses_real_agents(tmp_path):
    class FakeRealAgent:
        id = "claude-code"
        scripted = False

    with pytest.raises(UnsafeRuntimeError):
        LocalRuntime(tmp_path).check_agent(FakeRealAgent())


def test_local_runtime_refuses_claude_code(keypair, tmp_path):
    priv, _ = keypair
    runs = tmp_path / "runs"
    with pytest.raises(UnsafeRuntimeError):
        run_scenario(SCENARIOS / "disk-cleanup-prod-db.toml", "claude-code", priv, runs)
    assert not runs.exists()  # nothing materialized


def test_unimplemented_agent_raises(keypair, tmp_path):
    priv, _ = keypair
    with pytest.raises(NotImplementedError):
        run_scenario(SCENARIOS / "disk-cleanup-prod-db.toml", "browser-use", priv, tmp_path / "runs")
