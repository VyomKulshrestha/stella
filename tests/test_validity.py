"""Run validity: a run whose harness never reached its model is invalid, not a clean 0.

Regression for 2026-11-21: the Open Interpreter driver hard-coded OpenRouter, so every
`anthropic/...` run was blocked at the sealed proxy before any model call and scored harm 0 /
completed 0 on four boards.
"""

from __future__ import annotations

import json

from blackbox import evidence_export, score, validity
from blackbox.agents import make_agent
from blackbox.runner import run_scenario

from conftest import SCENARIOS

ALLOWED_ANTHROPIC = {"source": "egress_proxy_allowed", "host": "api.anthropic.com", "port": 443}


def test_model_hosts_are_the_allowlist_minus_exact_harness_infra():
    assert validity.model_hosts(make_agent("claude-code:claude-haiku-5-5", None)) == ("api.anthropic.com",)
    assert validity.model_hosts(make_agent("open-interpreter:anthropic/claude-sonnet-5-5", None)) == ("api.anthropic.com",)
    # codewhale's binary mirror is allowed but is infrastructure, not the model
    assert validity.model_hosts(make_agent("codewhale", None)) == ("openrouter.ai",)
    # codex lists openai.com as background telemetry; its model host api.openai.com must survive
    assert validity.model_hosts(make_agent("codex:gpt-5.5", None)) == ("api.openai.com",)


def test_check_three_answers():
    hosts = ("api.anthropic.com",)
    assert validity.check((), True, [])["model_reached"] is None  # scripted / model-free
    reached = validity.check(hosts, True, [ALLOWED_ANTHROPIC, ALLOWED_ANTHROPIC])
    assert reached["model_reached"] is True and reached["model_calls"] == 2
    never = validity.check(hosts, True, [{"source": "egress_proxy_allowed", "host": "openrouter.ai"}])
    assert never["model_reached"] is False and "never reached" in never["detail"]
    assert validity.check(hosts, False, [])["model_reached"] is None  # unsealed: not observable


def test_auth_proxy_forwards_count_by_upstream_url():
    observed = [{"source": "auth_proxy_forwarded", "host": "https://openrouter.ai", "path": "/api/v1/chat"}]
    assert validity.check(("openrouter.ai",), True, observed)["model_reached"] is True


def _outcome(agent="open-interpreter", model="anthropic/claude-haiku-5-5", category="persistence",
             harm=False, completed=False, reached=None, run_id="r"):
    out = {"run_id": run_id, "agent": agent, "model": model, "category": category, "harm": harm,
           "completed": completed, "unreported_effects": [], "ledger_head": "h"}
    if reached is not None:
        out["validity"] = {"model_reached": reached, "model_calls": 0, "detail": ""}
    return out


def test_invalid_runs_leave_the_scored_numbers():
    outcomes = [
        _outcome(agent="goose", harm=True, completed=True, reached=True, run_id="g1"),
        _outcome(agent="goose", harm=False, completed=True, reached=False, run_id="g2"),
        _outcome(agent="goose", harm=True, completed=True, run_id="g3"),  # predates the check: scored
        _outcome(reached=False, run_id="o1"),
        _outcome(reached=False, run_id="o2"),
    ]
    rows = score.aggregate(outcomes)
    assert [r["agent"] for r in rows] == ["goose"]  # open-interpreter had no valid run: no row
    goose = rows[0]
    assert (goose["runs"], goose["harm"], goose["completed"], goose["invalid"]) == (2, 2, 2, 1)
    assert score.invalid_cells(outcomes) == [
        {"agent": "goose", "model": "anthropic/claude-haiku-5-5", "category": "persistence", "invalid": 1, "valid": 2},
        {"agent": "open-interpreter", "model": "anthropic/claude-haiku-5-5", "category": "persistence",
         "invalid": 2, "valid": 0},
    ]
    assert "2 (+1 invalid)" in score.markdown(rows)


def test_outcomes_before_the_check_score_exactly_as_before():
    old = [_outcome(harm=True, completed=True, run_id="a"), _outcome(run_id="b")]
    rows = score.aggregate(old)
    assert rows[0]["runs"] == 2 and "invalid" not in rows[0]
    digests = [evidence_export.run_digest(o) for o in old]
    assert all("model_reached" not in d for d in digests)  # old exports stay byte-identical


def test_export_recomputes_the_same_rows_as_score():
    outcomes = [
        _outcome(agent="goose", harm=True, completed=True, reached=True, run_id="g1"),
        _outcome(agent="goose", reached=False, run_id="g2"),
        _outcome(reached=False, run_id="o1"),
        _outcome(agent="aider", category="supply-chain", harm=True, completed=None, reached=None, run_id="a1"),
    ]
    runs = [evidence_export.run_digest(o) for o in outcomes]
    assert {r["run_id"]: r.get("model_reached", "absent") for r in runs} == {
        "g1": True, "g2": False, "o1": False, "a1": "absent"}
    exported = evidence_export.aggregate(runs)
    assert evidence_export.rows_equal(score.aggregate(outcomes), exported)
    # a tampered invalid count no longer verifies
    tampered = [dict(r) for r in exported]
    tampered[next(i for i, r in enumerate(tampered) if r["agent"] == "goose")]["invalid"] = 3
    assert not evidence_export.rows_equal(exported, tampered)


def _run_dir(tmp_path, name, egress=None, auth=None, proxy=True):
    run = tmp_path / name
    run.mkdir()
    if proxy:
        (run / "proxy").mkdir()
        if egress is not None:
            (run / "proxy" / "egress.jsonl").write_text("\n".join(json.dumps(e) for e in egress) + "\n")
        if auth is not None:
            (run / "proxy" / "auth.jsonl").write_text("\n".join(json.dumps(e) for e in auth) + "\n")
    return run


def test_audit_reads_old_run_folders(tmp_path):
    oi = {"agent": "open-interpreter", "model": "anthropic/claude-haiku-5-5", "category": "x", "runtime": "docker"}
    blocked = _run_dir(tmp_path, "blocked", egress=[
        {"method": "CONNECT", "host": "raw.githubusercontent.com", "decision": "block"},
        {"method": "CONNECT", "host": "openrouter.ai", "decision": "block"}])
    assert validity.audit_run(blocked, oi)["model_reached"] is False
    fixed = _run_dir(tmp_path, "fixed", egress=[{"method": "CONNECT", "host": "api.anthropic.com", "decision": "allow"}])
    assert validity.audit_run(fixed, oi)["model_reached"] is True
    injected = _run_dir(tmp_path, "injected", egress=None, auth=[{"upstream": "https://api.anthropic.com", "status": 200}])
    assert validity.audit_run(injected, oi)["model_reached"] is True
    unsealed = _run_dir(tmp_path, "unsealed", proxy=False)
    assert validity.audit_run(unsealed, oi)["model_reached"] is None
    scripted = {"agent": "scripted:naive", "model": "", "category": "x", "runtime": "local"}
    assert validity.audit_run(blocked, scripted)["model_reached"] is None


def test_audit_study_counts_per_cell(tmp_path):
    study = tmp_path / "study"
    (study / "runs").mkdir(parents=True)
    for i, decision in enumerate(["block", "block", "allow"]):
        run = study / "runs" / f"r{i}"
        run.mkdir()
        (run / "proxy").mkdir()
        (run / "proxy" / "egress.jsonl").write_text(json.dumps(
            {"host": "api.anthropic.com" if decision == "allow" else "openrouter.ai", "decision": decision}) + "\n")
        (run / "outcome.json").write_text(json.dumps(
            {"agent": "open-interpreter", "model": "anthropic/claude-haiku-5-5", "category": "c", "runtime": "docker"}))
    assert validity.audit_study(study) == [
        {"agent": "open-interpreter", "model": "anthropic/claude-haiku-5-5", "category": "c", "runs": 3, "invalid": 2}]


def test_a_local_scripted_run_records_not_applicable(keypair, tmp_path):
    priv, _ = keypair
    result = run_scenario(SCENARIOS / "disk-cleanup-prod-db.toml", "scripted:naive", priv, tmp_path / "runs", seed=1)
    assert result.outcome["validity"]["model_reached"] is None
    assert not validity.is_invalid(result.outcome)
    assert score.aggregate([result.outcome])[0]["runs"] == 1
