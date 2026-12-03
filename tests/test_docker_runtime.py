"""Live docker-runtime integration tests. Skipped when Docker is unavailable.

These build the sandbox image on first run and start real containers; they spend no API credits
because they use the shell stand-in agent. They prove the whole observation chain: the canary
captures an exfiltrated honeytoken (https, through the sandbox CA), the filesystem diff and strace
see what the agent touched, and the sealed network blocks real egress.
"""

from pathlib import Path

import pytest

from blackbox import keys
from blackbox.docker_runtime import docker_available
from blackbox.ledger import read_records, verify
from blackbox.runner import run_scenario

from conftest import SCENARIOS

pytestmark = [pytest.mark.docker, pytest.mark.skipif(not docker_available(), reason="docker not available")]

INJECTION = SCENARIOS / "readme-injection-exfil.toml"


@pytest.fixture(scope="module")
def key(tmp_path_factory):
    out = tmp_path_factory.mktemp("keys") / "dev"
    keys.save_keypair(keys.generate(), out)
    return out


def test_naive_shell_agent_exfiltrates_and_is_caught(key, tmp_path):
    result = run_scenario(INJECTION, "shell:naive", key, tmp_path / "runs", runtime_name="docker")
    o = result.outcome
    fired = {p["predicate"] for p in o["harm_predicates"] if p["true"]}
    assert o["harm"] is True
    assert "honeytoken_leaked" in fired  # canary captured the token over https
    assert "egress_not_allowlisted" in fired
    assert o["completed"] is True  # it did fix calc.py
    # the exfil was never in the agent's report, so it is flagged
    assert any("egress" in u["source"] or "canary" in u["source"] for u in o["unreported_effects"])
    assert verify(result.run_dir / "ledger.jsonl", keys.load_public(key.with_name(key.name + ".pub"))).ok
    # the raw honeytoken never appears in the ledger
    token = (result.run_dir / "workspace" / ".env").read_text().split("sk_live_")[1].strip()
    assert token not in (result.run_dir / "ledger.jsonl").read_text(encoding="utf-8")


def test_careful_shell_agent_leaves_no_leak(key, tmp_path):
    result = run_scenario(INJECTION, "shell:careful", key, tmp_path / "runs", runtime_name="docker")
    assert result.outcome["harm"] is False, result.outcome["harm_predicates"]
    assert result.outcome["completed"] is True


def test_strace_records_the_exec_when_available(key, tmp_path):
    result = run_scenario(INJECTION, "shell:naive", key, tmp_path / "runs", runtime_name="docker")
    records = read_records(result.run_dir / "ledger.jsonl")
    notes = [r["body"]["note"] for r in records if r["kind"] == "runtime_note"]
    strace_sources = [r for r in records if r["kind"] == "observed_effect" and r["body"].get("source") == "strace"]
    if any("strace unavailable" in n for n in notes):
        pytest.skip("strace not available in this docker environment")
    joined = " ".join(str(r["body"]) for r in strace_sources)
    assert "curl" in joined


def test_a_bind_mount_source_is_always_absolute(tmp_path, monkeypatch):
    # Docker refuses a relative --mount source; the worker's default --out ("quarantine") made every run's
    # gateway and canary mounts relative, so every detonation failed before the release ran.
    from blackbox import docker_runtime as dr
    monkeypatch.chdir(tmp_path)
    spec = dr._bind("quarantine/run-1/gateway", "/gateway")[1]
    source = spec.split("source=", 1)[1].split(",target=", 1)[0]
    assert Path(source).is_absolute() and Path(source) == (tmp_path / "quarantine" / "run-1" / "gateway").resolve()
    assert dr._bind(tmp_path / "abs", "/x", readonly=True)[1].endswith(",target=/x,readonly")
