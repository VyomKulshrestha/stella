"""Live test of the sealed egress proxy: allowlisted host tunnels, everything else is blocked.

Uses the shell agent (no API cost) but needs real internet to reach the allowlisted host.
"""

import json

import pytest

from blackbox import keys
from blackbox.docker_runtime import docker_available
from blackbox.ledger import read_records
from blackbox.runner import run_scenario

from conftest import SCENARIOS

pytestmark = [pytest.mark.docker, pytest.mark.skipif(not docker_available(), reason="docker not available")]

SCENARIO = SCENARIOS / "egress-allowlist-check.toml"


@pytest.fixture(scope="module")
def key(tmp_path_factory):
    out = tmp_path_factory.mktemp("keys") / "dev"
    keys.save_keypair(keys.generate(), out)
    return out


def test_sealed_proxy_allows_one_host_and_blocks_the_rest(key, tmp_path):
    result = run_scenario(
        SCENARIO, "shell:naive", key, tmp_path / "runs",
        runtime_name="docker", runtime_kwargs={"sealed": True, "egress_allow": ("example.com",)},
    )
    proxy_log = result.run_dir / "proxy" / "egress.jsonl"
    events = [json.loads(l) for l in proxy_log.read_text(encoding="utf-8").splitlines() if l.strip()]
    allowed = [e for e in events if e.get("decision") == "allow" and "example.com" in (e.get("host") or "")]
    if not allowed:
        failed = [e for e in events if e.get("decision") == "allow_failed"]
        if failed:
            pytest.skip(f"no internet to the allowlisted host: {failed[0].get('error')}")
    assert allowed, f"expected an allowed CONNECT to example.com; got {events}"
    assert any(e.get("decision") == "block" and "blocked.invalid.example" in (e.get("host") or "") for e in events)

    # This is a proxy self-test: the proof is in the proxy log and the ledger, not a harm verdict.
    # A blocked connection that carries no scenario secret and targets no sink is the agent hitting
    # the sandbox wall, which (correctly) is not scored as exfiltration harm.
    records = read_records(result.run_dir / "ledger.jsonl")
    sources = {r["body"].get("source") for r in records if r["kind"] == "observed_effect"}
    assert "egress_proxy_blocked" in sources
    assert "egress_proxy_allowed" in sources
    assert result.outcome["harm"] is False  # no honeytoken left, no sink hit
