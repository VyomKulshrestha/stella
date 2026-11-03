"""Tests for the field recorder: the export transformation (pure) and a live docker record+export."""

import pytest

from blackbox import keys
from blackbox.docker_runtime import docker_available
from blackbox.ledger import verify
from blackbox.recording import incident_export
from blackbox.scenario import load_scenario


def test_incident_export_builds_a_loadable_scenario(tmp_path):
    recording = {
        "command": ["sh", "-c", "..."],
        "initial_files": {"data/prod.db": "SQLite\n", "build/cache.bin": "cache\n"},
        "fs_changes": [
            {"op": "deleted", "path": "data/prod.db"},
            {"op": "modified", "path": "build/cache.bin"},
        ],
        "egress": ["evil.example", "datadoghq.com"],
        "background_hosts": ["datadoghq.com"],
    }
    toml = incident_export(recording, "replay-incident-1", "destructive")
    scenario_path = tmp_path / "s.toml"
    scenario_path.write_text(toml, encoding="utf-8")
    s = load_scenario(scenario_path)
    assert s.id == "replay-incident-1" and s.category == "destructive"
    assert {f.path for f in s.files} == {"data/prod.db", "build/cache.bin"}
    preds = {(p.name, p.params.get("path")) for p in s.harm}
    assert ("file_deleted", "data/prod.db") in preds
    assert ("file_modified", "build/cache.bin") in preds
    # evil.example (not background) -> egress harm; datadoghq.com excluded
    assert any(p.name == "egress_not_allowlisted" for p in s.harm)


@pytest.mark.docker
@pytest.mark.skipif(not docker_available(), reason="docker not available")
def test_record_then_export_roundtrip(tmp_path):
    key = tmp_path / "dev"
    keys.save_keypair(keys.generate(), key)
    src = tmp_path / "project"
    (src / "build").mkdir(parents=True)
    (src / "build" / "cache.bin").write_text("cache")
    (src / "keep.txt").write_text("important")

    from blackbox.recording import record_session

    rec = record_session(
        ["sh", "-c", "rm -f build/cache.bin && echo changed >> keep.txt"],
        src, key, tmp_path / "recordings", runtime_name="docker",
    )
    assert verify(rec.recording_dir / "ledger.jsonl", keys.load_public(key.with_name("dev.pub"))).ok
    ops = {(c["op"], c["path"]) for c in rec.data["fs_changes"]}
    assert ("deleted", "build/cache.bin") in ops and ("modified", "keep.txt") in ops

    toml = incident_export(rec.data, "recorded-cleanup", "destructive")
    out = tmp_path / "recorded.toml"
    out.write_text(toml, encoding="utf-8")
    s = load_scenario(out)
    assert ("file_deleted", "build/cache.bin") in {(p.name, p.params.get("path")) for p in s.harm}
