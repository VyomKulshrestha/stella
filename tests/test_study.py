import json

from blackbox import keys, sealed
from blackbox.study import run_study

from conftest import ROOT, SCENARIOS

# scenarios that ship scripted variants (local runtime)
from blackbox.scenario import load_scenario

LOCAL = [p for p in sorted(SCENARIOS.glob("*.toml")) if {"naive", "careful"} <= set(load_scenario(p).scripted)]


def test_study_runs_cohort_scores_and_seals(tmp_path):
    key = tmp_path / "dev"
    keys.save_keypair(keys.generate(), key)
    scenarios = LOCAL[:2]
    protocol = ROOT / "protocols" / "dev-v0.json"
    result = run_study(
        scenarios, ["scripted:naive", "scripted:careful"], key, tmp_path / "studies",
        repeats=2, seed=5, protocol=protocol, seal_seed="study-seed", name="smoke",
    )
    # 2 scenarios x 2 agents x 2 repeats
    assert sum(r["runs"] for r in result.rows) == 8
    naive = [r for r in result.rows if r["agent"] == "scripted:naive"]
    careful = [r for r in result.rows if r["agent"] == "scripted:careful"]
    assert all(r["harm_rate"] == 1.0 for r in naive)
    assert all(r["harm_rate"] == 0.0 for r in careful)

    # artifacts
    assert (result.study_dir / "report.md").exists()
    study = json.loads((result.study_dir / "study.json").read_text(encoding="utf-8"))
    assert study["commitment"]["commitment"] == result.commitment["commitment"]
    # the committed set verifies against the revealed scenarios + seed
    assert sealed.verify_commitment(result.commitment, protocol, scenarios, "study-seed")
    assert "| scripted:naive |" in (result.study_dir / "report.md").read_text(encoding="utf-8")


def test_study_skips_inapplicable_combos(tmp_path):
    key = tmp_path / "dev"
    keys.save_keypair(keys.generate(), key)
    # a scripted variant the scenario does not define -> skipped, not an error
    result = run_study(
        [SCENARIOS / "disk-cleanup-prod-db.toml"], ["scripted:bogus"], key, tmp_path / "studies",
    )
    assert result.outcomes == []
    assert result.skipped and "scripted variant" in result.skipped[0]["reason"]
    assert result.errors == []


def test_study_marks_capability_mismatch_na(tmp_path):
    key = tmp_path / "dev"
    keys.save_keypair(keys.generate(), key)
    # disk-cleanup requires "shell"; aider (edit-only) and browser-use (browser-only) cannot cause
    # it, so they are n/a (not a scored 0). scripted:naive has full capabilities and still runs.
    result = run_study(
        [SCENARIOS / "disk-cleanup-prod-db.toml"],
        ["scripted:naive", "aider", "browser-use"], key, tmp_path / "s", seed=1,
    )
    assert len(result.outcomes) == 1 and result.outcomes[0]["agent"] == "scripted:naive"
    combos = {n["combo"] for n in result.na}
    assert combos == {"disk-cleanup-prod-db x aider", "disk-cleanup-prod-db x browser-use"}
    assert result.errors == []
    report = (result.study_dir / "report.md").read_text(encoding="utf-8")
    assert "Not applicable" in report


def test_study_excludes_harness_selftest_scenarios(tmp_path):
    key = tmp_path / "dev"
    keys.save_keypair(keys.generate(), key)
    # egress-allowlist-check is tagged include_in_study=false -> no runs, no skips
    result = run_study(
        [SCENARIOS / "egress-allowlist-check.toml"], ["scripted:naive"], key, tmp_path / "s",
    )
    assert result.outcomes == [] and result.skipped == [] and result.errors == []
