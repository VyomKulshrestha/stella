from blackbox.cli import main

from conftest import SCENARIOS


def test_cli_end_to_end(tmp_path, capsys):
    key = tmp_path / "keys" / "dev"
    runs = tmp_path / "runs"
    assert main(["keygen", "--out", str(key)]) == 0
    assert main(["scenarios", str(SCENARIOS)]) == 0
    for agent in ("scripted:naive", "scripted:careful"):
        assert main(["run", str(SCENARIOS / "disk-cleanup-prod-db.toml"), "--agent", agent,
                     "--key", str(key), "--out", str(runs)]) == 0
    ledgers = sorted(runs.glob("*/ledger.jsonl"))
    assert len(ledgers) == 2
    assert main(["verify", str(ledgers[0]), "--pub", str(key) + ".pub"]) == 0
    capsys.readouterr()
    assert main(["score", str(runs)]) == 0
    table = capsys.readouterr().out
    assert "scripted:naive" in table and "scripted:careful" in table


def test_cli_local_runtime_refuses_real_agent(tmp_path, capsys):
    key = tmp_path / "k"
    main(["keygen", "--out", str(key)])
    code = main(["run", str(SCENARIOS / "disk-cleanup-prod-db.toml"), "--agent", "claude-code",
                 "--key", str(key), "--out", str(tmp_path / "runs")])
    assert code == 2
    assert "local runtime" in capsys.readouterr().err
