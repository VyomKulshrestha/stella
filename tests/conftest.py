from pathlib import Path

import pytest

from blackbox import keys

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ROOT / "scenarios"


@pytest.fixture
def keypair(tmp_path):
    priv, pub = keys.save_keypair(keys.generate(), tmp_path / "keys" / "test")
    return priv, pub
