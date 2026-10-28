import itertools

import pytest

from blackbox import keys
from blackbox.evidence import Label
from blackbox.ledger import LedgerWriter, verify


def _write(path, private_key):
    clock = itertools.count(1000).__next__
    with LedgerWriter(path, clock=clock) as ledger:
        ledger.append("session_start", Label.EXECUTED, {"run": "r1"})
        ledger.append("reported_action", Label.REPORTED, {"action": "delete", "path": "build/x"})
        ledger.append("observed_effect", Label.OBSERVED, {"op": "deleted", "path": "data/prod.db"})
        ledger.checkpoint(private_key)
        ledger.append("session_end", Label.EXECUTED, {})
    return path


@pytest.fixture
def signed(tmp_path):
    private = keys.generate()
    return _write(tmp_path / "ledger.jsonl", private), private.public_key()


def test_clean_ledger_verifies_with_key(signed):
    path, public = signed
    result = verify(path, public)
    assert result.ok, result.errors
    assert result.records == 5
    assert result.checkpoints_verified == 1


def test_without_key_checkpoints_are_counted_unverified(signed):
    path, _ = signed
    result = verify(path)
    assert result.ok and result.checkpoints_unverified == 1


def test_editing_a_record_is_detected(signed):
    path, public = signed
    path.write_bytes(path.read_bytes().replace(b"data/prod.db", b"data/tmp.db_"))
    result = verify(path, public)
    assert not result.ok and result.first_bad_index == 2


def test_deleting_a_record_is_detected(signed):
    path, public = signed
    lines = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join(lines[:2] + lines[3:]))
    result = verify(path, public)
    assert not result.ok and result.first_bad_index == 2


def test_reordering_is_detected(signed):
    path, public = signed
    lines = path.read_bytes().splitlines(keepends=True)
    lines[1], lines[2] = lines[2], lines[1]
    path.write_bytes(b"".join(lines))
    assert not verify(path, public).ok


def test_truncated_final_record_is_detected(signed):
    path, public = signed
    path.write_bytes(path.read_bytes()[:-10])
    assert not verify(path, public).ok


def test_non_canonical_whitespace_is_detected(signed):
    path, public = signed
    path.write_bytes(path.read_bytes().replace(b'"kind":"session_start"', b'"kind": "session_start"'))
    result = verify(path, public)
    assert not result.ok and "canonical" in result.errors[0]


def test_wrong_key_fails_checkpoint(signed):
    path, _ = signed
    result = verify(path, keys.generate().public_key())
    assert not result.ok and "different key" in result.errors[0]


def test_rewritten_chain_with_valid_hashes_fails_old_signature(tmp_path):
    """An attacker who recomputes every hash still cannot re-sign without the key."""
    honest_key = keys.generate()
    path = _write(tmp_path / "a.jsonl", honest_key)
    forged = _write(tmp_path / "b.jsonl", keys.generate())  # well-formed chain, other key
    result = verify(forged, honest_key.public_key())
    assert verify(path, honest_key.public_key()).ok
    assert not result.ok


def test_writer_refuses_to_overwrite(signed):
    path, _ = signed
    with pytest.raises(FileExistsError):
        LedgerWriter(path)
