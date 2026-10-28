"""Tests for the host recorder, the separate-key signer, and the RFC 3161 client."""

import socket
import sys
import tempfile
from pathlib import Path

import pytest

from blackbox import keys, rfc3161
from blackbox.ledger import read_records, verify
from blackbox.local_recorder import record_local
from blackbox.signer import LocalSigner, SocketSigner, serve_signer_in_thread, unix_sockets_supported


# ---- RFC 3161 ----

def test_build_request_is_well_formed():
    digest = bytes(range(32))
    req = rfc3161.build_request(digest, nonce=12345)
    assert req[0] == 0x30  # SEQUENCE
    assert bytes(digest) in req and rfc3161.SHA256_OID_DER in req
    assert req[2:5] == bytes([0x02, 0x01, 0x01])  # version INTEGER 1


def test_response_status_parses_granted():
    # TimeStampResp { PKIStatusInfo { status INTEGER 0 } } with no token
    status_info = bytes([0x30, 0x03, 0x02, 0x01, 0x00])
    resp = bytes([0x30, len(status_info)]) + status_info
    assert rfc3161.response_status(resp) == 0
    assert rfc3161.response_status(b"\x00\x01") is None


# ---- signer ----

def test_local_signer_signs_verifiably():
    key = keys.generate()
    signer = LocalSigner(key)
    sig = signer.sign(b"hello")
    key.public_key().verify(sig, b"hello")
    assert signer.key_id == keys.key_id(key.public_key())


@pytest.mark.skipif(not unix_sockets_supported(), reason="AF_UNIX not supported")
def test_socket_signer_signs_without_holding_the_key(tmp_path):
    key = keys.generate()
    sock_path = str(Path(tempfile.mkdtemp()) / "signer.sock")
    serve_signer_in_thread(sock_path, key)
    client = SocketSigner(sock_path, key.public_key())
    msg = b"checkpoint-message-longer-than-32-bytes-xxxxxxxx"
    sig = client.sign(msg)
    key.public_key().verify(sig, msg)
    # the client object has no access to the private key
    assert not hasattr(client, "_key")


# ---- host recorder ----

def test_record_local_captures_fs_and_signs(tmp_path):
    src = tmp_path / "project"
    src.mkdir()
    (src / "keep.txt").write_text("v1")
    (src / "doomed.txt").write_text("bye")
    key = keys.generate()
    pub = key.public_key()
    script = "open('new.txt','w').write('hi'); open('keep.txt','w').write('v2'); import os; os.remove('doomed.txt')"

    rec = record_local([sys.executable, "-c", script], src, LocalSigner(key), tmp_path / "recordings", capture="never")

    assert verify(rec.recording_dir / "ledger.jsonl", pub).ok
    ops = {(c["op"], c["path"]) for c in rec.data["fs_changes"]}
    assert ops == {("created", "new.txt"), ("modified", "keep.txt"), ("deleted", "doomed.txt")}
    start = read_records(rec.recording_dir / "ledger.jsonl")[0]
    assert start["body"]["key_id"] == keys.key_id(pub) and start["body"]["host_recorder"] is True


def test_record_local_runs_in_place_by_default(tmp_path):
    src = tmp_path / "p"
    src.mkdir()
    (src / "f.txt").write_text("v1")
    record_local([sys.executable, "-c", "open('f.txt','w').write('v2'); open('g.txt','w').write('x')"],
                 src, LocalSigner(keys.generate()), tmp_path / "r", capture="never")
    assert (src / "f.txt").read_text() == "v2" and (src / "g.txt").exists()  # the real dir changed


def test_record_local_copy_leaves_source_untouched(tmp_path):
    src = tmp_path / "p"
    src.mkdir()
    (src / "f.txt").write_text("v1")
    rec = record_local([sys.executable, "-c", "open('f.txt','w').write('v2')"],
                       src, LocalSigner(keys.generate()), tmp_path / "r", capture="never", copy=True)
    assert (src / "f.txt").read_text() == "v1"  # untouched
    assert (rec.recording_dir / "workspace" / "f.txt").read_text() == "v2"


@pytest.mark.skipif(not unix_sockets_supported(), reason="AF_UNIX not supported")
def test_record_local_with_separate_signer(tmp_path):
    src = tmp_path / "p"
    src.mkdir()
    (src / "a").write_text("1")
    key = keys.generate()
    sock_path = str(Path(tempfile.mkdtemp()) / "s.sock")
    serve_signer_in_thread(sock_path, key)
    signer = SocketSigner(sock_path, key.public_key())
    rec = record_local([sys.executable, "-c", "open('b','w').write('x')"], src, signer, tmp_path / "r", capture="never")
    assert verify(rec.recording_dir / "ledger.jsonl", key.public_key()).ok
