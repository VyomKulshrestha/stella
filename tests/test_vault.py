"""Evidence vault: digest and full uploads, what is and is not checked, privacy, quota and retention."""

from __future__ import annotations

import gzip
import http.client
import json
import sys
import threading

import pytest

from blackbox import keys, vault
from blackbox.hosted import Store, serve
from blackbox.local_recorder import record_local
from blackbox.signer import LocalSigner

ADMIN = "admin-test-key"


@pytest.fixture
def recording(tmp_path):
    src = tmp_path / "project"
    src.mkdir()
    (src / "keep.txt").write_text("v1")
    (src / "doomed.txt").write_text("bye")
    key = keys.generate()
    script = "open('new.txt','w').write('hi'); import os; os.remove('doomed.txt')"
    rec = record_local([sys.executable, "-c", script], src, LocalSigner(key), tmp_path / "recs", capture="never")
    return rec.recording_dir / "ledger.jsonl", keys.public_raw(key.public_key()).hex(), key


def test_digest_upload_verifies_without_record_contents(recording):
    ledger, pub, _ = recording
    manifest = vault.build_manifest(ledger, pub)
    assert "ledger" not in manifest and manifest["mode"] == "digest"
    text = json.dumps(manifest)
    assert "doomed.txt" not in text and "new.txt" not in text  # no paths leave the machine
    record, kept = vault.verify_manifest(manifest)
    lines = ledger.read_bytes().splitlines()
    assert record["id"] == json.loads(lines[-1])["hash"] and record["records"] == len(lines)
    assert record["checks"]["record_hashes_checked"] == "anchors only"
    assert record["checks"]["checkpoint_signature"] is True
    assert b"doomed.txt" not in gzip.decompress(kept)


def test_full_upload_reverifies_every_record(recording):
    ledger, pub, _ = recording
    record, kept = vault.verify_manifest(vault.build_manifest(ledger, pub, full=True))
    assert record["checks"]["record_hashes_checked"] == "all"
    assert gzip.decompress(kept) == ledger.read_bytes()


def test_broken_or_foreign_recordings_are_rejected(recording):
    ledger, pub, _ = recording
    manifest = vault.build_manifest(ledger, pub)
    manifest["skeleton"][1][3] = "0" * 64  # break a link
    with pytest.raises(vault.VaultError, match="does not link"):
        vault.verify_manifest(manifest)
    other = keys.public_raw(keys.generate().public_key()).hex()
    with pytest.raises(vault.VaultError, match="signed by key"):
        vault.verify_manifest(vault.build_manifest(ledger, other))
    tampered = vault.build_manifest(ledger, pub)
    tampered["anchors"][0]["body"]["head_hash"] = "1" * 64
    with pytest.raises(vault.VaultError):
        vault.verify_manifest(tampered)


def test_full_upload_refuses_credentials(tmp_path):
    key = keys.generate()
    src = tmp_path / "p"
    src.mkdir()
    (src / "a").write_text("x")
    pub = keys.public_raw(key.public_key()).hex()
    clean = record_local([sys.executable, "-c", "open('ok.txt','w').write('x')"], src,
                         LocalSigner(key), tmp_path / "r", capture="never")
    assert vault.build_manifest(clean.recording_dir / "ledger.jsonl", pub, full=True)["mode"] == "full"
    # a key passed on the command line lands in the ledger's session record: full upload refuses it
    secret = "sk-ant-" + "B" * 40
    leaky = record_local([sys.executable, "-c", f"KEY='{secret}'"], src, LocalSigner(key), tmp_path / "r2",
                         capture="never")
    with pytest.raises(vault.VaultError, match="credential"):
        vault.build_manifest(leaky.recording_dir / "ledger.jsonl", pub, full=True)
    # digest mode sends no record contents, so it is still available
    assert vault.build_manifest(leaky.recording_dir / "ledger.jsonl", pub)["mode"] == "digest"


def test_timestamp_token_must_cover_the_checkpoint(recording, monkeypatch):
    ledger, pub, key = recording
    from blackbox import rfc3161
    from blackbox.evidence import Label
    from blackbox.ledger import LedgerWriter, read_records

    # rebuild a ledger whose last record is a timestamp record over the checkpoint
    path = ledger.parent / "stamped.jsonl"
    with LedgerWriter(path) as w:
        w.append("session_start", Label.EXECUTED, {"x": 1})
        cp = w.checkpoint(key)
        w.append("timestamp", Label.VERIFIED, {"head_hash": cp["hash"], "tsa_url": "http://tsa", "granted": True})

    class Ok:
        ok, trusted, anchored_to_root, gen_time, signer_subject = True, True, True, "2026-11-07T00:00:00", "CN=TSA"

    monkeypatch.setattr(rfc3161, "verify_token", lambda token, digest, roots=None: Ok())
    record, _ = vault.verify_manifest(vault.build_manifest(path, pub, timestamp_token=b"tok"))
    assert record["timestamp"]["ok"] and record["timestamp"]["covers_checkpoint"]
    # the signature covers the records before the checkpoint; the checkpoint and timestamp follow it
    assert record["checks"]["signed_records"] == 1 and record["checks"]["unsigned_tail"] == 2

    class Bad(Ok):
        ok = False

    monkeypatch.setattr(rfc3161, "verify_token", lambda token, digest, roots=None: Bad())
    with pytest.raises(vault.VaultError, match="timestamp"):
        vault.verify_manifest(vault.build_manifest(path, pub, timestamp_token=b"tok"))
    no_token, _ = vault.verify_manifest(vault.build_manifest(path, pub))
    assert no_token["timestamp"]["ok"] is None
    assert len(read_records(path)) == 3


def _req(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    out = resp.read()
    conn.close()
    return resp.status, out


def test_vault_over_http(recording, tmp_path):
    ledger, pub, _ = recording
    store = Store(tmp_path / "srv" / "studies.db")
    srv = serve(store, port=0, api_key=ADMIN, settings={"vault_quota_mb": 1, "vault_retention_days": 30})
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        body = gzip.compress(json.dumps(vault.build_manifest(ledger, pub, full=True)).encode())
        hdr = {"Content-Encoding": "gzip", "Content-Type": "application/json"}
        assert _req(port, "POST", "/private/vault", body, hdr)[0] == 402
        key = store.issue_key("acme", plan="pro")
        status, out = _req(port, "POST", "/private/vault", body, hdr | {"X-API-Key": key})
        assert status == 200, out
        vid = json.loads(out)["id"]

        status, page = _req(port, "GET", f"/v/{vid}")
        assert status == 200 and b"does not show who controls the signing key" in page
        status, rec = _req(port, "GET", f"/v/{vid}.json")
        rec = json.loads(rec)
        assert "owner" not in rec and rec["records"] > 0
        assert vault.check_ledger(ledger, rec)["match"]

        status, listing = _req(port, "GET", "/private/vault", headers={"X-API-Key": key})
        listing = json.loads(listing)
        assert listing["recordings"][0]["id"] == vid and listing["used_bytes"] > 0

        other = store.issue_key("other", plan="pro")
        assert _req(port, "DELETE", f"/private/vault/{vid}", headers={"X-API-Key": other})[0] == 404
        assert _req(port, "DELETE", f"/private/vault/{vid}", headers={"X-API-Key": key})[0] == 200
        rec = json.loads(_req(port, "GET", f"/v/{vid}.json")[1])
        assert rec["contents_deleted_at"] and rec["id"] == vid  # the integrity record stays

        big = {"schema": vault.MANIFEST_SCHEMA}
        status, _ = _req(port, "POST", "/private/vault", json.dumps(big).encode(), {"X-API-Key": key})
        assert status == 422
    finally:
        srv.shutdown()
        srv.server_close()
        store.close()


def test_quota_and_retention(recording, tmp_path):
    ledger, pub, _ = recording
    store = Store(tmp_path / "q" / "studies.db")
    record, kept = vault.verify_manifest(vault.build_manifest(ledger, pub, full=True))
    stored = store.vault_put("owner", record, kept, retain_days=0)
    assert store.vault_usage("owner") == len(kept)
    assert store.vault_purge() == 1
    after = store.vault_get(stored["id"])
    assert after["contents_deleted_at"] and store.vault_usage("owner") == 0
    store.close()
