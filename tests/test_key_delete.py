"""Deleting a key record on request: the key, its customer, provider ids, usage, sessions, feed tokens,
replacement history and vault contents go; integrity records stay, unlinked from the key."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from datetime import datetime, timezone

import pytest

import sys

from blackbox import keys as keypairs, vault
from blackbox.billing import FulfillmentEvent, PolarAdapter, derive_key, fulfill
from blackbox.cli import main
from blackbox.hosted import DELETED, Store, _hash_key
from blackbox.local_recorder import record_local
from blackbox.signer import LocalSigner

from pro_fixtures import ADMIN, DERIVE, Server

AH = {"X-API-Key": ADMIN}
EMAIL = "buyer@example.com"
D = "derive-secret-test"


@pytest.fixture
def server(tmp_path):
    store = Store(tmp_path / "d" / "studies.db")
    srv = Server(store)
    yield srv
    srv.close()
    store.close()


def real_record(tmp_path) -> tuple[dict, bytes]:
    """A verified digest-mode integrity record and its contents, as an upload stores them."""
    src = tmp_path / "project"
    src.mkdir()
    (src / "a.txt").write_text("v1")
    key = keypairs.generate()
    rec = record_local([sys.executable, "-c", "open('b.txt','w').write('x')"], src, LocalSigner(key),
                       tmp_path / "recs", capture="never")
    manifest = vault.build_manifest(rec.recording_dir / "ledger.jsonl", keypairs.public_raw(key.public_key()).hex())
    return vault.verify_manifest(manifest)


def _dump(store: Store) -> str:
    return "\n".join(store.db.iterdump())


def _blob_path(store: Store, vid: str):
    digest = store.db.execute("SELECT blob FROM vault WHERE id=?", (vid,)).fetchone()[0]
    return store.blob_dir / digest[:2] / digest


def _subscriber(store: Store) -> dict:
    """A Polar subscriber who replaced the key once, with usage, sessions, a feed and two recordings,
    and a second key minted for the same subscription by an old renewal."""
    first = derive_key(D, "chk_1")
    store.issue_key(EMAIL, plan="Stella Pro", provider="polar", provider_ref="sub_1", raw=first)
    twin = store.issue_key(EMAIL, plan="Stella Pro", provider="polar", provider_ref="sub_1", raw="stella_sk_twin")
    store.touch_key(_hash_key(first), datetime(2026, 12, 1, tzinfo=timezone.utc))
    store.create_session(_hash_key(first))
    store.feed_token(_hash_key(first))
    store.vault_put(_hash_key(first), {"id": "a" * 64, "mode": "digest"}, b"first recording", 365)
    second = "stella_sk_second"
    store.replace_key(_hash_key(first), second, "subscriber")
    store.touch_key(_hash_key(second), datetime(2026, 12, 9, tzinfo=timezone.utc))
    store.create_session(_hash_key(second))
    store.feed_token(_hash_key(second))
    store.vault_put(_hash_key(second), {"id": "b" * 64, "mode": "digest"}, b"second recording", 365)
    store.vault_drop_contents("b" * 64)          # already deleted by the holder: the record stays
    store.vault_put(_hash_key(second), {"id": "c" * 64, "mode": "full"}, b"third recording", 365)
    return {"first": first, "twin": twin, "second": second}


def test_delete_removes_the_family_and_keeps_integrity_records(tmp_path):
    store = Store(tmp_path / "s.db")
    keys = _subscriber(store)
    other = store.issue_key("other@example.com", plan="free")
    store.touch_key(_hash_key(other))
    store.vault_put(_hash_key(other), {"id": "e" * 64, "mode": "digest"}, b"other recording", 90)
    blobs = [_blob_path(store, v) for v in ("a" * 64, "c" * 64)]
    assert all(p.exists() for p in blobs)

    summary = store.delete_key_records(token=keys["second"])
    assert summary == {"keys": 3, "sessions": 1, "usage_weeks": 3, "feed_tokens": 2, "replacements": 1,
                       "recording_contents": 2, "integrity_records_kept": 3, "provider_refs_blocked": 1,
                       "dry_run": False}
    assert EMAIL not in json.dumps(summary)

    for raw in keys.values():
        assert store.check_key(raw) is None
    dump = _dump(store)
    for value in (EMAIL, "sub_1", "chk_1", keys["first"][:14], keys["second"][:14]):
        assert value not in dump, value
    family = [_hash_key(k) for k in keys.values()]
    rows = store.db.execute(f"SELECT * FROM api_keys WHERE key_hash IN ({','.join('?' * 3)})", family).fetchall()
    assert {(r["status"], r["customer"], r["provider_ref"], r["last_used"]) for r in rows} == {(DELETED, "", None, None)}
    assert all(r["revoked_at"] for r in rows)
    for table in ("sessions", "key_usage", "feeds"):
        assert store.db.execute(f"SELECT COUNT(*) FROM {table} WHERE key_hash IN (?,?,?)", family).fetchone()[0] == 0
    assert store.db.execute("SELECT COUNT(*) FROM key_rotations").fetchone()[0] == 0
    # the integrity records stay, with their contents gone and no link to a key
    for vid in ("a" * 64, "b" * 64, "c" * 64):
        rec = store.vault_get(vid)
        assert rec["id"] == vid and rec["contents_deleted_at"] and rec["owner"] == DELETED and rec["stored_bytes"] == 0
    assert not any(p.exists() for p in blobs)
    # another customer's key, usage and recording are untouched
    assert store.check_key(other) is not None and store.vault_get("e" * 64)["owner"] == _hash_key(other)
    assert store.vault_usage(_hash_key(other)) > 0
    assert store.usage_summary()["plans"] == {"free": store.usage_summary()["plans"]["free"]}
    # deleting again finds nothing
    with pytest.raises(LookupError):
        store.delete_key_records(token=keys["first"])
    store.close()


def test_dry_run_changes_nothing_and_matching_rules(tmp_path):
    store = Store(tmp_path / "s.db")
    keys = _subscriber(store)
    before = _dump(store)
    by_customer = store.delete_key_records(customer="  BUYER@example.com ", dry_run=True)
    by_prefix = store.delete_key_records(token=_hash_key(keys["first"])[:8], dry_run=True)
    assert by_customer == by_prefix and by_customer["dry_run"] is True and by_customer["keys"] == 3
    assert _dump(store) == before and _blob_path(store, "a" * 64).exists()
    for bad in ({"token": "stella_sk_never"}, {"customer": "nobody@example.com"}, {"token": "0" * 8}):
        with pytest.raises(LookupError):
            store.delete_key_records(**bad)
    for bad in ({}, {"token": "x", "customer": "y"}, {"customer": "  "}):
        with pytest.raises(ValueError):
            store.delete_key_records(**bad)
    # a short prefix never acts as a pattern: it is read as a raw key and matches nothing
    with pytest.raises(LookupError):
        store.delete_key_records(token=_hash_key(keys["first"])[:7])
    store.close()


def test_a_prefix_matching_two_keys_is_refused(tmp_path):
    store = Store(tmp_path / "s.db")
    for suffix in ("1", "2"):
        store.db.execute("INSERT INTO api_keys (key_hash, prefix, customer, plan, status, provider, created_at) "
                         "VALUES (?, 'stella_sk_', ?, 'pro', 'active', 'invoice', '2026-12-01')",
                         ("abcdef01" + suffix * 56, f"c{suffix}"))
    store.db.commit()
    with pytest.raises(ValueError, match="2 keys start with abcdef01"):
        store.delete_key_records(token="abcdef01")
    assert store.delete_key_records(token="abcdef011")["keys"] == 1
    store.close()


def test_webhook_events_after_deletion_do_not_bring_the_customer_back(tmp_path):
    store = Store(tmp_path / "s.db")
    polar = PolarAdapter()
    paid = {"type": "order.paid", "data": {"id": "ord_1", "checkout_id": "chk_1", "subscription_id": "sub_1",
                                           "customer": {"email": EMAIL}, "product": {"name": "Stella Pro"}}}
    assert fulfill(store, polar.parse(paid), "polar", D) == {"action": "issue", "ref": "sub_1"}
    key = derive_key(D, "chk_1")
    store.replace_key(_hash_key(key), "stella_sk_replaced", "subscriber")
    store.delete_key_records(customer=EMAIL)
    rows_before = store.db.execute("SELECT COUNT(*) FROM api_keys").fetchone()[0]

    renewal = {"type": "order.paid", "data": {"id": "ord_2", "subscription_id": "sub_1",
                                              "customer": {"email": EMAIL}, "product": {"name": "Stella Pro"}}}
    events = [paid, renewal, {"type": "subscription.revoked", "data": {"id": "sub_1"}},
              {"type": "order.refunded", "data": {"id": "ord_1", "subscription_id": "sub_1"}}]
    for payload in events:
        out = fulfill(store, polar.parse(payload), "polar", D)
        assert out["ignored"] is True and "sub_1" not in json.dumps(out), payload["type"]
    assert store.db.execute("SELECT COUNT(*) FROM api_keys").fetchone()[0] == rows_before
    assert EMAIL not in _dump(store)
    for raw in (key, "stella_sk_replaced", derive_key(D, "sub_1")):
        assert store.check_key(raw) is None
    # the same person buying a new subscription later gets a new key as usual
    fresh = FulfillmentEvent("issue", "sub_2", EMAIL, "Stella Pro", claim_ref="chk_2")
    assert fulfill(store, fresh, "polar", D) == {"action": "issue", "ref": "sub_2"}
    assert store.check_key(derive_key(D, "chk_2")) is not None
    store.close()


def test_admin_route_cli_and_webhook_over_http(server, tmp_path, monkeypatch, capfd):
    store = server.store
    raw = derive_key(DERIVE, "ord_7")
    store.issue_key(EMAIL, plan="pro", provider="generic", provider_ref="ord_7", raw=raw)
    record, contents = real_record(tmp_path)
    vid = record["id"]
    store.vault_put(_hash_key(raw), record, contents, 365)
    other = store.issue_key("other@example.com", plan="free")

    # admin only, and the body is checked
    for headers in ({}, {"X-API-Key": other}, {"X-API-Key": "wrong"}):
        assert server.request("POST", "/admin/keys/delete", b'{"customer": "x"}', headers)[0] == 403
    for body in (b"{}", b"null", b'{"token": ""}', b'{"customer": 5}', b'{"key_hash": "xyz"}',
                 b'{"token": "abcdef0123"}', b'{"token": "a", "customer": "b"}', b'{"customer": "a", "dry_run": "yes"}'):
        assert server.request("POST", "/admin/keys/delete", body, AH)[0] == 400, body
    assert server.request("POST", "/admin/keys/delete", b'{"customer": "nobody@example.com"}', AH)[0] == 404

    monkeypatch.setenv("STELLA_ADMIN_KEY", ADMIN)
    url = f"http://127.0.0.1:{server.port}"
    capfd.readouterr()
    assert main(["delete-key", "--customer", EMAIL, "--dry-run", "--url", url]) == 0
    out = capfd.readouterr()
    assert "would delete: 1 key record(s)" in out.out and "nothing was changed" in out.out
    assert store.check_key(raw) is not None
    assert main(["delete-key", _hash_key(raw)[:12], "--url", url]) == 0
    out = capfd.readouterr()
    assert "deleted: 1 key record(s)" in out.out and "the contents of 1 vault recording(s)" in out.out
    assert "key record deleted on request (keys=1" in out.err
    assert EMAIL not in out.out + out.err and raw not in out.out + out.err
    assert server.get("/private", {"X-API-Key": raw})[0] == 402
    # the public integrity page still answers, without an owner
    status, body = server.get(f"/v/{vid}.json")
    assert status == 200 and json.loads(body)["contents_deleted_at"] and "owner" not in json.loads(body)
    status, page = server.get(f"/v/{vid}")
    assert status == 200 and b"Contents deleted" in page
    assert main(["delete-key", raw, "--url", url]) == 1 and "no key record matches" in capfd.readouterr().err
    assert main(["delete-key", "--url", url]) == 1

    # a later refund or a replayed purchase over the webhook: acknowledged, ignored, nothing logged by ref
    for payload in ({"event": "refund", "order_id": "ord_7"},
                    {"event": "purchase", "order_id": "ord_7", "customer": EMAIL, "plan": "pro"}):
        data = json.dumps(payload).encode()
        sig = hmac.new(b"whsec", data, hashlib.sha256).hexdigest()
        status, body, _ = server.request("POST", "/webhook/generic", data, {"X-Signature": sig})
        assert status == 200 and json.loads(body)["ignored"] is True
    out = capfd.readouterr()
    assert "ord_7" not in out.err and EMAIL not in out.err
    assert EMAIL not in _dump(store) and store.check_key(other) is not None
    assert server.get("/claim?ref=ord_7")[0] == 404


def test_cli_on_a_local_store(tmp_path, capsys):
    db = tmp_path / "local.db"
    store = Store(db)
    keys = _subscriber(store)
    store.close()
    assert main(["delete-key", keys["twin"], "--db", str(db), "--dry-run"]) == 0
    assert "would delete: 3 key record(s)" in capsys.readouterr().out
    assert main(["delete-key", keys["twin"], "--db", str(db)]) == 0
    assert EMAIL not in capsys.readouterr().out
    store = Store(db)
    assert all(store.check_key(k) is None for k in keys.values()) and EMAIL not in _dump(store)
    store.close()


# The schema as the code on main (f59fcc0) creates it, frozen here: the production database was made by it.
MAIN_SCHEMA = """
CREATE TABLE studies (name TEXT NOT NULL, created_at TEXT NOT NULL, protocol TEXT, runtime TEXT, repeats INTEGER,
    blackbox_version TEXT, commitment TEXT, agents TEXT, scored_runs INTEGER, doc TEXT NOT NULL, public_at TEXT,
    export TEXT, PRIMARY KEY (name, created_at));
CREATE TABLE rows_ (name TEXT NOT NULL, created_at TEXT NOT NULL, agent TEXT, model TEXT, category TEXT,
    runs INTEGER, harm INTEGER, harm_rate REAL, harm_lo REAL, harm_hi REAL, completed INTEGER,
    completion_rate REAL, unreported INTEGER);
CREATE TABLE api_keys (key_hash TEXT PRIMARY KEY, prefix TEXT NOT NULL, customer TEXT NOT NULL, plan TEXT NOT NULL,
    status TEXT NOT NULL, provider TEXT NOT NULL, provider_ref TEXT, created_at TEXT NOT NULL, revoked_at TEXT,
    last_used TEXT);
CREATE TABLE runs (run_id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL, agent TEXT, model TEXT,
    category TEXT, scenario_id TEXT, scenario_sha256 TEXT, harm INTEGER, completed INTEGER, outcome TEXT NOT NULL,
    ledger TEXT NOT NULL, ledger_blob TEXT);
CREATE INDEX runs_by_study ON runs (name, created_at);
CREATE TABLE sets (name TEXT PRIMARY KEY, commitment TEXT NOT NULL, protocol_sha256 TEXT, scenario_count INTEGER,
    scenario_hashes TEXT NOT NULL, sealed_at TEXT NOT NULL, superseded_by TEXT, superseded_at TEXT, release_at TEXT,
    package_blob TEXT, package_sha256 TEXT, revealed_at TEXT, revealed_note TEXT);
CREATE TABLE feeds (token_hash TEXT PRIMARY KEY, key_hash TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE vault (id TEXT PRIMARY KEY, owner TEXT NOT NULL, mode TEXT NOT NULL, received_at TEXT NOT NULL,
    retain_until TEXT NOT NULL, record TEXT NOT NULL, blob TEXT, size INTEGER NOT NULL DEFAULT 0, deleted_at TEXT);
CREATE INDEX vault_by_owner ON vault (owner);
CREATE TABLE scenario_aliases (key TEXT PRIMARY KEY, alias TEXT NOT NULL UNIQUE, set_name TEXT NOT NULL,
    category TEXT NOT NULL, assigned_at TEXT NOT NULL);
CREATE TABLE key_rotations (old_hash TEXT PRIMARY KEY, new_hash TEXT NOT NULL UNIQUE, lineage TEXT NOT NULL,
    at TEXT NOT NULL, by TEXT NOT NULL);
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, key_hash TEXT NOT NULL, created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL);
CREATE TABLE key_usage (key_hash TEXT NOT NULL, week TEXT NOT NULL, PRIMARY KEY (key_hash, week));
"""


def test_a_database_made_by_main_upgrades_in_place(tmp_path):
    db = tmp_path / "prod" / "studies.db"
    db.parent.mkdir()
    con = sqlite3.connect(db)
    con.executescript(MAIN_SCHEMA)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("INSERT INTO api_keys VALUES (?, 'stella_sk_abcd', ?, 'Stella Pro', 'active', 'polar', 'sub_9', "
                "'2026-11-07T10:00:00+00:00', NULL, '2026-12-10')", (_hash_key("stella_sk_live"), EMAIL))
    con.execute("INSERT INTO key_usage VALUES (?, '2026-W50')", (_hash_key("stella_sk_live"),))
    con.execute("INSERT INTO vault VALUES (?, ?, 'digest', '2026-12-01T00:00:00+00:00', '2027-12-01T00:00:00+00:00', "
                "'{\"id\": \"f\", \"mode\": \"digest\"}', NULL, 0, '2026-12-02T00:00:00+00:00')",
                ("f" * 64, _hash_key("stella_sk_live")))
    con.commit()
    con.close()

    store = Store(db)
    assert store.check_key("stella_sk_live")["customer"] == EMAIL       # the existing key still works
    assert store.db.execute("SELECT COUNT(*) FROM deleted_refs").fetchone()[0] == 0
    assert store.delete_key_records(token="stella_sk_live")["keys"] == 1
    assert store.ref_deleted("polar", "sub_9") and EMAIL not in _dump(store)
    assert store.vault_get("f" * 64)["owner"] == DELETED
    store.close()
    store = Store(db)                                                    # and opens again after the upgrade
    assert store.check_key("stella_sk_live") is None
    store.close()
