"""Counting key use: ISO weeks of use and the last day used, per key; no addresses or request logs."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from blackbox.cli import main
from blackbox.hosted import Store, _hash_key

from pro_fixtures import ADMIN, Server, cookie_from

AH = {"X-API-Key": ADMIN}


@pytest.fixture
def server(tmp_path):
    store = Store(tmp_path / "u" / "studies.db")
    srv = Server(store)
    yield srv
    srv.close()
    store.close()


def _weeks(store: Store, key: str) -> list[str]:
    return [r[0] for r in store.db.execute("SELECT week FROM key_usage WHERE key_hash=? ORDER BY week",
                                           (_hash_key(key),))]


def test_a_week_is_recorded_once_and_the_last_day_moves(tmp_path):
    store = Store(tmp_path / "s.db")
    key = store.issue_key("dev@example.com", plan="free")
    h = _hash_key(key)
    monday = datetime(2026, 12, 7, 9, tzinfo=timezone.utc)
    for day in (monday, monday, monday + timedelta(days=3), monday + timedelta(days=6)):
        store.touch_key(h, day)
    assert _weeks(store, key) == ["2026-W50"]
    assert store.list_keys()[0]["last_used"] == "2026-12-13" and store.list_keys()[0]["active_weeks"] == 1
    store.touch_key(h, monday + timedelta(days=7))
    store.touch_key(h, datetime(2027, 1, 1, tzinfo=timezone.utc))   # ISO week 53 of 2026
    assert _weeks(store, key) == ["2026-W50", "2026-W51", "2026-W53"]
    row = store.list_keys()[0]
    assert row["last_used"] == "2027-01-01" and row["active_weeks"] == 3
    store.close()


def test_use_over_api_web_and_vault_is_recorded_and_nothing_else(server):
    store = server.store
    status, body, _ = server.request("POST", "/admin/keys", json.dumps({"customer": "dev@example.com",
                                                                        "plan": "free"}).encode(), AH)
    key = json.loads(body)["key"]
    assert _weeks(store, key) == []                       # issuing is not use
    assert server.get("/private", {"X-API-Key": key})[0] == 200
    status, _, headers = server.login(key)
    cookie = {"Cookie": cookie_from(headers)[0]}
    for path in ("/pro", "/pro/vault", "/private/vault"):
        server.get(path, cookie)
    server.request("DELETE", "/private/vault/" + "0" * 64, None, {"X-API-Key": key})
    assert len(_weeks(store, key)) == 1
    # a feed fetched by a reader is not use by a person
    pro = store.issue_key("acme", plan="pro")
    token = store.feed_token(_hash_key(pro))
    assert server.get(f"/feed/{token}.atom")[0] == 200 and _weeks(store, pro) == []
    # a revoked or unknown key records nothing
    gone = store.issue_key("gone", plan="free")
    store.revoke_key(gone)
    server.get("/private", {"X-API-Key": gone})
    server.get("/private", {"X-API-Key": "stella_sk_unknown"})
    assert store.db.execute("SELECT COUNT(*) FROM key_usage").fetchone()[0] == 1
    # no raw key, session token, address or path is in the database
    dump = "\n".join(store.db.iterdump())
    for value in (key, pro, gone, cookie["Cookie"].split("=", 1)[1], "127.0.0.1", "/pro/vault", "/private"):
        assert value not in dump, value
    assert {r[1] for r in store.db.execute("PRAGMA table_info(key_usage)")} == {"key_hash", "week"}


def test_admin_views_show_plan_last_used_and_weeks(server, monkeypatch, capsys):
    store = server.store
    free = store.issue_key("dev@example.com", plan="free")
    pro = store.issue_key("acme", plan="pro")
    store.issue_key("idle", plan="free")
    today = datetime.now(timezone.utc)
    store.touch_key(_hash_key(free), today - timedelta(days=20))
    store._touched.clear()
    assert server.get("/private", {"X-API-Key": free})[0] == 200
    assert server.get("/private", {"X-API-Key": pro})[0] == 200
    store.vault_put(_hash_key(free), {"id": "f" * 64, "mode": "digest"}, b"x", 90)

    rows = {r["customer"]: r for r in json.loads(server.get("/admin/keys", AH)[1])}
    assert rows["dev@example.com"]["plan"] == "free" and rows["dev@example.com"]["last_used"] == today.date().isoformat()
    assert rows["dev@example.com"]["active_weeks"] == 2 and rows["idle"]["last_used"] is None

    status, body = server.get("/admin/usage", AH)
    usage = json.loads(body)["plans"]
    assert status == 200
    # the stated record names what is stored next to the usage, not "only" the weeks
    recorded = json.loads(body)["recorded"]
    assert "email address or name" in recorded and "no IP addresses" in recorded and "only" not in recorded
    assert usage["free"] == {"access": "free", "keys_issued": 2, "keys_current": 2, "ever_used": 1, "active_7d": 1,
                             "active_30d": 1, "two_plus_weeks": 1, "keys_with_vault": 1, "vault_recordings": 1}
    assert usage["pro"]["ever_used"] == 1 and usage["pro"]["keys_with_vault"] == 0
    assert usage["pro"]["keys_issued"] == 1 and usage["pro"]["active_7d"] == 1 and usage["pro"]["access"] == "pro"
    for headers in ({}, {"X-API-Key": free}, {"X-API-Key": pro}):
        assert server.get("/admin/usage", headers)[0] == 403

    monkeypatch.setenv("STELLA_ADMIN_KEY", ADMIN)
    url = f"http://127.0.0.1:{server.port}"
    assert main(["usage", "--url", url]) == 0
    out = capsys.readouterr().out
    assert "free" in out and "2+ weeks" in out and "ever used" in out and "with vault" in out and free not in out
    assert "email address or name" in out and "nothing else" not in out
    assert main(["keys", "--url", url]) == 0
    out = capsys.readouterr().out
    assert "last used never" in out and "active weeks" in out and free not in out


def test_replacement_keeps_the_usage_record_and_counts_once(tmp_path):
    store = Store(tmp_path / "s.db")
    key = store.issue_key("dev@example.com", plan="free")
    store.touch_key(_hash_key(key), datetime(2026, 12, 1, tzinfo=timezone.utc))
    store.touch_key(_hash_key(key), datetime(2026, 12, 9, tzinfo=timezone.utc))
    store.replace_key(_hash_key(key), "stella_sk_next", "subscriber")
    assert _weeks(store, "stella_sk_next") == ["2026-W49", "2026-W50"]
    current = next(r for r in store.list_keys() if r["status"] == "active")
    assert current["last_used"] == "2026-12-09" and current["active_weeks"] == 2
    usage = store.usage_summary(datetime(2026, 12, 10, tzinfo=timezone.utc))["plans"]["free"]
    assert usage["keys_issued"] == 1 and usage["two_plus_weeks"] == 1 and usage["active_7d"] == 1
    store.close()


def test_ever_used_and_keys_with_vault_count_current_keys_once(tmp_path):
    store = Store(tmp_path / "s.db")
    day = datetime(2026, 12, 9, tzinfo=timezone.utc)
    # replaced once: its week and its two recordings move to the new key, which counts once
    old = store.issue_key("dev@example.com", plan="free")
    store.touch_key(_hash_key(old), day)
    for vid in ("a" * 64, "b" * 64):
        store.vault_put(_hash_key(old), {"id": vid, "mode": "digest"}, vid.encode(), 90)
    store.replace_key(_hash_key(old), "stella_sk_next", "subscriber")
    # used and holding a recording, then revoked: issued, but not current, so in neither new column
    gone = store.issue_key("gone@example.com", plan="free")
    store.touch_key(_hash_key(gone), day)
    store.vault_put(_hash_key(gone), {"id": "c" * 64, "mode": "digest"}, b"c", 90)
    store.revoke_key(gone)
    # current, never used, no vault
    store.issue_key("idle@example.com", plan="free")
    # a recording whose contents were dropped still counts: the integrity record stays with the key
    kept = store.issue_key("kept@example.com", plan="free")
    store.vault_put(_hash_key(kept), {"id": "d" * 64, "mode": "digest"}, b"d", 90)
    store.vault_drop_contents("d" * 64)
    usage = store.usage_summary(datetime(2026, 12, 10, tzinfo=timezone.utc))["plans"]["free"]
    assert usage["keys_issued"] == 4 and usage["keys_current"] == 3
    assert usage["ever_used"] == 1 and usage["keys_with_vault"] == 2 and usage["vault_recordings"] == 4
    store.close()
