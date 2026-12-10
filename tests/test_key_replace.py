"""Replacing an access key: from /pro, by the admin route and by the CLI."""

from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import urlencode

import pytest

from blackbox.billing import derive_key
from blackbox.hosted import Store

from pro_fixtures import ADMIN, DERIVE, Server, cookie_from


def _claim_key(server, ref):
    status, body = server.get(f"/claim?checkout_id={ref}")
    if status != 200:
        return None
    return re.search(r"id=k readonly value='([^']+)'", body.decode()).group(1)


def _buy(server, ref, sub, customer="buyer@example.com"):
    """What the payment webhook does: a key derived from the checkout id, revocable by the subscription."""
    raw = derive_key(DERIVE, ref)
    server.store.issue_key(customer, plan="pro", provider="polar", provider_ref=sub, raw=raw)
    return raw


def _origin(server):
    return {"Host": f"127.0.0.1:{server.port}", "Origin": f"http://127.0.0.1:{server.port}",
            "Content-Type": "application/x-www-form-urlencoded"}


def _sign_in(server, key):
    status, _, headers = server.login(key)
    assert status == 303
    return {"Cookie": cookie_from(headers)[0]}


def _replace(server, cookie, extra=None, confirm="replace"):
    body = urlencode({"confirm": confirm}).encode() if confirm else b""
    return server.request("POST", "/pro/key/replace", body, _origin(server) | cookie | (extra or {}))


@pytest.fixture
def server(tmp_path):
    store = Store(tmp_path / "k" / "studies.db")
    srv = Server(store)
    yield srv
    srv.close()
    store.close()


def test_replace_from_pro(server):
    old = _buy(server, "chk_1", "sub_1")
    cookie = _sign_in(server, old)
    other_browser = _sign_in(server, old)
    feed_old = json.loads(server.get("/private/feed-url", {"X-API-Key": old})[1])["atom"]
    status, page = server.get("/pro/key", cookie)
    assert status == 200 and b"stops working at once" in page and b"feed URL changes" in page
    status, body, headers = _replace(server, cookie)
    text = body.decode()
    new = re.search(r"id=k readonly value='([^']+)'", text).group(1)
    assert status == 200 and new != old and new.startswith("stella_sk_")
    assert dict((k.lower(), v) for k, v in headers)["cache-control"] == "no-store"
    # old key rejected exactly like a revoked key; the new one works
    assert server.store.check_key(old) is None and server.store.check_key(new)
    assert server.get("/private", {"X-API-Key": old})[0] == 402
    assert server.get("/private", {"X-API-Key": new})[0] == 200
    revoked = server.store.issue_key("x", plan="pro")
    server.store.revoke_key(revoked)
    assert server.login(old)[1] == server.login(revoked)[1]
    # this browser was signed over; the other one is signed out; the old feed URL is dead
    assert b"Sign out" in server.get("/pro", cookie)[1]
    assert b"name=key" in server.get("/pro", other_browser)[1]
    assert server.get(feed_old[feed_old.index("/feed/"):])[0] == 404
    # the order link shows the current key, never the old one
    assert _claim_key(server, "chk_1") == new
    # a second replacement follows the chain
    status, body, _ = _replace(server, cookie)
    newer = re.search(r"id=k readonly value='([^']+)'", body.decode()).group(1)
    assert _claim_key(server, "chk_1") == newer and server.store.check_key(new) is None


def test_cancel_after_replace_revokes_the_current_key(server):
    old = _buy(server, "chk_2", "sub_2")
    cookie = _sign_in(server, old)
    body = _replace(server, cookie)[1].decode()
    new = re.search(r"id=k readonly value='([^']+)'", body).group(1)
    assert server.store.revoke_key("sub_2") == 1           # what subscription.revoked does
    assert server.store.check_key(new) is None and server.store.check_key(old) is None
    assert server.get("/claim?checkout_id=chk_2")[0] == 404


def test_cross_site_and_unconfirmed_posts_change_nothing(server):
    old = _buy(server, "chk_3", "sub_3")
    cookie = _sign_in(server, old)
    status, _, _ = _replace(server, cookie, {"Origin": "https://evil.example"})
    assert status == 403 and server.store.check_key(old)
    status, _, _ = _replace(server, cookie, {"Origin": "null", "Sec-Fetch-Site": "cross-site"})
    assert status == 403 and server.store.check_key(old)
    status, _, _ = _replace(server, cookie, confirm=None)
    assert status == 400 and server.store.check_key(old)
    assert _replace(server, {})[0] == 401                   # no session: nothing to replace
    assert server.store.check_key(old)


def test_replacements_are_rate_limited(server):
    key = _buy(server, "chk_4", "sub_4")
    cookie = _sign_in(server, key)
    for _ in range(3):
        status, body, _ = _replace(server, cookie)
        assert status == 200
        key = re.search(r"id=k readonly value='([^']+)'", body.decode()).group(1)
    status, body, _ = _replace(server, cookie)
    assert status == 429 and b"hello@dovellabs.si" in body and server.store.check_key(key)


def test_one_subscription_cannot_touch_another(server):
    a = _buy(server, "chk_a", "sub_a", "a@example.com")
    b = _buy(server, "chk_b", "sub_b", "b@example.com")
    cookie = _sign_in(server, a)
    # the form takes no target: extra fields naming another key or ref are ignored
    body = urlencode({"confirm": "replace", "key": b, "ref": "sub_b", "key_hash": hashlib.sha256(b.encode()).hexdigest()})
    status, out, _ = server.request("POST", "/pro/key/replace", body.encode(), _origin(server) | cookie)
    new_a = re.search(r"id=k readonly value='([^']+)'", out.decode()).group(1)
    assert status == 200 and server.store.check_key(b) and _claim_key(server, "chk_b") == b
    assert new_a not in (a, b) and _claim_key(server, "chk_a") == new_a
    # knowing an old key or another customer's order reference gives no key without the server secret
    guess = derive_key("wrong-secret", "rotate:" + hashlib.sha256(a.encode()).hexdigest())
    assert server.store.check_key(guess) is None


def test_admin_replace_route_and_cli(server, tmp_path):
    raw = _buy(server, "chk_5", "sub_5")
    assert server.request("POST", "/admin/keys/replace", b'{"ref": "sub_5"}')[0] == 403
    status, body, _ = server.request("POST", "/admin/keys/replace", b'{"ref": "sub_5"}', {"X-API-Key": ADMIN})
    out = json.loads(body)
    assert status == 200 and out["key"] != raw and server.store.check_key(out["key"])
    assert server.store.check_key(raw) is None and _claim_key(server, "chk_5") == out["key"]
    assert server.request("POST", "/admin/keys/replace", b'{"ref": "nobody"}', {"X-API-Key": ADMIN})[0] == 404
    # admin replacements are not rate limited
    for _ in range(4):
        status, body, _ = server.request("POST", "/admin/keys/replace", b'{"ref": "sub_5"}', {"X-API-Key": ADMIN})
        assert status == 200

    from blackbox.cli import main

    db = tmp_path / "cli" / "studies.db"
    store = Store(db)
    key = store.issue_key("cli@example.com", plan="pro", provider_ref="inv_1")
    store.close()
    assert main(["replace-key", "inv_1", "--db", str(db)]) == 0
    store = Store(db)
    assert store.check_key(key) is None and len(store.find_active_keys("inv_1")) == 1
    store.close()
    assert main(["replace-key", "nobody", "--db", str(db)]) == 1


def test_vault_follows_the_new_key(server):
    old = _buy(server, "chk_6", "sub_6")
    old_hash = hashlib.sha256(old.encode()).hexdigest()
    server.store.vault_put(old_hash, {"id": "f" * 64, "mode": "digest", "records": 1}, b"x", 30)
    cookie = _sign_in(server, old)
    new = re.search(r"id=k readonly value='([^']+)'", _replace(server, cookie)[1].decode()).group(1)
    recs = json.loads(server.get("/private/vault", {"X-API-Key": new})[1])["recordings"]
    assert [r["id"] for r in recs] == ["f" * 64]
