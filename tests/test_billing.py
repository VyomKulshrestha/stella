"""Billing: issued, revocable access keys and the /private gate that honours them.

The store keeps only each key's SHA-256 hash, never the raw key. `issue_key` is the B2B/invoice
path (random key, shown once); passing an explicit `raw` registers a deterministically derived key
(what the self-serve webhook will do) and is idempotent on the hash.
"""

import http.client
import threading

from blackbox.hosted import Store, _hash_key, serve


def test_issue_check_revoke(tmp_path):
    store = Store(tmp_path / "b.db")
    raw = store.issue_key("acme@example.com", plan="pro")
    assert raw.startswith("stella_sk_")
    # only the hash is stored -- the raw key appears in no column
    row = store.db.execute("SELECT * FROM api_keys").fetchone()
    assert raw not in tuple(row)
    assert store.db.execute("SELECT COUNT(*) c FROM api_keys WHERE key_hash=?",
                            (_hash_key(raw),)).fetchone()["c"] == 1

    rec = store.check_key(raw)
    assert rec and rec["customer"] == "acme@example.com" and rec["plan"] == "pro"
    assert store.check_key("stella_sk_not-a-real-key") is None

    assert store.revoke_key(raw) == 1
    assert store.check_key(raw) is None
    assert store.revoke_key(raw) == 0  # already revoked
    store.close()


def test_issue_is_idempotent_on_derived_key(tmp_path):
    # the webhook mints a key derived from the order ref; replaying the event must not duplicate it
    store = Store(tmp_path / "b.db")
    derived = "stella_sk_derived-from-order-42"
    store.issue_key("buyer@example.com", provider="polar", provider_ref="ord_42", raw=derived)
    store.issue_key("buyer@example.com", provider="polar", provider_ref="ord_42", raw=derived)
    assert len(store.list_keys()) == 1
    # revoke by the order ref (what a refund webhook does)
    assert store.revoke_key("ord_42") == 1
    assert store.check_key(derived) is None
    store.close()


def test_list_keys_redacts_raw(tmp_path):
    store = Store(tmp_path / "b.db")
    raw = store.issue_key("c1")
    rows = store.list_keys()
    assert len(rows) == 1 and "key_hash" in rows[0]
    # the full raw key is never in the listing (the short prefix hint is fine)
    assert all(raw != v for v in rows[0].values())
    store.close()


def _get(port, path, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", path, headers=headers or {})
    resp = conn.getresponse()
    resp.read()
    conn.close()
    return resp.status


def test_private_gate_honours_issued_keys(tmp_path):
    store = Store(tmp_path / "b.db")
    raw = store.issue_key("buyer@example.com")
    server = serve(store, port=0, api_key=None)  # no admin key: only issued keys open /private
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        assert _get(port, "/private/studies") == 402                               # no key
        assert _get(port, "/private/studies", {"X-API-Key": raw}) == 200           # issued key
        assert _get(port, "/private/studies", {"X-API-Key": "wrong"}) == 402       # bad key
        store.revoke_key(raw)
        assert _get(port, "/private/studies", {"X-API-Key": raw}) == 402           # revoked key
    finally:
        server.shutdown()
        server.server_close()
    store.close()


def _post(port, path, body, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("POST", path, body=body, headers={"Content-Type": "application/json", **(headers or {})})
    resp = conn.getresponse()
    resp.read()
    conn.close()
    return resp.status


def _get_body(port, path, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", path, headers=headers or {})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, body


def test_webhook_issue_claim_refund(tmp_path):
    import hashlib as _h
    import hmac as _hm
    import json as _json

    from blackbox.billing import GenericHmacAdapter, derive_key

    store = Store(tmp_path / "b.db")
    secret, derive = "whsec_test", "derive-secret-test"
    billing = {"adapter": GenericHmacAdapter(), "webhook_secret": secret, "derive_secret": derive}
    server = serve(store, port=0, billing=billing)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def signed(payload):
        body = _json.dumps(payload).encode()
        return body, _hm.new(secret.encode(), body, _h.sha256).hexdigest()

    try:
        body, sig = signed({"event": "purchase", "order_id": "ord_9", "customer": "b@x.com", "plan": "pro"})
        assert _post(port, "/webhook/generic", body, {"X-Signature": "bad"}) == 401     # bad signature
        assert _post(port, "/webhook/generic", body, {"X-Signature": sig}) == 200       # minted
        raw = derive_key(derive, "ord_9")
        assert store.check_key(raw) and store.check_key(raw)["plan"] == "pro"
        assert _post(port, "/webhook/generic", body, {"X-Signature": sig}) == 200       # replay
        assert len(store.list_keys()) == 1                                              # idempotent
        st, page = _get_body(port, "/claim?ref=ord_9")                                  # buyer claims it
        assert st == 200 and raw.encode() in page
        rbody, rsig = signed({"event": "refund", "order_id": "ord_9"})
        assert _post(port, "/webhook/generic", rbody, {"X-Signature": rsig}) == 200     # refund
        assert store.check_key(raw) is None                                             # revoked
        assert _get_body(port, "/claim?ref=ord_9")[0] == 404
    finally:
        server.shutdown()
        server.server_close()
    store.close()


def test_polar_adapter_verify_and_parse():
    import base64 as _b64
    import hashlib as _h
    import hmac as _hm
    import json as _json

    from blackbox.billing import PolarAdapter

    a = PolarAdapter()
    key = b"super-secret-key-bytes-0123456789"
    secret = "whsec_" + _b64.b64encode(key).decode()   # Standard Webhooks style secret
    body = _json.dumps({"type": "order.paid",
                        "data": {"id": "ord_x", "checkout_id": "chk_1", "subscription_id": "sub_9",
                                 "customer": {"email": "b@x.com"}, "product": {"name": "pro"}}}).encode()
    wid, wts = "msg_1", "1730000000"
    signed = wid.encode() + b"." + wts.encode() + b"." + body
    sig = _b64.b64encode(_hm.new(_b64.b64decode(secret[len("whsec_"):]), signed, _h.sha256).digest()).decode()
    headers = {"webhook-id": wid, "webhook-timestamp": wts, "webhook-signature": f"v1,{sig}"}

    assert a.verify(secret, body, headers) is True
    assert a.verify(secret, body + b"x", headers) is False                      # tampered body
    assert a.verify(secret, body, {**headers, "webhook-signature": "v1,AAAA"}) is False
    assert a.verify(secret, body, {"webhook-signature": f"v1,{sig}"}) is False   # missing id/ts

    ev = a.parse(_json.loads(body))
    # the revoke handle is the subscription id; the key is derived from the checkout id
    assert ev and ev.action == "issue" and ev.provider_ref == "sub_9" and ev.claim_ref == "chk_1"
    assert ev.customer == "b@x.com" and ev.plan == "pro"
    rev = a.parse({"type": "subscription.revoked", "data": {"id": "sub_9"}})
    assert rev and rev.action == "revoke" and rev.provider_ref == "sub_9"
    assert a.parse({"type": "subscription.canceled", "data": {"id": "sub_9"}}) is None  # scheduled cancel: keep access
    assert a.parse({"type": "subscription.active", "data": {"id": "sub_9"}}) is None     # not an issue trigger
    assert a.parse({"type": "checkout.created", "data": {"id": "chk_1"}}) is None      # ignored type


def test_polar_webhook_mint_claim_revoke(tmp_path):
    import base64 as _b64
    import hashlib as _h
    import hmac as _hm
    import json as _json

    from blackbox.billing import PolarAdapter, derive_key

    store = Store(tmp_path / "b.db")
    wh_key = b"polar-webhook-key-abcdefghijklmnop"
    secret = "whsec_" + _b64.b64encode(wh_key).decode()
    derive = "derive-secret-test"
    server = serve(store, port=0,
                   billing={"adapter": PolarAdapter(), "webhook_secret": secret, "derive_secret": derive})
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def post_signed(payload):
        body = _json.dumps(payload).encode()
        wid, wts = "msg_x", "1730000000"
        signed = wid.encode() + b"." + wts.encode() + b"." + body
        sig = _b64.b64encode(_hm.new(_b64.b64decode(secret[len("whsec_"):]), signed, _h.sha256).digest()).decode()
        return _post(port, "/webhook/polar", body,
                     {"webhook-id": wid, "webhook-timestamp": wts, "webhook-signature": f"v1,{sig}"})

    try:
        # payment mints a key derived from the checkout id, revocable by the subscription id
        assert post_signed({"type": "order.paid", "data": {
            "id": "ord_1", "checkout_id": "chk_1", "subscription_id": "sub_9",
            "customer": {"email": "b@x.com"}, "product": {"name": "pro"}}}) == 200
        key = derive_key(derive, "chk_1")
        assert store.check_key(key) and store.check_key(key)["plan"] == "pro"
        st, page = _get_body(port, "/claim?checkout_id=chk_1")     # buyer's post-checkout redirect
        assert st == 200 and key.encode() in page
        assert post_signed({"type": "subscription.revoked", "data": {"id": "sub_9"}}) == 200
        assert store.check_key(key) is None                        # access revoked
        assert _get_body(port, "/claim?checkout_id=chk_1")[0] == 404
    finally:
        server.shutdown()
        server.server_close()
    store.close()


def test_webhook_fulfillment_error_is_retryable(tmp_path):
    # if applying the event throws, return a 5xx so the MoR redelivers (a 2xx would be read as
    # success and the mint/revoke would be silently dropped).
    import hashlib as _h
    import hmac as _hm
    import json as _json

    from blackbox.billing import GenericHmacAdapter

    store = Store(tmp_path / "b.db")
    secret = "whsec_test"
    server = serve(store, port=0,
                   billing={"adapter": GenericHmacAdapter(), "webhook_secret": secret, "derive_secret": "d"})
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    body = _json.dumps({"event": "purchase", "order_id": "ord_e", "customer": "x", "plan": "p"}).encode()
    sig = _hm.new(secret.encode(), body, _h.sha256).hexdigest()
    try:
        store.close()  # simulate a transient DB failure during fulfillment
        assert _post(port, "/webhook/generic", body, {"X-Signature": sig}) == 503
    finally:
        server.shutdown()
        server.server_close()
