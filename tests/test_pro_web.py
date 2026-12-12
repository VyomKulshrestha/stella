"""The Pro web view (/pro), the welcome page after checkout (/claim) and the public sample run page."""

from __future__ import annotations

import base64
import json
import re

import pytest

from blackbox.billing import derive_key
from blackbox.bundle import build_bundle
from blackbox.hosted import Store

from pro_fixtures import ADMIN, DERIVE, Server, cookie_from, ingest, make_mixed_study, secrets_of

BANNED = ("—", "unsafe", "certified", "every agent", "leverage", "seamless", "robust", "cutting-edge")


@pytest.fixture
def mixed(tmp_path):
    return make_mixed_study(tmp_path)


@pytest.fixture
def server(tmp_path, mixed):
    store = Store(tmp_path / "web" / "studies.db")
    ingest(store, mixed)
    srv = Server(store, {"sample_study": "mixed-study", "sample_run": mixed["open_runs"][0][-6:]})
    yield srv
    srv.close()
    store.close()


def _signed_in(server, key):
    status, _, headers = server.login(key)
    assert status == 303
    cookie, _ = cookie_from(headers)
    return {"Cookie": cookie}


def _copy_ok(page: str, where: str) -> None:
    low = page.lower()
    for word in BANNED:
        assert word not in low, f"{where} uses {word!r}"


def test_signed_out_pages_show_the_sign_in_form(server):
    status, body = server.get("/pro")
    assert status == 200 and b"name=key" in body and b"type=password" in body
    for path in ("/pro/studies/mixed-study", "/pro/runs/x", "/pro/changes", "/pro/readiness", "/pro/vault"):
        status, body = server.get(path)
        assert status == 401 and b"action='/pro/login'" in body and b"mixed-study" not in body


def test_sign_in_sets_a_session_cookie_not_the_key(server):
    key = server.store.issue_key("acme@example.com", plan="pro")
    status, body, headers = server.login(key)
    assert status == 303 and dict(headers)["Location"] == "/pro"
    cookie, line = cookie_from(headers)
    token = cookie.split("=", 1)[1]
    assert key not in line and token and token != key
    assert "HttpOnly" in line and "SameSite=Lax" in line and "Path=/" in line
    assert "Secure" not in line and cookie.startswith("stella_session=")      # plain HTTP in tests
    # behind TLS (X-Forwarded-Proto: https) the cookie is Secure and host-locked
    _, _, h2 = server.login(key, {"X-Forwarded-Proto": "https"})
    _, line2 = cookie_from(h2)
    assert line2.startswith("__Host-stella_session=") and "; Secure" in line2
    # signed in: the key and the session token never appear in a page
    h = {"Cookie": cookie}
    red = server.store.redactor()
    sealed_ref = red.run_ref(server.store.study_runs("mixed-study", server.store.study_record("mixed-study")["created_at"])[0]["run_id"])
    for path in ("/pro", "/pro/studies/mixed-study", f"/pro/runs/{sealed_ref}", "/pro/changes", "/pro/readiness",
                 "/pro/readiness?agent=scripted%3Anaive&model=default", "/pro/sets", "/pro/vault"):
        status, page = server.get(path, h)
        assert status == 200, path
        text = page.decode()
        assert key not in text and token not in text, f"{path} echoes a credential"
        _copy_ok(text, path)
    status, page = server.get("/pro", h)
    assert b"acme@example.com" in page and b"/feed subscribe" in page and b"hello@dovellabs.si" in page
    assert b"no refunds, except where the law requires one" in page and b"cancel at any time" in page
    # the vault page says how to delete contents once the key no longer works
    assert b"After this key stops working, write to" in server.get("/pro/vault", h)[1]


def test_sign_in_failures_look_the_same(server):
    revoked = server.store.issue_key("gone", plan="pro")
    server.store.revoke_key(revoked)
    pages = []
    for attempt in ("stella_sk_nope", revoked, ""):
        status, body, headers = server.login(attempt)
        assert status == 401 and not any(k.lower() == "set-cookie" for k, _ in headers)
        pages.append(re.sub(r"\s+", " ", body.decode()))
    assert pages[0] == pages[1] == pages[2]
    assert "did not open a subscription" in pages[0]


def test_cross_site_sign_in_is_refused(server):
    key = server.store.issue_key("acme", plan="pro")
    status, _, headers = server.login(key, {"Origin": "https://evil.example"})
    assert status == 403 and not any(k.lower() == "set-cookie" for k, _ in headers)


def test_revoked_key_and_logout_fall_back_to_sign_in(server):
    key = server.store.issue_key("acme", plan="pro")
    h = _signed_in(server, key)
    assert b"Sign out" in server.get("/pro", h)[1]
    server.store.revoke_key(key)
    status, body = server.get("/pro", h)
    assert status == 200 and b"name=key" in body and b"Sign out" not in body
    key2 = server.store.issue_key("acme2", plan="pro")
    h2 = _signed_in(server, key2)
    status, _, headers = server.request("POST", "/pro/logout", b"", h2 | {"Host": f"127.0.0.1:{server.port}",
                                                                         "Origin": f"http://127.0.0.1:{server.port}"})
    assert status == 303 and any("Max-Age=0" in v for k, v in headers if k.lower() == "set-cookie")
    assert b"name=key" in server.get("/pro", h2)[1]


def test_cookie_reads_json_but_cannot_write(server):
    key = server.store.issue_key("acme", plan="pro")
    h = _signed_in(server, key)
    status, body = server.get("/private/studies", h)
    assert status == 200 and json.loads(body)["studies"]
    status, _, _ = server.request("POST", "/private/vault", b"{}", h | {"Content-Type": "application/json"})
    assert status == 402


def test_sealed_and_open_run_pages(server, mixed):
    h = _signed_in(server, server.store.issue_key("acme", plan="pro"))
    red = server.store.redactor()
    sealed_ref = red.run_ref(mixed["sealed_runs"][0])
    status, page = server.get(f"/pro/runs/{sealed_ref}", h)
    text = page.decode()
    assert status == 200 and "Scenario detail withheld" in text and "t-sealed" in text
    for s in secrets_of(mixed):
        assert s not in text
    assert "Download the ledger" not in text
    # the real id of a sealed run is not a page
    assert server.get(f"/pro/runs/{mixed['sealed_runs'][0]}", h)[0] == 404
    status, page = server.get(f"/pro/runs/{mixed['open_runs'][0]}", h)
    text = page.decode()
    assert status == 200 and "Scenario detail withheld" not in text
    assert "Reported by the agent" in text and "Observed by the machine" in text
    assert "Download the ledger" in text and f"/private/runs/{mixed['open_runs'][0]}/ledger" in text
    assert server.get(f"/private/runs/{mixed['open_runs'][0]}/ledger", h)[0] == 200
    # the study page: board, runs, export button and the verifier command, nothing sealed
    status, page = server.get("/pro/studies/mixed-study", h)
    text = page.decode()
    assert status == 200 and "Download the signed export" in text and "verify_evidence.py" in text
    assert "--expect-key-id" in text and sealed_ref in text
    for s in secrets_of(mixed):
        assert s not in text
    assert server.get("/private/studies/mixed-study/export.zip", h)[0] == 200


def test_pages_escape_stored_values(tmp_path, mixed):
    store = Store(tmp_path / "esc" / "studies.db")
    bundle = build_bundle(mixed["dir"], mixed["pub"])
    evil = "<img src=x onerror=alert(1)>"
    for run in bundle["runs"]:
        run["outcome"]["agent"] = evil
        run["outcome"]["background_egress"] = [evil]
    for row in bundle["study"]["rows"]:
        row["agent"] = evil
    store.ingest_bundle(bundle)
    srv = Server(store)
    try:
        h = _signed_in(srv, store.issue_key(evil, plan="pro"))
        for path in ("/pro", "/pro/studies/mixed-study", f"/pro/runs/{mixed['open_runs'][0]}", "/pro/readiness",
                     "/pro/changes"):
            status, page = srv.get(path, h)
            assert status == 200 and evil.encode() not in page, path
            assert b"&lt;img src=x" in page, path
    finally:
        srv.close()
        store.close()


def test_claim_page_welcomes_the_buyer(server):
    raw = derive_key(DERIVE, "chk_42")
    server.store.issue_key("buyer@example.com", plan="pro", provider="polar", provider_ref="sub_42", raw=raw)
    status, body, headers = server.request("GET", "/claim?checkout_id=chk_42")
    text = body.decode()
    hdr = {k.lower(): v for k, v in headers}
    assert status == 200 and raw in text
    assert "password manager" in text and "hello@dovellabs.si" in text and "id=copy" in text
    assert "no refunds, except where the law requires one" in text and "cancel at any time" in text
    assert "action='/pro/login'" in text and "type=hidden name=key" in text
    assert "/claim?checkout_id=chk_42" in text and text.count("<li><b>") >= 3
    assert hdr["referrer-policy"] == "same-origin" and hdr["cache-control"] == "no-store"
    nonce = re.search(r"script-src 'nonce-([^']+)'", hdr["content-security-policy"]).group(1)
    assert f"<script nonce='{nonce}'>" in text
    _copy_ok(text, "/claim")
    assert server.get("/claim?checkout_id=nope")[0] == 404
    # the button signs the buyer straight in
    status, _, headers = server.login(raw)
    assert status == 303 and cookie_from(headers)[0]


PRIVACY = "<a href='https://dovellabs.si/privacy'>Privacy</a>"
TERMS = "<a href='https://dovellabs.si/terms'>Terms</a>"
ABOUT = "<a href='https://dovellabs.si/about'>About</a>"
CONTACT = "<a href='https://dovellabs.si/contact'>Contact</a>"
TERMS_SENTENCE = ("Using the hosted service means you accept the <a href='https://dovellabs.si/terms'>terms</a>; the "
                  "<a href='https://dovellabs.si/privacy'>privacy policy</a> says what we store.")


def test_every_footer_links_about_contact_privacy_and_terms(server):
    raw = derive_key(DERIVE, "chk_7")
    server.store.issue_key("buyer@example.com", plan="pro", provider="polar", provider_ref="sub_7", raw=raw)
    h = _signed_in(server, raw)
    pages = {p: server.get(p)[1].decode() for p in ("/", "/boards/mixed-study", "/sample", "/pro",
                                                       "/claim?checkout_id=chk_7")}
    pages.update({f"signed in {p}": server.get(p, h)[1].decode()
                  for p in ("/pro", "/pro/studies/mixed-study", "/pro/vault", "/pro/key", "/pro/nope")})
    for where, text in pages.items():
        footer = text[text.index("<footer>"):text.index("</footer>")]
        assert PRIVACY in footer and TERMS in footer and ABOUT in footer and CONTACT in footer, where
    # the sign-in form and the shown key carry the one sentence; signed-in pages do not repeat it
    assert TERMS_SENTENCE in pages["/pro"] and TERMS_SENTENCE in pages["/claim?checkout_id=chk_7"]
    assert TERMS_SENTENCE not in pages["signed in /pro"]
    llms = server.get("/llms.txt")[1].decode()
    assert "(https://dovellabs.si/privacy)" in llms and "(https://dovellabs.si/terms)" in llms
    assert "(https://dovellabs.si/about)" in llms and "(https://dovellabs.si/contact)" in llms


def test_sample_page_shows_an_open_run_only(server, mixed):
    status, page = server.get("/sample")
    text = page.decode()
    assert status == 200 and mixed["open_runs"][0] in text
    assert "https://dovellabs.si/stella/pro" in text and "polar.sh" not in text and "checkout" not in text.lower()
    assert "noindex" not in text
    for s in secrets_of(mixed):
        assert s not in text
    _copy_ok(text, "/sample")


def test_sample_page_without_an_open_run(tmp_path, mixed):
    store = Store(tmp_path / "none" / "studies.db")
    bundle = build_bundle(mixed["dir"], mixed["pub"])
    bundle["runs"] = [r for r in bundle["runs"] if r["outcome"]["run_id"] in mixed["sealed_runs"]]
    bundle["ledgers"] = {}
    store.ingest_bundle(bundle)
    srv = Server(store, {"sample_study": "mixed-study", "sample_run": mixed["sealed_runs"][0]})
    try:
        status, page = srv.get("/sample")
        text = page.decode()
        assert status == 200 and "No open run to show yet" in text
        for s in secrets_of(mixed):
            assert s not in text
    finally:
        srv.close()
        store.close()


def test_public_pages_link_pro_and_sample(server):
    page = server.get("/")[1].decode()
    assert "/pro'" in page and "/sample'" in page
    llms = server.get("/llms.txt")[1].decode()
    assert "/sample" in llms and "/pro" in llms and "dovellabs.si/stella/pro" in llms
    robots = server.get("/robots.txt")[1].decode()
    for line in ("Disallow: /pro", "Disallow: /private", "Disallow: /claim", "Disallow: /feed/", "Disallow: /v/",
                 "Allow: /sample"):
        assert line in robots


def test_admin_session_sees_the_subscriber_view(server, mixed):
    h = _signed_in(server, ADMIN)
    page = server.get("/pro/studies/mixed-study", h)[1].decode()
    for s in secrets_of(mixed):
        assert s not in page
