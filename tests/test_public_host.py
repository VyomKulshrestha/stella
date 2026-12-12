"""The public address: the IndexNow key file and links that never follow the request's Host."""

from __future__ import annotations

from urllib.parse import quote

import pytest

from blackbox.hosted import Store, indexnow_key

from pro_fixtures import Server, ingest, make_mixed_study

KEY = "0123abcd-test-key"  # a made-up key; no real key goes in the repo
EVIL = "attacker.example"


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "studies.db")
    yield s
    s.close()


def test_indexnow_key_file_when_set(store):
    srv = Server(store, {"indexnow_key": KEY})
    try:
        status, body, headers = srv.request("GET", f"/{KEY}.txt")
        assert status == 200 and body == KEY.encode()
        assert dict(headers)["Content-Type"].split(";")[0] == "text/plain"
        # a wrong key name, the key without .txt, or another case is a normal 404
        for path in ("/abcdefgh-other.txt", f"/{KEY}", f"/{KEY.upper()}.txt", f"/{KEY}.txt.txt", "/.txt"):
            status, body = srv.get(path)
            assert status == 404 and KEY.encode() not in body, path
    finally:
        srv.close()


def test_indexnow_unset_is_404(store):
    srv = Server(store, {})
    try:
        status, body = srv.get(f"/{KEY}.txt")
        assert status == 404 and KEY.encode() not in body
    finally:
        srv.close()


@pytest.mark.parametrize("bad", ["short", "x" * 129, "has space1", "dots.in.key", "slash/inkey1", "key_under", "kéy-12345"])
def test_indexnow_malformed_disables_the_route(store, bad):
    assert indexnow_key(bad) == ""
    srv = Server(store, {"indexnow_key": bad})
    try:
        for path in (f"/{quote(bad, safe='')}.txt", "/.txt"):
            status, _ = srv.get(path)
            assert status == 404, path
    finally:
        srv.close()


def test_indexnow_bounds():
    assert indexnow_key("a" * 8) == "a" * 8 and indexnow_key("A-9" * 42 + "xx") == "A-9" * 42 + "xx"
    assert indexnow_key("a" * 7) == "" and indexnow_key(None) == ""


def test_links_ignore_the_request_host_when_base_url_is_set(tmp_path):
    """With STELLA_BASE_URL set, no page, redirect or header carries an attacker-chosen Host."""
    store = Store(tmp_path / "web" / "studies.db")
    mixed = make_mixed_study(tmp_path)
    ingest(store, mixed)
    srv = Server(store, {"sample_study": "mixed-study", "sample_run": mixed["open_runs"][0][-6:],
                         "base_url": "https://stella.test"})
    hostile = {"Host": EVIL, "X-Forwarded-Host": EVIL, "X-Forwarded-Proto": "https"}
    try:
        checked = 0
        for path in ("/", "/robots.txt", "/llms.txt", "/sitemap.xml", "/leaderboard.md", "/boards/mixed-study",
                     "/boards/mixed-study.md", "/boards/nope", "/sample", "/pro", "/claim?ref=abc", "/nope",
                     "/v/nope", "/studies/mixed-study"):
            status, body, headers = srv.request("GET", path, headers=hostile)
            assert EVIL not in body.decode("utf-8", "replace"), path
            assert all(EVIL not in v for _, v in headers), path
            checked += 1
        for path in ("/", "/boards/mixed-study", "/sample", "/nope", "/boards/nope"):   # markdown for agents
            status, body, headers = srv.request("GET", path, headers=hostile | {"Accept": "text/markdown"})
            assert status in (200, 404) and dict(headers)["Content-Type"].startswith("text/markdown"), path
            assert EVIL not in body.decode("utf-8", "replace") and "https://stella.test/" in body.decode(), path
            assert all(EVIL not in v for _, v in headers), path
        for path in ("/", "/boards/mixed-study", "/sample"):   # the share image is on the configured host
            page = srv.request("GET", path, headers=hostile)[1].decode()
            assert "<meta property='og:image' content='https://stella.test/og.png'>" in page, path
            assert "<meta name='twitter:image' content='https://stella.test/og.png'>" in page, path
        status, body, headers = srv.request("POST", "/pro/login", b"key=wrong",
                                            hostile | {"Content-Type": "application/x-www-form-urlencoded"})
        assert EVIL not in body.decode("utf-8", "replace") and all(EVIL not in v for _, v in headers)
        assert checked == 14
    finally:
        srv.close()
        store.close()
    # control: without a base URL the server falls back to the request's host, so the check above means something
    bare = Store(tmp_path / "bare.db")
    srv = Server(bare, {})
    try:
        assert EVIL in srv.get("/robots.txt", hostile)[1].decode()
    finally:
        srv.close()
        bare.close()
