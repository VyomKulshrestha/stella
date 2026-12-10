"""Nothing the server prints carries a client address, a key, a session token, an email address or a
query string with a checkout id: not on an unhandled error, a malformed request or a normal request."""

from __future__ import annotations

import http.client
import socket

import pytest

from blackbox.hosted import Store, _hash_key

from pro_fixtures import Server, cookie_from

EMAIL = "dev@example.com"


@pytest.fixture
def server(tmp_path):
    store = Store(tmp_path / "l" / "studies.db")
    srv = Server(store)
    yield srv
    srv.close()
    store.close()


def _forbidden(key: str, token: str) -> list[str]:
    return ["127.0.0.1", "localhost", EMAIL, key, token, "chk_secret_42", "checkout_id", "Exception occurred",
            "Traceback"]


def _signed_in(server, key: str) -> str:
    _, _, headers = server.login(key)
    return cookie_from(headers)[0]


def test_an_unhandled_error_prints_one_line_without_the_address(server, capfd, monkeypatch):
    key = server.store.issue_key(EMAIL, plan="pro")
    cookie = _signed_in(server, key)
    token = cookie.split("=", 1)[1]
    capfd.readouterr()

    def boom(*a, **kw):
        raise ValueError(f"leaked {EMAIL} {key} {token}")

    monkeypatch.setattr(server.store, "leaderboard", boom)
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    conn.request("GET", "/?checkout_id=chk_secret_42", headers={"X-API-Key": key, "Cookie": cookie})
    with pytest.raises((http.client.RemoteDisconnected, ConnectionError)):
        conn.getresponse().read()
    conn.close()
    monkeypatch.undo()
    assert server.get("/healthz")[0] == 200     # the server keeps serving
    out = capfd.readouterr()
    printed = out.out + out.err
    assert "request failed: ValueError at test_server_logs.py:" in printed
    for value in _forbidden(key, token):
        assert value not in printed, value


def test_malformed_and_normal_requests_print_nothing(server, capfd):
    key = server.store.issue_key(EMAIL, plan="pro")
    cookie = _signed_in(server, key)
    token = cookie.split("=", 1)[1]
    capfd.readouterr()
    for raw in (b"BOGUS /claim?checkout_id=chk_secret_42 HTTP/1.1\r\nHost: x\r\n\r\n",
                b"GET /claim?checkout_id=chk_secret_42 HTTP/9.9\r\n\r\n",
                b"\x16\x03\x01 not http at all\r\n\r\n"):
        with socket.create_connection(("127.0.0.1", server.port), timeout=10) as s:
            s.sendall(raw)
            s.recv(4096)
    # a client that goes away before reading the answer
    with socket.create_connection(("127.0.0.1", server.port), timeout=10) as s:
        s.sendall(b"GET /claim?checkout_id=chk_secret_42 HTTP/1.1\r\nHost: x\r\n\r\n")
    for path, headers in (("/claim?checkout_id=chk_secret_42", {}), ("/pro", {"Cookie": cookie}),
                          ("/private", {"X-API-Key": key}), ("/private", {"X-API-Key": "stella_sk_wrong"}),
                          ("/nope?ref=chk_secret_42", {})):
        server.get(path, headers)
    server.request("DELETE", "/private/vault/" + "0" * 64, None, {"X-API-Key": key})
    assert server.store.check_key(key)["key_hash"] == _hash_key(key)
    out = capfd.readouterr()
    printed = out.out + out.err
    for value in _forbidden(key, token):
        assert value not in printed, value
