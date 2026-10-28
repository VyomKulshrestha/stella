"""In-process tests for the egress proxy: allowlisted CONNECT tunnels, everything else refused."""

import http.client
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackbox.egress_proxy import EgressProxy, _host_allowed


@pytest.fixture
def origin():
    """A plain HTTP origin server standing in for an allowlisted upstream."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"hi")

        def log_message(self, *a):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address
    server.shutdown()


def test_host_matching():
    allow = {"api.anthropic.com"}
    assert _host_allowed("api.anthropic.com", allow)
    assert _host_allowed("EU.api.anthropic.com", allow)
    assert not _host_allowed("api.anthropic.com.evil.com", allow)
    assert not _host_allowed("anthropic.com", allow)


def test_allowlisted_connect_tunnels(origin):
    host, port = origin
    with EgressProxy(allow={"127.0.0.1"}) as proxy:
        conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
        conn.set_tunnel("127.0.0.1", port)  # CONNECT 127.0.0.1:<origin>
        conn.request("GET", "/")
        resp = conn.getresponse()
        assert resp.status == 200 and resp.read() == b"hi"
    decisions = [(e.get("decision"), e.get("host")) for e in proxy.events]
    assert ("allow", "127.0.0.1") in decisions


def test_blocked_host_is_refused_and_logged(tmp_path):
    log = tmp_path / "egress.jsonl"
    with EgressProxy(allow={"api.anthropic.com"}, log_path=log) as proxy:
        conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
        conn.set_tunnel("evil.invalid.example", 443)
        with pytest.raises(OSError, match="403"):
            # tunnel establishment fails: the proxy returns 403 to the CONNECT
            conn.request("GET", "/")
    logged = [l for l in log.read_text(encoding="utf-8").splitlines() if l]
    assert any('"decision": "block"' in l and "evil.invalid.example" in l for l in logged)
