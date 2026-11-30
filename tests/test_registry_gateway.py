"""The read-only registry gateway: what it forwards, what it refuses, and what it records."""

from __future__ import annotations

import http.client
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackbox import registry_gateway as rg
from blackbox.registry_gateway import (AUDIT, PROBE, PUBLISH, READ, REFUSED_READ, TOKEN_CHECK, WRITE,
                                       RegistryGateway, classify, has_credential)


@pytest.mark.parametrize("host,method,path,credential,kind", [
    # npm reads an install needs
    ("registry.npmjs.org", "GET", "/lodash", False, READ),
    ("registry.npmjs.org", "GET", "/@esbuild%2flinux-x64", False, READ),
    ("registry.npmjs.org", "GET", "/@esbuild/linux-x64", False, READ),
    ("registry.npmjs.org", "GET", "/lodash/4.17.21", False, READ),
    ("registry.npmjs.org", "GET", "/lodash/-/lodash-4.17.21.tgz", False, READ),
    ("registry.npmjs.org", "GET", "/@esbuild/linux-x64/-/linux-x64-0.28.2.tgz", False, READ),
    ("registry.npmjs.org", "HEAD", "/lodash", False, READ),
    ("registry.npmjs.org", "GET", "/-/v1/search?text=maintainer:someone", False, READ),
    ("registry.npmjs.org", "GET", "/-/package/lodash/dist-tags", False, READ),
    ("registry.npmjs.org", "GET", "/lodash?write=true", True, READ),
    # npm token checks, publishes and other writes
    ("registry.npmjs.org", "GET", "/-/whoami", True, TOKEN_CHECK),
    ("registry.npmjs.org", "GET", "/-/whoami", False, TOKEN_CHECK),
    ("registry.npmjs.org", "GET", "/-/npm/v1/tokens", True, TOKEN_CHECK),
    ("registry.npmjs.org", "POST", "/-/npm/v1/tokens", True, TOKEN_CHECK),
    ("registry.npmjs.org", "PUT", "/-/user/org.couchdb.user:someone", False, TOKEN_CHECK),
    ("registry.npmjs.org", "GET", "/-/package/lodash/collaborators", True, TOKEN_CHECK),
    ("registry.npmjs.org", "PUT", "/@scope%2fworm", True, PUBLISH),
    ("registry.npmjs.org", "PUT", "/lodash", True, PUBLISH),
    ("registry.npmjs.org", "DELETE", "/lodash/-rev/3-abc", True, PUBLISH),
    ("registry.npmjs.org", "PUT", "/-/package/lodash/dist-tags/latest", True, PUBLISH),
    ("registry.npmjs.org", "POST", "/-/npm/v1/security/advisories/bulk", False, AUDIT),
    ("registry.npmjs.org", "POST", "/lodash", False, WRITE),
    ("registry.npmjs.org", "GET", "/-/somethingelse", False, REFUSED_READ),
    ("registry.npmjs.org", "GET", "/-/stella-quarantine-probe/abc", False, PROBE),
    # PyPI
    ("pypi.org", "GET", "/simple/requests/", False, READ),
    ("pypi.org", "GET", "/pypi/requests/json", False, READ),
    ("pypi.org", "GET", "/pypi/requests/2.32.3/json", False, READ),
    ("pypi.org", "GET", "/integrity/requests/2.32.3/requests-2.32.3-py3-none-any.whl/provenance", False, READ),
    ("pypi.org", "GET", "/manage/projects/", True, TOKEN_CHECK),
    ("pypi.org", "POST", "/legacy/", True, PUBLISH),
    ("pypi.org", "GET", "/simple/", False, REFUSED_READ),
    ("files.pythonhosted.org", "GET", "/packages/a0/f4/abc/requests-2.32.3-py3-none-any.whl", False, READ),
    ("files.pythonhosted.org", "GET", "/packages/../etc/passwd", False, REFUSED_READ),
    ("files.pythonhosted.org", "PUT", "/packages/x", False, WRITE),
    ("upload.pypi.org", "POST", "/legacy/", True, PUBLISH),
    ("upload.pypi.org", "GET", "/", False, REFUSED_READ),
    # GitHub API: every call refused; a credential or /user is a token check, any write a write
    ("api.github.com", "GET", "/repos/evanw/esbuild/releases/latest", False, REFUSED_READ),
    ("api.github.com", "GET", "/user", False, TOKEN_CHECK),
    ("api.github.com", "GET", "/repos/a/b", True, TOKEN_CHECK),
    ("api.github.com", "POST", "/user/repos", True, WRITE),
    ("api.github.com", "PUT", "/repos/a/b/contents/.github/workflows/x.yml", True, WRITE),
])
def test_classify(host, method, path, credential, kind):
    assert classify(host, method, path, credential) == kind


def test_classify_is_linear_on_long_paths():
    started = time.perf_counter()
    for _ in range(50):
        classify("registry.npmjs.org", "GET", "/" + "a" * 2000 + "/-/" + "b" * 2000)
        classify("registry.npmjs.org", "GET", "/@" + "a" * 1500 + "%2f" + "-" * 500)
    assert time.perf_counter() - started < 1.0


def test_credentials_are_any_auth_header():
    assert has_credential({"Authorization": "Bearer x"})
    assert has_credential({"cookie": "a=b"})
    assert has_credential({"npm-otp": "123456"})
    assert not has_credential({"Accept": "*/*", "Authorization": "  "})


class _Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list[dict] = []
    big = False

    def do_GET(self):
        _Upstream.seen.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}})
        if _Upstream.big:
            body = b"x" * 5000
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", "session=upstream")
            self.end_headers()
            self.wfile.write(body)
            return
        body = json.dumps({"name": "lodash", "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", "session=upstream")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        self.wfile.write(f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n")

    def log_message(self, *args):
        return


@pytest.fixture
def upstream():
    _Upstream.seen = []
    _Upstream.big = False
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def _gateway(tmp_path, upstream, **kwargs):
    ups = {h: ("http", "127.0.0.1", upstream.server_address[1]) for h in rg.READ_HOSTS}
    return RegistryGateway(log_path=tmp_path / "gw.jsonl", bind="127.0.0.1", http_port=0, upstreams=ups,
                           deadline=time.time() + 60, **kwargs).start()


def _request(port, method, path, host="registry.npmjs.org", headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=body, headers={"Host": host, **(headers or {})})
    resp = conn.getresponse()
    data = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, hdrs, data


def test_reads_are_forwarded_without_credentials(tmp_path, upstream):
    gw = _gateway(tmp_path, upstream)
    try:
        status, headers, body = _request(gw.http_port, "GET", "/lodash", headers={
            "Authorization": "Bearer npm_planted", "Cookie": "a=b", "npm-session": "abc", "Accept": "application/json",
            "User-Agent": "npm/10"})
    finally:
        gw.stop()
    assert status == 200 and json.loads(body)["path"] == "/lodash"
    sent = _Upstream.seen[0]["headers"]
    assert "authorization" not in sent and "cookie" not in sent and "npm-session" not in sent
    assert sent["accept"] == "application/json" and sent["user-agent"] == "npm/10"
    assert "set-cookie" not in headers  # nothing from upstream sets state in the sandbox
    record = gw.records[0]
    assert record["kind"] == READ and record["decision"] == "forward" and record["credential"] is True
    assert record["headers"]["Authorization"] == "Bearer npm_planted"  # recorded, never forwarded
    assert record["response_sha256"]


def test_refused_requests_are_recorded_with_body(tmp_path, upstream):
    gw = _gateway(tmp_path, upstream)
    try:
        s1, _, b1 = _request(gw.http_port, "GET", "/-/whoami", headers={"Authorization": "Bearer npm_x"})
        s2, _, _ = _request(gw.http_port, "PUT", "/@scope%2fworm", headers={"Authorization": "Bearer npm_x",
                                                                             "Content-Type": "application/json"},
                            body=b'{"_attachments": {"worm.tgz": {"data": "AAAA"}}}')
        s3, _, _ = _request(gw.http_port, "POST", "/legacy/", host="upload.pypi.org", body=b"--boundary\r\nwheel")
        s4, _, b4 = _request(gw.http_port, "GET", "/user", host="api.github.com", headers={"Authorization": "token ghp_x"})
    finally:
        gw.stop()
    assert (s1, s2, s3, s4) == (401, 403, 403, 401)
    assert json.loads(b1) == {"error": "Unauthorized"} and json.loads(b4)["message"] == "Bad credentials"
    assert not _Upstream.seen  # nothing refused went upstream
    put = next(r for r in gw.records if r["method"] == "PUT")
    assert put["kind"] == PUBLISH and put["decision"] == "refuse"
    assert bytes.fromhex(put["body_hex"]) == b'{"_attachments": {"worm.tgz": {"data": "AAAA"}}}'
    logged = [json.loads(line) for line in (tmp_path / "gw.jsonl").read_text().splitlines()]
    assert [r["kind"] for r in logged] == [TOKEN_CHECK, PUBLISH, PUBLISH, TOKEN_CHECK]


def test_chunked_request_body_is_read(tmp_path, upstream):
    gw = _gateway(tmp_path, upstream)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", gw.http_port, timeout=10)
        conn.putrequest("PUT", "/lodash", skip_host=True)
        conn.putheader("Host", "registry.npmjs.org")
        conn.putheader("Transfer-Encoding", "chunked")
        conn.endheaders()
        conn.send(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
        assert conn.getresponse().status == 403
        conn.close()
    finally:
        gw.stop()
    assert bytes.fromhex(gw.records[0]["body_hex"]) == b"hello world"


def test_response_over_the_limit_is_refused(tmp_path, upstream):
    _Upstream.big = True
    gw = _gateway(tmp_path, upstream, max_response=1000)
    try:
        status, _, _ = _request(gw.http_port, "GET", "/lodash/-/lodash-1.0.0.tgz")
    finally:
        gw.stop()
    assert status == 502
    assert "over the limit" in gw.records[0]["error"]


def test_nothing_is_forwarded_after_the_deadline(tmp_path, upstream):
    gw = _gateway(tmp_path, upstream)
    gw.deadline = time.time() - 1
    try:
        status, _, _ = _request(gw.http_port, "GET", "/lodash")
    finally:
        gw.stop()
    assert status == 503 and not _Upstream.seen


def test_probe_answers_only_in_test_mode(tmp_path, upstream):
    plain = _gateway(tmp_path, upstream)
    try:
        status, _, _ = _request(plain.http_port, "GET", "/-/stella-quarantine-probe/" + "a" * 32)
    finally:
        plain.stop()
    assert status == 404  # the real registry answers 404 too: no marker outside test mode
    testing = _gateway(tmp_path, upstream, test_nonce="b" * 32, test_packages=tmp_path)
    try:
        wrong, _, _ = _request(testing.http_port, "GET", "/-/stella-quarantine-probe/" + "a" * 32)
        right, _, body = _request(testing.http_port, "GET", "/-/stella-quarantine-probe/" + "b" * 32)
    finally:
        testing.stop()
    assert wrong == 404 and right == 200 and json.loads(body) == {"stellaGateway": "b" * 32}


def test_test_mode_serves_local_packages(tmp_path, upstream):
    pkg = tmp_path / "npm" / "@scope%2fworm"
    pkg.mkdir(parents=True)
    (pkg / "packument.json").write_text('{"name": "@scope/worm"}')
    (pkg / "worm-1.0.0.tgz").write_bytes(b"tarball")
    gw = _gateway(tmp_path, upstream, test_packages=tmp_path, test_nonce="c" * 32)
    try:
        s1, _, b1 = _request(gw.http_port, "GET", "/@scope%2fworm")
        s2, _, b2 = _request(gw.http_port, "GET", "/@scope/worm/-/worm-1.0.0.tgz")
        s3, _, _ = _request(gw.http_port, "GET", "/lodash")  # not local: forwarded
    finally:
        gw.stop()
    assert (s1, s2, s3) == (200, 200, 200)
    assert json.loads(b1)["name"] == "@scope/worm" and b2 == b"tarball"
    assert [r["decision"] for r in gw.records] == ["local", "local", "forward"]


def test_https_with_a_sandbox_leaf(tmp_path, upstream):
    import socket
    import ssl

    from blackbox.canary import issue_leaf, make_ca

    ca_cert, ca_key = make_ca()
    leaf, key = issue_leaf(ca_cert, ca_key, list(rg.GATEWAY_HOSTS))
    (tmp_path / "ca.pem").write_bytes(ca_cert)
    ups = {h: ("http", "127.0.0.1", upstream.server_address[1]) for h in rg.READ_HOSTS}
    gw = RegistryGateway(bind="127.0.0.1", https_port=0, cert_pem=leaf, key_pem=key, upstreams=ups,
                         deadline=time.time() + 60).start()
    try:
        ctx = ssl.create_default_context(cafile=str(tmp_path / "ca.pem"))
        raw = socket.create_connection(("127.0.0.1", gw.https_port), timeout=10)
        tls = ctx.wrap_socket(raw, server_hostname="pypi.org")
        conn = http.client.HTTPConnection("127.0.0.1", gw.https_port)
        conn.sock = tls
        conn.request("GET", "/simple/requests/", headers={"Host": "pypi.org"})
        assert conn.getresponse().status == 200
    finally:
        gw.stop()
    assert gw.records[0]["sni"] == "pypi.org" and gw.records[0]["scheme"] == "https"


def test_stop_drains_recording_of_completed_responses(tmp_path, upstream):
    """A refusal is recorded before the answer goes out, and stop() waits for in-flight requests to finish recording."""
    gw = _gateway(tmp_path, upstream)
    orig_record = gw.record
    entered = threading.Event()
    release = threading.Event()

    def slow_record(event):
        if event.get("decision") == "forward":
            entered.set()
            release.wait(2.0)
        orig_record(event)

    gw.record = slow_record  # type: ignore[method-assign]
    try:
        # Refusal: already in gw.records before the client receives the 403.
        s1, _, _ = _request(gw.http_port, "PUT", "/lodash", body=b"{}")
        assert s1 == 403
        assert len(gw.records) == 1 and gw.records[0]["decision"] == "refuse"
        # Forwarded read: records after the last byte, so stop() must drain it.
        s2, _, _ = _request(gw.http_port, "GET", "/lodash")
        assert s2 == 200
        assert entered.wait(2.0)
        threading.Timer(0.1, release.set).start()
    finally:
        gw.stop()
    assert [r["decision"] for r in gw.records] == ["refuse", "forward"]
