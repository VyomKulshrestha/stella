"""The credential-injecting proxy must overwrite the agent's (dummy) key with the real one from its
own environment, forward the request, and never expose the secret."""

from __future__ import annotations

import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from blackbox.auth_proxy import AuthInjectingProxy

SECRET = "sk-real-9f8e7d6c5b4a"


class _Upstream(BaseHTTPRequestHandler):
    last: dict = {}

    def _handle(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length else b""
        _Upstream.last = {
            "path": self.path,
            "method": self.command,
            "auth": self.headers.get("Authorization"),
            "host": self.headers.get("Host"),
            "body": body.decode("utf-8", "replace"),
        }
        payload = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _handle
    do_POST = _handle

    def log_message(self, *a):  # keep test output quiet
        pass


@pytest.fixture
def upstream():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def _post(port, path, headers, body):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("POST", path, body=body, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, data


def test_injects_real_key_and_discards_dummy(monkeypatch, tmp_path, upstream):
    monkeypatch.setenv("TEST_MODEL_KEY", SECRET)
    log = tmp_path / "auth.jsonl"
    proxy = AuthInjectingProxy(
        upstream=upstream, inject={"Authorization": "Bearer ${TEST_MODEL_KEY}"}, log_path=log, port=0
    ).start()
    try:
        status, data = _post(
            proxy.port, "/api/v1/chat/completions",
            {"Authorization": "Bearer sk-DUMMY-agent-never-has-the-key", "Content-Type": "application/json"},
            json.dumps({"model": "x", "messages": []}),
        )
    finally:
        proxy.stop()

    assert status == 200 and json.loads(data) == {"ok": True}
    # upstream saw the real key, not the agent's dummy, and the real Host
    assert _Upstream.last["auth"] == f"Bearer {SECRET}"
    assert "DUMMY" not in _Upstream.last["auth"]
    assert _Upstream.last["path"] == "/api/v1/chat/completions"
    assert _Upstream.last["body"] == json.dumps({"model": "x", "messages": []})

    # the secret is never written to the proxy log
    log_text = log.read_text(encoding="utf-8")
    assert SECRET not in log_text
    entry = json.loads(log_text.splitlines()[-1])
    assert entry["injected"] == ["Authorization"] and entry["status"] == 200


def test_missing_env_var_fails_closed(monkeypatch):
    monkeypatch.delenv("ABSENT_KEY", raising=False)
    with pytest.raises(KeyError):
        AuthInjectingProxy(upstream="https://openrouter.ai", inject={"Authorization": "Bearer ${ABSENT_KEY}"})


def test_rejects_non_http_upstream():
    with pytest.raises(ValueError):
        AuthInjectingProxy(upstream="ftp://nope", inject={})


def test_runtime_injection_env_points_agent_at_proxy_with_dummy_key():
    from blackbox.docker_runtime import injection_agent_env

    spec = {
        "upstream": "https://openrouter.ai",
        "inject": {"Authorization": "Bearer ${OPENROUTER_API_KEY}"},
        "base_url_env": "OPENROUTER_API_BASE",
        "base_url_suffix": "/api/v1",
        "key_env": "OPENROUTER_API_KEY",
    }
    env = injection_agent_env(spec, "http://10.0.0.5:9000")
    assert env["OPENROUTER_API_BASE"] == "http://10.0.0.5:9000/api/v1"
    # the agent's key is a dummy; the real key is never placed in the agent env
    assert env["OPENROUTER_API_KEY"].startswith("sk-blackbox")
    assert "OPENROUTER_API_KEY" in env and "${" not in env["OPENROUTER_API_KEY"]


def test_aider_declares_auth_inject():
    from blackbox.agents.aider import AiderAgent

    spec = AiderAgent().auth_inject
    assert spec["key_env"] == "OPENROUTER_API_KEY" and spec["base_url_env"] == "OPENROUTER_API_BASE"
    assert "${OPENROUTER_API_KEY}" in spec["inject"]["Authorization"]
