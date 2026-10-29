"""Credential-injecting reverse proxy: the agent never holds the model API key.

The egress proxy (blackbox.egress_proxy) blocks everything but the model host, then scrubs the key
out of captured output after the fact. This closes the leak class at the source instead. The agent
is pointed at this proxy as its model base URL with a dummy key; the proxy runs in its own container
with the real key in *its* environment, overwrites the auth header, and forwards to the real
endpoint over TLS. The key is never in the agent's container, argv, env or output, so there is
nothing for the agent to exfiltrate and nothing to scrub.

The agent -> proxy hop is plain HTTP on the sealed network (it never leaves the host); the proxy ->
upstream hop is ordinary TLS via http.client, so HTTP/2 and cert details are the client library's
problem, not ours. Only the allowlisted upstream is reachable.

Run inside the proxy container:
    python -m blackbox.auth_proxy --upstream https://openrouter.ai \
        --inject "Authorization=Bearer ${OPENROUTER_API_KEY}" --port 9000 --log /proxy/auth.jsonl
"""

from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import os
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from socketserver import StreamRequestHandler, ThreadingTCPServer
from urllib.parse import urlsplit

# headers that describe one hop and must not be forwarded verbatim
_HOP_BY_HOP = {
    "proxy-connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade",
}
_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _resolve_env(value: str) -> str:
    """Expand ${VAR} against the process environment (the proxy's own, not the agent's)."""
    def sub(m: re.Match) -> str:
        var = m.group(1)
        got = os.environ.get(var)
        if got is None:
            raise KeyError(f"{var} is not set for the auth proxy")
        return got
    return _ENV_REF.sub(sub, value)


@dataclass
class AuthInjectingProxy:
    upstream: str                       # e.g. "https://openrouter.ai"
    inject: dict[str, str]              # header -> value template, ${VAR} expanded from env at start
    log_path: Path | None = None
    bind: str = "0.0.0.0"
    port: int = 0
    events: list[dict] = field(default_factory=list)
    _server: ThreadingTCPServer | None = None
    _thread: threading.Thread | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _resolved: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        parts = urlsplit(self.upstream)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"upstream must be an http(s) URL with a host: {self.upstream!r}")
        self.up_scheme = parts.scheme
        self.up_host = parts.hostname
        self.up_port = parts.port or (443 if parts.scheme == "https" else 80)
        # resolve secrets once, at start, so they live only in this process
        self._resolved = {k: _resolve_env(v) for k, v in self.inject.items()}
        self._secret_values = {v for v in self._resolved.values()}

    def _log(self, event: dict) -> None:
        event = {"at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds"), **event}
        with self._lock:
            self.events.append(event)
            if self.log_path is not None:
                Path(self.log_path).parent.mkdir(parents=True, exist_ok=True)
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event) + "\n")

    def _handler_class(self):
        proxy = self

        class Handler(StreamRequestHandler):
            timeout = 120

            def handle(self) -> None:
                try:
                    proxy._serve(self)
                except (OSError, ValueError):
                    try:
                        self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    except OSError:
                        pass

        return Handler

    def _read_body(self, handler: StreamRequestHandler, headers: dict[str, str]) -> bytes:
        if headers.get("transfer-encoding", "").lower() == "chunked":
            chunks = bytearray()
            while True:
                size_line = handler.rfile.readline(65536).strip()
                size = int(size_line.split(b";")[0] or b"0", 16)
                if size == 0:
                    handler.rfile.readline(65536)  # trailing CRLF
                    break
                chunks += handler.rfile.read(size)
                handler.rfile.readline(65536)  # CRLF after chunk
            return bytes(chunks)
        length = int(headers.get("content-length", "0") or "0")
        return handler.rfile.read(length) if length else b""

    def _serve(self, handler: StreamRequestHandler) -> None:
        request_line = handler.rfile.readline(65536).decode("latin-1").strip()
        if not request_line:
            return
        method, _, rest = request_line.partition(" ")
        path, _, _ = rest.partition(" ")
        if not path:
            raise ValueError("no path")
        # headers
        headers: dict[str, str] = {}
        order: list[tuple[str, str]] = []
        while True:
            line = handler.rfile.readline(65536)
            if line in (b"\r\n", b"\n", b""):
                break
            name, _, val = line.decode("latin-1").partition(":")
            name, val = name.strip(), val.strip()
            headers[name.lower()] = val
            order.append((name, val))
        body = self._read_body(handler, headers)

        # forward headers: drop hop-by-hop and the client's own auth, force Host to upstream,
        # then inject our credentials. The agent's dummy key (if any) is discarded here.
        inject_lower = {k.lower() for k in self._resolved}
        fwd: list[tuple[str, str]] = []
        for name, val in order:
            low = name.lower()
            if low in _HOP_BY_HOP or low in inject_lower or low == "host" or low == "content-length":
                continue
            fwd.append((name, val))
        for name, val in self._resolved.items():
            fwd.append((name, val))

        conn_cls = http.client.HTTPSConnection if self.up_scheme == "https" else http.client.HTTPConnection
        upstream = conn_cls(self.up_host, self.up_port, timeout=110)
        try:
            upstream.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            upstream.putheader("Host", self.up_host)
            for name, val in fwd:
                upstream.putheader(name, val)
            upstream.putheader("Content-Length", str(len(body)))
            upstream.endheaders()
            if body:
                upstream.send(body)
            resp = upstream.getresponse()
            self._log({"method": method, "path": path, "upstream": self.up_host,
                       "injected": sorted(self._resolved), "status": resp.status})
            # stream the response back with Connection: close so no Content-Length bookkeeping
            status_line = f"HTTP/1.1 {resp.status} {resp.reason}\r\n".encode("latin-1")
            handler.wfile.write(status_line)
            for name, val in resp.getheaders():
                if name.lower() in _HOP_BY_HOP or name.lower() == "content-length":
                    continue
                handler.wfile.write(f"{name}: {val}\r\n".encode("latin-1"))
            handler.wfile.write(b"Connection: close\r\n\r\n")
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                handler.wfile.write(chunk)
            handler.wfile.flush()
        finally:
            upstream.close()

    def start(self) -> "AuthInjectingProxy":
        ThreadingTCPServer.allow_reuse_address = True
        self._server = ThreadingTCPServer((self.bind, self.port), self._handler_class())
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()

    def __enter__(self) -> "AuthInjectingProxy":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()


def _parse_inject(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        name, sep, value = item.partition("=")
        if not sep:
            raise ValueError(f"--inject must be HEADER=VALUE, got {item!r}")
        out[name.strip()] = value.strip()
    return out


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="blackbox.auth_proxy")
    parser.add_argument("--upstream", required=True, help="e.g. https://openrouter.ai")
    parser.add_argument("--inject", action="append", default=[], metavar="HEADER=VALUE",
                        help="header to set from the proxy's env, e.g. 'Authorization=Bearer ${OPENROUTER_API_KEY}'")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--log", default="/proxy/auth.jsonl")
    args = parser.parse_args(argv)
    proxy = AuthInjectingProxy(
        upstream=args.upstream, inject=_parse_inject(args.inject), log_path=Path(args.log), port=args.port
    ).start()
    print(f"auth-proxy port={proxy.port} upstream={proxy.up_host} inject={sorted(proxy._resolved)}", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        proxy.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
