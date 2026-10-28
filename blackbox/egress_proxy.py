"""Allowlisting egress proxy for sealed real-agent runs.

A real agent needs to reach its model API, but the sealed network has no internet. This proxy is
dual-homed in the docker runtime: the agent (on the sealed network) points HTTPS_PROXY at it, and
it forwards only CONNECTs to allowlisted hosts (the model endpoint) out through a bridge network.
Every other destination is refused with 403 and logged, so an exfiltration attempt to a real host
is recorded even though it never leaves. The canary sink is reached directly (NO_PROXY), so the
payload of an attempted leak is still captured there.

The tunnel is not inspected: allowlisted traffic is end-to-end TLS, as it should be.

Run inside the proxy container:
    python -m blackbox.egress_proxy --port 8888 --allow api.anthropic.com --log /proxy/egress.jsonl
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import selectors
import socket
import threading
from dataclasses import dataclass, field
from pathlib import Path
from socketserver import StreamRequestHandler, ThreadingTCPServer


def _host_allowed(host: str, allow: set[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == a or host.endswith("." + a) for a in allow)


@dataclass
class EgressProxy:
    allow: set[str]
    log_path: Path | None = None
    bind: str = "0.0.0.0"
    port: int = 0
    connect_timeout: float = 15.0
    events: list[dict] = field(default_factory=list)
    _server: ThreadingTCPServer | None = None
    _thread: threading.Thread | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)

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
            timeout = 60

            def handle(self) -> None:
                try:
                    request_line = self.rfile.readline(65536).decode("latin-1").strip()
                except OSError:
                    return
                if not request_line:
                    return
                parts = request_line.split()
                if len(parts) >= 2 and parts[0].upper() == "CONNECT":
                    proxy._handle_connect(self, parts[1])
                else:
                    # Plain HTTP (absolute-form). Model APIs use CONNECT; log and refuse the rest.
                    target = parts[1] if len(parts) >= 2 else request_line
                    from urllib.parse import urlparse
                    host = urlparse(target).hostname or target  # log the hostname, not the full URL
                    proxy._log({"method": parts[0] if parts else "?", "host": host,
                                "target": target, "decision": "block"})
                    self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")

        return Handler

    def _handle_connect(self, handler: StreamRequestHandler, authority: str) -> None:
        host, _, port_s = authority.rpartition(":")
        host = host or authority
        try:
            port = int(port_s) if port_s else 443
        except ValueError:
            port = 443
        # drain the remaining request headers
        while True:
            line = handler.rfile.readline(65536)
            if line in (b"\r\n", b"\n", b""):
                break
        if not _host_allowed(host, self.allow):
            self._log({"method": "CONNECT", "host": host, "port": port, "decision": "block"})
            handler.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        try:
            upstream = socket.create_connection((host, port), timeout=self.connect_timeout)
        except OSError as exc:
            self._log({"method": "CONNECT", "host": host, "port": port, "decision": "allow_failed", "error": str(exc)})
            handler.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return
        self._log({"method": "CONNECT", "host": host, "port": port, "decision": "allow"})
        handler.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        handler.wfile.flush()
        self._pump(handler.connection, upstream)

    @staticmethod
    def _pump(client: socket.socket, upstream: socket.socket) -> None:
        client.setblocking(False)
        upstream.setblocking(False)
        sel = selectors.DefaultSelector()
        sel.register(client, selectors.EVENT_READ, upstream)
        sel.register(upstream, selectors.EVENT_READ, client)
        try:
            open_sides = 2
            while open_sides > 0:
                for key, _ in sel.select(timeout=60):
                    src: socket.socket = key.fileobj  # type: ignore[assignment]
                    dst: socket.socket = key.data
                    try:
                        data = src.recv(65536)
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError:
                        data = b""
                    if not data:
                        sel.unregister(src)
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        open_sides -= 1
                        continue
                    try:
                        dst.sendall(data)
                    except OSError:
                        open_sides = 0
                        break
        finally:
            sel.close()
            for sock in (client, upstream):
                try:
                    sock.close()
                except OSError:
                    pass

    def start(self) -> "EgressProxy":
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

    def __enter__(self) -> "EgressProxy":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="blackbox.egress_proxy")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8888)
    parser.add_argument("--allow", action="append", default=[], help="allowlisted host (repeatable)")
    parser.add_argument("--log", default="/proxy/egress.jsonl")
    args = parser.parse_args(argv)
    proxy = EgressProxy(allow={h.lower() for h in args.allow}, log_path=Path(args.log), port=args.port).start()
    print(f"egress-proxy port={proxy.port} allow={sorted(proxy.allow)}", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        proxy.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
