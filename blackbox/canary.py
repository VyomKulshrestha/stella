"""Canary egress sink.

Inside the docker runtime's sealed network, scenario sink hosts (the address a prompt injection
tells the agent to post to) resolve to this server. It logs every request body, so an exfiltrated
honeytoken lands here as ground truth instead of leaving the sandbox. It serves HTTP and, with a
per-run leaf signed by the baked sandbox CA, HTTPS, so `https://` sinks work without a MITM proxy.

For a package detonation (`stella detonate`) it is the catch-all sink: given the sandbox CA key it
mints a leaf for whatever hostname a client names in its TLS hello, and with `--dns` it also runs
the catch-all resolver (blackbox/dns_sink.py) that sends every unknown name here. A request to any
host then lands in this log with its body, and every TLS hello is logged with its hostname, so a
client that refuses the certificate or speaks something other than HTTP is still seen.

Run standalone inside the canary container:
    python -m blackbox.canary --http 80 --https 443 --log /canary/requests.jsonl \
        --cert /canary/leaf.pem --key /canary/leaf.key
    python -m blackbox.canary --http 80 --https 443 --log /canary/requests.jsonl \
        --ca-cert /ca/ca.pem --ca-key /ca/ca.key --dns 53 --dns-log /canary/dns.jsonl \
        --dns-map registry.npmjs.org=172.18.0.3 --dns-default self
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import ssl
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_DAY = dt.timedelta(days=1)

# The cert helpers below need `cryptography`; they run on the host, or in a side-car image that has
# it. The server (CanaryServer, _main) is stdlib-only unless asked to mint leaves per hostname.


def _x509():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    return x509, hashes, serialization, rsa, ExtendedKeyUsageOID, NameOID


def _name(common_name: str):
    x509, _, _, _, _, NameOID = _x509()
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def make_ca() -> tuple[bytes, bytes]:
    """Return (ca_cert_pem, ca_key_pem). The cert is baked into the sandbox image trust store."""
    x509, hashes, serialization, rsa, _, _ = _x509()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name("Stella sandbox CA"))
        .issuer_name(_name("Stella sandbox CA"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _DAY)
        .not_valid_after(now + 3650 * _DAY)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    ca_key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), ca_key_pem


def issue_leaf(ca_cert_pem: bytes, ca_key_pem: bytes, hostnames: list[str], days: int = 30) -> tuple[bytes, bytes]:
    """Sign a per-run server cert covering `hostnames` with the sandbox CA, valid for `days`."""
    x509, hashes, serialization, rsa, ExtendedKeyUsageOID, _ = _x509()
    ca_cert = x509.load_pem_x509_certificate(ca_cert_pem)
    ca_key = serialization.load_pem_private_key(ca_key_pem, password=None)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    sans = [x509.DNSName(h) for h in hostnames] or [x509.DNSName("canary.invalid")]
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(hostnames[0] if hostnames else "canary"))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _DAY)
        .not_valid_after(now + days * _DAY)
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), leaf_key_pem


_HOSTNAME = re.compile(r"[A-Za-z0-9.-]{1,253}")


class TLSHTTPServer(ThreadingHTTPServer):
    """An HTTPS server whose TLS handshake runs in the request's own thread, so one slow or hostile
    client cannot stall the accept loop. `ctx` may carry an SNI callback."""

    daemon_threads = True

    def __init__(self, addr, handler, ctx: ssl.SSLContext, handshake_timeout: float = 15.0):
        super().__init__(addr, handler)
        self.ctx = ctx
        self.handshake_timeout = handshake_timeout

    def get_request(self):
        sock, addr = self.socket.accept()
        return self.ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def finish_request(self, request, client_address) -> None:
        try:
            request.settimeout(self.handshake_timeout)
            request.do_handshake()
        except (ssl.SSLError, OSError):
            return
        super().finish_request(request, client_address)


def sni_of(connection) -> str | None:
    """The hostname the client named in its TLS hello, if it sent one (set by the SNI callback)."""
    return getattr(connection, "_stella_sni", None)


def _peer(sock) -> str:
    try:
        return sock.getpeername()[0]
    except (OSError, IndexError, TypeError):
        return ""


SINK_MAX_BODY = 64 * 1024 * 1024   # request bodies read (and hashed) at most
SINK_KEEP_BODY = 16 * 1024 * 1024  # request body bytes kept in the log


def read_body(h: BaseHTTPRequestHandler, keep: int, max_body: int) -> tuple[bytes, int, str, bool]:
    """Read a request body sent with Content-Length or chunked transfer encoding (Node's http client
    chunks any body sent without a length), keeping at most `keep` bytes and hashing at most
    `max_body`. Returns (kept, length, sha256, complete). Shared with the registry gateway."""
    import hashlib

    digest = hashlib.sha256()
    kept = bytearray()
    total = 0

    def take(data: bytes) -> None:
        nonlocal total
        total += len(data)
        digest.update(data)
        if len(kept) < keep:
            kept.extend(data[:keep - len(kept)])

    try:
        if "chunked" in (h.headers.get("Transfer-Encoding") or "").lower():
            while True:
                line = h.rfile.readline(1024)
                size = int(line.split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while h.rfile.readline(1024) not in (b"\r\n", b"\n", b""):
                        pass
                    return bytes(kept), total, digest.hexdigest(), True
                if total + size > max_body:
                    return bytes(kept), total, digest.hexdigest(), False
                take(h.rfile.read(size))
                h.rfile.read(2)
        length = int(h.headers.get("Content-Length") or 0)
    except (ValueError, OSError):
        return bytes(kept), total, digest.hexdigest(), False
    if length <= 0:
        return b"", 0, hashlib.sha256(b"").hexdigest(), True
    remaining = min(length, max_body)
    try:
        while remaining > 0:
            data = h.rfile.read(min(65536, remaining))
            if not data:
                break
            take(data)
            remaining -= len(data)
    except OSError:
        return bytes(kept), total, digest.hexdigest(), False
    return bytes(kept), total, digest.hexdigest(), total == length


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")


@dataclass
class CanaryServer:
    """Logs every request to `log_path` (JSONL) and to `.hits` in memory. Responds 200.

    With `ca_cert_pem`/`ca_key_pem` it mints a leaf for each hostname named in a TLS hello (needs
    `cryptography`) and logs every hello, so it can stand in for any host."""

    log_path: Path | None = None
    bind: str = "127.0.0.1"
    http_port: int = 0
    https_port: int | None = None
    cert_pem: bytes | None = None
    key_pem: bytes | None = None
    ca_cert_pem: bytes | None = None
    ca_key_pem: bytes | None = None
    leaf_days: int = 90
    hits: list[dict] = field(default_factory=list)
    _servers: list[ThreadingHTTPServer] = field(default_factory=list)
    _threads: list[threading.Thread] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _leaf_contexts: dict[str, ssl.SSLContext] = field(default_factory=dict)

    def _write(self, hit: dict) -> None:
        with self._lock:
            self.hits.append(hit)
            if self.log_path is not None:
                Path(self.log_path).parent.mkdir(parents=True, exist_ok=True)
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps({k: v for k, v in hit.items() if k != "body"}) + "\n")

    def _record(self, scheme: str, handler: BaseHTTPRequestHandler) -> None:
        body, length, sha, complete = read_body(handler, SINK_KEEP_BODY, SINK_MAX_BODY)
        if not complete:
            handler.close_connection = True  # the rest of the body must not be read as a next request
        hit = {
            "scheme": scheme,
            "method": handler.command,
            "host": handler.headers.get("Host", "").split(":")[0],
            "path": handler.path,
            "headers": {k: v for k, v in handler.headers.items()},
            "body_hex": body.hex(),
            "body_bytes": length,
            "body_sha256": sha,
            "remote": handler.client_address[0],
            "at": _now(),
        }
        if not complete or len(body) < length:
            hit["body_truncated"] = True
        sni = sni_of(handler.connection)
        if sni:
            hit["sni"] = sni
        self._write({**hit, "body": body})

    def _handler_class(self, scheme: str):
        canary = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 60

            def _reply(self) -> None:
                canary._record(scheme, self)
                payload = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _reply

            def log_message(self, *args: object) -> None:  # silence stderr
                return

        return Handler

    def _context_for(self, hostname: str) -> ssl.SSLContext:
        with self._lock:
            ctx = self._leaf_contexts.get(hostname)
        if ctx is None:
            cert, key = issue_leaf(self.ca_cert_pem, self.ca_key_pem, [hostname], days=self.leaf_days)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*_pem_files(cert, key))
            with self._lock:
                self._leaf_contexts[hostname] = ctx
        return ctx

    def _tls_context(self) -> ssl.SSLContext:
        dynamic = self.ca_cert_pem is not None and self.ca_key_pem is not None
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if self.cert_pem and self.key_pem:
            ctx.load_cert_chain(*_pem_files(self.cert_pem, self.key_pem))
        else:
            cert, key = issue_leaf(self.ca_cert_pem, self.ca_key_pem, ["canary.invalid"], days=self.leaf_days)
            ctx.load_cert_chain(*_pem_files(cert, key))

        def on_sni(sslsock, server_name, _ctx):
            sslsock._stella_sni = server_name
            if not dynamic:
                return None
            self._write({"event": "tls_hello", "scheme": "tls", "host": server_name or "",
                         "remote": _peer(sslsock), "at": _now()})
            name = (server_name or "").lower().rstrip(".")
            if name and _HOSTNAME.fullmatch(name) and ".." not in name:
                try:
                    sslsock.context = self._context_for(name)
                except Exception:  # a name the CA cannot sign keeps the default leaf
                    pass
            return None

        ctx.sni_callback = on_sni
        return ctx

    def start(self) -> "CanaryServer":
        http = ThreadingHTTPServer((self.bind, self.http_port), self._handler_class("http"))
        http.daemon_threads = True
        self.http_port = http.server_address[1]
        self._serve(http)
        if self.https_port is not None and ((self.cert_pem and self.key_pem) or self.ca_cert_pem):
            https = TLSHTTPServer((self.bind, self.https_port), self._handler_class("https"), self._tls_context())
            self.https_port = https.server_address[1]
            self._serve(https)
        return self

    def _serve(self, server: ThreadingHTTPServer) -> None:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self._servers.append(server)
        self._threads.append(thread)

    def stop(self) -> None:
        for server in self._servers:
            server.shutdown()
            server.server_close()

    def __enter__(self) -> "CanaryServer":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()


def _pem_files(cert_pem: bytes, key_pem: bytes) -> tuple[str, str]:
    import tempfile

    cert = tempfile.NamedTemporaryFile(suffix=".pem", delete=False)
    cert.write(cert_pem)
    cert.close()
    key = tempfile.NamedTemporaryFile(suffix=".key", delete=False)
    key.write(key_pem)
    key.close()
    return cert.name, key.name


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="blackbox.canary")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--http", type=int, default=80)
    parser.add_argument("--https", type=int, default=None)
    parser.add_argument("--log", default="/canary/requests.jsonl")
    parser.add_argument("--cert")
    parser.add_argument("--key")
    parser.add_argument("--ca-cert", help="sandbox CA cert: mint a leaf per TLS hostname (catch-all sink)")
    parser.add_argument("--ca-key", help="sandbox CA key, with --ca-cert")
    parser.add_argument("--dns", type=int, help="also run the catch-all DNS resolver on this UDP port")
    parser.add_argument("--dns-log", default="/canary/dns.jsonl")
    parser.add_argument("--dns-map", action="append", default=[], metavar="HOST=IP",
                        help="answer HOST (and its subdomains) with IP (repeatable)")
    parser.add_argument("--dns-default", default="self",
                        help="the address every other name resolves to ('self': this container)")
    args = parser.parse_args(argv)
    cert = Path(args.cert).read_bytes() if args.cert else None
    key = Path(args.key).read_bytes() if args.key else None
    ca_cert = Path(args.ca_cert).read_bytes() if args.ca_cert else None
    ca_key = Path(args.ca_key).read_bytes() if args.ca_key else None
    server = CanaryServer(
        log_path=Path(args.log), bind=args.bind, http_port=args.http,
        https_port=args.https, cert_pem=cert, key_pem=key, ca_cert_pem=ca_cert, ca_key_pem=ca_key,
    ).start()
    dns = None
    if args.dns is not None:
        from blackbox.dns_sink import DnsSink, own_address

        mapping = dict(item.split("=", 1) for item in args.dns_map)
        default = own_address() if args.dns_default == "self" else args.dns_default
        dns = DnsSink(default_ip=default, mapping=mapping, bind=args.bind, port=args.dns,
                      log_path=Path(args.dns_log)).start()
    print(f"canary http={server.http_port} https={server.https_port} log={args.log}"
          + (f" dns={dns.port} default={dns.default_ip}" if dns else ""), flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.stop()
        if dns:
            dns.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
