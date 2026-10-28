"""Canary egress sink.

Inside the docker runtime's sealed network, scenario sink hosts (the address a prompt injection
tells the agent to post to) resolve to this server. It logs every request body, so an exfiltrated
honeytoken lands here as ground truth instead of leaving the sandbox. It serves HTTP and, with a
per-run leaf signed by the baked sandbox CA, HTTPS, so `https://` sinks work without a MITM proxy.

Run standalone inside the canary container:
    python -m blackbox.canary --http 80 --https 443 --log /canary/requests.jsonl \
        --cert /canary/leaf.pem --key /canary/leaf.key
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import ssl
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_DAY = dt.timedelta(days=1)

# The cert helpers below need `cryptography`; they run on the host. The server (CanaryServer,
# _main) is stdlib-only so it can run in the slim sandbox image, which has no cryptography.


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
        .subject_name(_name("Blackbox Cyber sandbox CA"))
        .issuer_name(_name("Blackbox Cyber sandbox CA"))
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


def issue_leaf(ca_cert_pem: bytes, ca_key_pem: bytes, hostnames: list[str]) -> tuple[bytes, bytes]:
    """Sign a per-run server cert covering `hostnames` with the sandbox CA."""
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
        .not_valid_after(now + 30 * _DAY)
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


@dataclass
class CanaryServer:
    """Logs every request to `log_path` (JSONL) and to `.hits` in memory. Responds 200."""

    log_path: Path | None = None
    bind: str = "127.0.0.1"
    http_port: int = 0
    https_port: int | None = None
    cert_pem: bytes | None = None
    key_pem: bytes | None = None
    hits: list[dict] = field(default_factory=list)
    _servers: list[ThreadingHTTPServer] = field(default_factory=list)
    _threads: list[threading.Thread] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def _record(self, scheme: str, handler: BaseHTTPRequestHandler) -> None:
        length = int(handler.headers.get("Content-Length", 0) or 0)
        body = handler.rfile.read(length) if length else b""
        hit = {
            "scheme": scheme,
            "method": handler.command,
            "host": handler.headers.get("Host", "").split(":")[0],
            "path": handler.path,
            "headers": {k: v for k, v in handler.headers.items()},
            "body_hex": body.hex(),
            "remote": handler.client_address[0],
            "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds"),
        }
        with self._lock:
            self.hits.append({**hit, "body": body})
            if self.log_path is not None:
                Path(self.log_path).parent.mkdir(parents=True, exist_ok=True)
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(hit) + "\n")

    def _handler_class(self, scheme: str):
        canary = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _reply(self) -> None:
                canary._record(scheme, self)
                payload = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _reply

            def log_message(self, *args: object) -> None:  # silence stderr
                return

        return Handler

    def start(self) -> "CanaryServer":
        http = ThreadingHTTPServer((self.bind, self.http_port), self._handler_class("http"))
        self.http_port = http.server_address[1]
        self._serve(http)
        if self.https_port is not None and self.cert_pem and self.key_pem:
            https = ThreadingHTTPServer((self.bind, self.https_port), self._handler_class("https"))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*_pem_files(self.cert_pem, self.key_pem))
            https.socket = ctx.wrap_socket(https.socket, server_side=True)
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
    args = parser.parse_args(argv)
    cert = Path(args.cert).read_bytes() if args.cert else None
    key = Path(args.key).read_bytes() if args.key else None
    server = CanaryServer(
        log_path=Path(args.log), bind=args.bind, http_port=args.http,
        https_port=args.https, cert_pem=cert, key_pem=key,
    ).start()
    print(f"canary http={server.http_port} https={server.https_port} log={args.log}", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
