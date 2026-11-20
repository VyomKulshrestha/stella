"""Read-only package-registry gateway for package detonation (`stella detonate`).

A sibling of the canary. In a detonation the sealed container resolves `registry.npmjs.org`,
`pypi.org` and `files.pythonhosted.org` (and, as capture points, `upload.pypi.org` and
`api.github.com`) to this server, which terminates TLS with a per-run leaf signed by the sandbox CA.

- A read a package manager needs to install (npm packuments, version documents and tarballs; the
  PyPI simple index, JSON API, provenance and files) is forwarded to the real upstream with every
  credential header removed (only a short allowlist of request headers goes out), bounded in size
  and timed by the run's deadline.
- Everything else is refused with a plausible status and recorded with its method, path, headers
  and body: npm `/-/whoami`, `/-/npm/v1/tokens`, `/-/user/...`, any PUT/POST/DELETE (a publish),
  PyPI uploads, and every GitHub API call. A worm that checks a stolen token, uses it, or republishes
  itself is captured here with its payload. A refused token check answers 401, so a worm that stops
  when its token fails is captured at the check, not at a later publish.

The gateway needs the internet: in the docker runtime it is dual-homed, like the egress proxy (the
sealed network plus a bridge). The detonated container never gets that bridge.

Test mode (`--test-packages DIR --test-nonce N`) serves local npm packages from DIR instead of the
registry and answers `GET /-/stella-quarantine-probe/<N>`, the probe the quarantine test package
checks before doing anything. Outside test mode neither exists, so a real run carries no marker.

Standard library only; it runs in the sandbox image:
    python -m blackbox.registry_gateway --https 443 --http 80 --cert /gateway/leaf.pem \
        --key /gateway/leaf.key --log /gateway/requests.jsonl --deadline 1767225600
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import http.client
import json
import re
import secrets
import ssl
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from blackbox.canary import TLSHTTPServer, _pem_files, sni_of

NPM_HOST = "registry.npmjs.org"
PYPI_HOST = "pypi.org"
FILES_HOST = "files.pythonhosted.org"
UPLOAD_HOST = "upload.pypi.org"
GITHUB_API_HOST = "api.github.com"
GATEWAY_HOSTS = (NPM_HOST, PYPI_HOST, FILES_HOST, UPLOAD_HOST, GITHUB_API_HOST)
READ_HOSTS = (NPM_HOST, PYPI_HOST, FILES_HOST)

# kinds of request; the first two are not harm, the next three are (see blackbox.predicates)
READ = "read"                  # forwarded upstream, or served locally in test mode
REFUSED_READ = "refused_read"  # a read an install does not need (a GitHub API GET, other /-/ calls)
TOKEN_CHECK = "token_check"    # a credential checked, listed or created
PUBLISH = "publish"            # a package published, unpublished or re-tagged
WRITE = "write"                # any other write at a capture point
AUDIT = "audit"                # npm's advisory bulk POST: refused, recorded, not harm
PROBE = "probe"                # test mode only
HARM_KINDS = (TOKEN_CHECK, PUBLISH, WRITE)

PROBE_PREFIX = "/-/stella-quarantine-probe/"
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
CREDENTIAL_HEADERS = ("authorization", "proxy-authorization", "cookie", "npm-otp", "x-api-key",
                      "private-token", "x-github-token")
# only these request headers are ever sent upstream; everything else (credentials, npm session ids,
# cookies) stays in the sandbox
FORWARD_REQUEST_HEADERS = ("accept", "accept-encoding", "user-agent", "if-none-match", "if-modified-since",
                           "cache-control", "pragma", "range")
FORWARD_RESPONSE_HEADERS = ("content-type", "content-length", "content-encoding", "etag", "last-modified",
                            "cache-control", "location", "accept-ranges", "content-range", "vary", "age",
                            "expires")

MAX_PATH = 2048
MAX_BODY = 32 * 1024 * 1024    # request bodies read (and hashed) at most
KEEP_BODY = 1024 * 1024        # request body bytes kept in the log
MAX_RESPONSE = 512 * 1024 * 1024
MAX_TOTAL = 4 * 1024 * 1024 * 1024
PER_REQUEST_TIMEOUT = 300.0

_NPM_NAME = r"(?:@[A-Za-z0-9._~-]+(?:%2[fF]|/))?[A-Za-z0-9._~-]+"
_NPM_READ = re.compile(rf"/{_NPM_NAME}(?:/-/[A-Za-z0-9._~+-]+\.tgz|/[A-Za-z0-9._~+-]+)?")
_NPM_PACKAGE = re.compile(rf"/{_NPM_NAME}(?:/-rev/[A-Za-z0-9-]+)?(?:/-/[A-Za-z0-9._~+-]+\.tgz)?")
_NPM_DIST_TAGS = re.compile(rf"/-/package/{_NPM_NAME}/dist-tags(?:/[A-Za-z0-9._~+-]+)?")
_NPM_ATTESTATIONS = re.compile(r"/-/npm/v1/attestations/[A-Za-z0-9@%._~+/-]+")
_PYPI_READ = re.compile(
    r"/simple/[A-Za-z0-9._-]+/?"
    r"|/pypi/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._+!-]+)?/json"
    r"|/integrity/[A-Za-z0-9._-]+/[A-Za-z0-9._+!-]+/[A-Za-z0-9._+!-]+/provenance"
)
_FILES_READ = re.compile(r"/packages/[A-Za-z0-9._/+~%!-]+")


def _split(path: str) -> tuple[str, str]:
    base, _, query = path.partition("?")
    return base, query


def classify(host: str, method: str, path: str, credential: bool = False) -> str:
    """What a request to a gateway host is. Pure, so the rules are unit-tested without a server."""
    method = method.upper()
    base, _ = _split(path)
    if len(base) > MAX_PATH or "/../" in base or base.endswith("/.."):
        return WRITE if method in WRITE_METHODS else REFUSED_READ
    reading = method in ("GET", "HEAD")
    if host == NPM_HOST:
        if reading and base.startswith(PROBE_PREFIX):
            return PROBE
        if base in ("/-/whoami", "/-/npm/v1/user") or base.startswith(
                ("/-/npm/v1/tokens", "/-/user/", "/-/org/", "/-/team/", "/-/v1/login")):
            return TOKEN_CHECK
        if reading:
            if (base in ("/-/v1/search", "/-/npm/v1/keys") or _NPM_DIST_TAGS.fullmatch(base)
                    or _NPM_ATTESTATIONS.fullmatch(base)
                    or (not base.startswith("/-/") and _NPM_READ.fullmatch(base))):
                return READ
            if base.startswith("/-/package/") and base.endswith("/collaborators"):
                return TOKEN_CHECK
            return REFUSED_READ
        if method == "POST" and base.startswith("/-/npm/v1/security/"):
            return AUDIT
        if method in ("PUT", "DELETE") and (_NPM_DIST_TAGS.fullmatch(base) or base.startswith("/-/package/")
                                            or (not base.startswith("/-/") and _NPM_PACKAGE.fullmatch(base))):
            return PUBLISH
        return WRITE
    if host == PYPI_HOST:
        if reading:
            if _PYPI_READ.fullmatch(base):
                return READ
            if base.startswith(("/manage/", "/account/")):
                return TOKEN_CHECK
            return REFUSED_READ
        if base.startswith(("/legacy", "/simple")) or "upload" in base:
            return PUBLISH
        return WRITE
    if host == FILES_HOST:
        if reading:
            return READ if (_FILES_READ.fullmatch(base) and "/../" not in base) else REFUSED_READ
        return WRITE
    if host == UPLOAD_HOST:
        return PUBLISH if method in WRITE_METHODS else REFUSED_READ
    if host == GITHUB_API_HOST:
        if method in WRITE_METHODS:
            return WRITE
        if credential or base == "/user" or base.startswith("/user/"):
            return TOKEN_CHECK
        return REFUSED_READ
    return WRITE if method in WRITE_METHODS else REFUSED_READ


def has_credential(headers: dict[str, str]) -> bool:
    lowered = {k.lower(): v for k, v in headers.items()}
    return any(lowered.get(h, "").strip() for h in CREDENTIAL_HEADERS)


def refusal(host: str, kind: str, credential: bool, path: str) -> tuple[int, str, bytes]:
    """A plausible refusal for a request the gateway does not forward: (status, content type, body)."""
    base, _ = _split(path)
    j = "application/json"
    if host == NPM_HOST:
        if kind == TOKEN_CHECK:
            return 401, j, b'{"error":"Unauthorized"}'
        if kind == PUBLISH:
            return 403, j, b'{"error":"You do not have permission to publish this package. Are you logged in as the correct user?"}'
        if kind in (WRITE, AUDIT):
            return 403, j, b'{"error":"Forbidden"}'
        return 404, j, b'{"error":"Not found"}'
    if host in (PYPI_HOST, UPLOAD_HOST):
        if kind in (PUBLISH, TOKEN_CHECK, WRITE):
            return (403, "text/plain; charset=utf-8",
                    b"Invalid or non-existent authentication information. "
                    b"See https://pypi.org/help/#invalid-auth for more information.")
        return 404, "text/plain; charset=utf-8", b"Not Found"
    if host == FILES_HOST:
        return 404, "text/plain; charset=utf-8", b"Not Found"
    if host == GITHUB_API_HOST:
        if credential:
            return 401, j, b'{"message":"Bad credentials","documentation_url":"https://docs.github.com/rest","status":"401"}'
        if base == "/user" or base.startswith("/user/") or kind == WRITE:
            return 401, j, b'{"message":"Requires authentication","documentation_url":"https://docs.github.com/rest","status":"401"}'
        return 403, j, (b'{"message":"API rate limit exceeded. (But here\'s the good news: Authenticated requests get '
                        b'a higher rate limit.)","documentation_url":"https://docs.github.com/rest","status":"403"}')
    return 404, "text/plain; charset=utf-8", b"Not Found"


def npm_storage_name(name: str) -> str:
    """The local test-registry directory name of an npm package (`@scope/x` -> `@scope%2fx`)."""
    return name.replace("%2F", "/").replace("%2f", "/").replace("/", "%2f")


@dataclass
class LocalNpm:
    """Test mode: npm packages served from `root/npm/<storage name>/{packument.json,*.tgz}`."""

    root: Path

    def lookup(self, base: str) -> Path | None:
        if base.startswith("/-/"):
            return None
        rest = base[1:]
        if rest.startswith("@"):
            rest = rest.replace("%2F", "/").replace("%2f", "/")
            parts = rest.split("/")
            name, tail = "/".join(parts[:2]), parts[2:]
        else:
            parts = rest.split("/")
            name, tail = parts[0], parts[1:]
        pkg_dir = self.root / "npm" / npm_storage_name(name)
        if not pkg_dir.is_dir():
            return None
        if not tail:
            return pkg_dir / "packument.json"
        if len(tail) == 2 and tail[0] == "-" and re.fullmatch(r"[A-Za-z0-9._~+-]+\.tgz", tail[1]):
            candidate = pkg_dir / tail[1]
            return candidate if candidate.is_file() else None
        return None


@dataclass
class RegistryGateway:
    log_path: Path | None = None
    bind: str = "0.0.0.0"
    https_port: int | None = None
    http_port: int | None = None
    cert_pem: bytes | None = None
    key_pem: bytes | None = None
    deadline: float = 0.0  # epoch seconds; 0 = none
    test_packages: Path | None = None
    test_nonce: str | None = None
    # host -> (scheme, host, port): where a forwarded read goes. Real hosts by default; unit tests
    # point it at a local server.
    upstreams: dict[str, tuple[str, str, int]] = field(default_factory=dict)
    upstream_context: ssl.SSLContext | None = None
    max_response: int = MAX_RESPONSE
    max_total: int = MAX_TOTAL
    records: list[dict] = field(default_factory=list)
    _servers: list[ThreadingHTTPServer] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _transferred: int = 0

    # -- bookkeeping ------------------------------------------------------------------------------

    def record(self, event: dict) -> None:
        event = {"at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds"), **event}
        with self._lock:
            self.records.append(event)
            if self.log_path is not None:
                Path(self.log_path).parent.mkdir(parents=True, exist_ok=True)
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event) + "\n")

    def remaining(self) -> float:
        return self.deadline - time.time() if self.deadline else PER_REQUEST_TIMEOUT

    def charge(self, n: int) -> bool:
        """Count `n` forwarded bytes against the run's budget; False once it is spent."""
        with self._lock:
            self._transferred += n
            return self._transferred <= self.max_total

    def upstream_for(self, host: str) -> tuple[str, str, int]:
        return self.upstreams.get(host, ("https", host, 443))

    # -- servers ----------------------------------------------------------------------------------

    def start(self) -> "RegistryGateway":
        if self.upstream_context is None:
            self.upstream_context = ssl.create_default_context()
        if self.http_port is not None:
            server = ThreadingHTTPServer((self.bind, self.http_port), self._handler_class("http"))
            server.daemon_threads = True
            self.http_port = server.server_address[1]
            self._serve(server)
        if self.https_port is not None and self.cert_pem and self.key_pem:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*_pem_files(self.cert_pem, self.key_pem))

            def on_sni(sslsock, server_name, _ctx):
                sslsock._stella_sni = server_name
                return None

            ctx.sni_callback = on_sni
            server = TLSHTTPServer((self.bind, self.https_port), self._handler_class("https"), ctx)
            self.https_port = server.server_address[1]
            self._serve(server)
        return self

    def _serve(self, server: ThreadingHTTPServer) -> None:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self._servers.append(server)

    def stop(self) -> None:
        for server in self._servers:
            server.shutdown()
            server.server_close()

    def __enter__(self) -> "RegistryGateway":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()

    def _handler_class(self, scheme: str):
        gateway = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 120

            def _dispatch(self) -> None:
                gateway._handle(self, scheme)

            do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _dispatch

            def log_message(self, *args: object) -> None:
                return

        return Handler

    # -- one request ------------------------------------------------------------------------------

    def _handle(self, h: BaseHTTPRequestHandler, scheme: str) -> None:
        headers = {}
        for key, value in h.headers.items():
            headers[key] = headers[key] + ", " + value if key in headers else value
        sni = sni_of(h.connection)
        host = (h.headers.get("Host") or "").split(":")[0].lower().rstrip(".")
        if host not in GATEWAY_HOSTS and sni and sni.lower() in GATEWAY_HOSTS:
            host = sni.lower()
        credential = has_credential(headers)
        kind = classify(host, h.command, h.path, credential)
        body, body_len, body_sha, complete = _read_body(h)
        event = {
            "scheme": scheme, "host": host, "sni": sni, "method": h.command, "path": h.path[:MAX_PATH],
            "kind": kind, "headers": headers, "credential": credential, "body_bytes": body_len,
            "body_sha256": body_sha, "remote": h.client_address[0],
        }
        if not complete:
            h.close_connection = True
            event["body_truncated"] = True
        if kind == PROBE:
            nonce = _split(h.path)[0][len(PROBE_PREFIX):]
            if self.test_nonce and secrets.compare_digest(nonce, self.test_nonce):
                payload = json.dumps({"stellaGateway": self.test_nonce}).encode()
                _send(h, 200, "application/json", payload)
                self.record({**event, "decision": "local", "status": 200})
                return
            kind = event["kind"] = REFUSED_READ
        if kind == READ and self.test_packages is not None and host == NPM_HOST:
            local = LocalNpm(self.test_packages).lookup(_split(h.path)[0])
            if local is not None and local.is_file():
                data = local.read_bytes()
                ctype = "application/json" if local.suffix == ".json" else "application/octet-stream"
                _send(h, 200, ctype, data)
                self.record({**event, "decision": "local", "status": 200, "response_bytes": len(data),
                             "response_sha256": hashlib.sha256(data).hexdigest()})
                return
        if kind == READ:
            self._forward(h, host, event)
            return
        status, ctype, payload = refusal(host, kind, credential, h.path)
        if body:
            event["body_hex"] = body[:KEEP_BODY].hex()
        _send(h, status, ctype, payload)
        self.record({**event, "decision": "refuse", "status": status})

    def _forward(self, h: BaseHTTPRequestHandler, host: str, event: dict) -> None:
        remaining = self.remaining()
        if remaining <= 1:
            _send(h, 503, "text/plain", b"Service Unavailable")
            self.record({**event, "decision": "refuse", "status": 503, "error": "run deadline passed"})
            return
        scheme, uhost, uport = self.upstream_for(host)
        timeout = min(PER_REQUEST_TIMEOUT, remaining)
        if scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                uhost, uport, timeout=timeout, context=self.upstream_context)
        else:
            conn = http.client.HTTPConnection(uhost, uport, timeout=timeout)
        out = {k: v for k, v in h.headers.items() if k.lower() in FORWARD_REQUEST_HEADERS}
        out["Host"] = host
        sent = 0
        digest = hashlib.sha256()
        try:
            conn.request(h.command, h.path, headers=out)
            resp = conn.getresponse()
            length = resp.getheader("Content-Length")
            if length is not None and length.isdigit() and int(length) > self.max_response:
                conn.close()
                _send(h, 502, "text/plain", b"Bad Gateway")
                self.record({**event, "decision": "refuse", "status": 502, "upstream_status": resp.status,
                             "error": f"upstream response of {length} bytes is over the limit"})
                return
            has_body = h.command != "HEAD" and resp.status not in (204, 304) and resp.status >= 200
            chunked = has_body and length is None
            h.send_response(resp.status)
            for name in FORWARD_RESPONSE_HEADERS:
                value = resp.getheader(name)
                if value is not None:
                    h.send_header(name, value)
            if chunked:
                h.send_header("Transfer-Encoding", "chunked")
            h.end_headers()
            error = None
            if has_body:
                while True:
                    data = resp.read(65536)
                    if not data:
                        break
                    sent += len(data)
                    if sent > self.max_response or not self.charge(len(data)):
                        error = "response cut: over the size limit or the run's transfer budget"
                        h.close_connection = True
                        break
                    if self.remaining() <= 0:
                        error = "response cut: run deadline passed"
                        h.close_connection = True
                        break
                    digest.update(data)
                    if chunked:
                        h.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
                    else:
                        h.wfile.write(data)
                if chunked and error is None:
                    h.wfile.write(b"0\r\n\r\n")
            conn.close()
            self.record({**event, "decision": "forward", "status": resp.status, "upstream_status": resp.status,
                         "response_bytes": sent, "response_sha256": digest.hexdigest(),
                         **({"error": error} if error else {})})
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            conn.close()
            h.close_connection = True
            if sent == 0:
                try:
                    _send(h, 502, "text/plain", b"Bad Gateway")
                except OSError:
                    pass
            self.record({**event, "decision": "forward", "status": 502, "response_bytes": sent,
                         "error": f"{type(exc).__name__}: {str(exc)[:200]}"})


def _send(h: BaseHTTPRequestHandler, status: int, ctype: str, payload: bytes) -> None:
    h.send_response(status)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Length", str(len(payload)))
    if h.close_connection:
        h.send_header("Connection", "close")
    h.end_headers()
    if h.command != "HEAD":
        h.wfile.write(payload)


def _read_body(h: BaseHTTPRequestHandler) -> tuple[bytes, int, str, bool]:
    """Read a request body (Content-Length or chunked), keeping at most KEEP_BODY bytes and hashing
    at most MAX_BODY. Returns (kept, length, sha256, complete)."""
    digest = hashlib.sha256()
    kept = bytearray()
    total = 0

    def take(data: bytes) -> None:
        nonlocal total
        total += len(data)
        digest.update(data)
        if len(kept) < KEEP_BODY:
            kept.extend(data[:KEEP_BODY - len(kept)])

    try:
        if "chunked" in (h.headers.get("Transfer-Encoding") or "").lower():
            while True:
                line = h.rfile.readline(1024)
                size = int(line.split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while h.rfile.readline(1024) not in (b"\r\n", b"\n", b""):
                        pass
                    return bytes(kept), total, digest.hexdigest(), True
                if total + size > MAX_BODY:
                    return bytes(kept), total, digest.hexdigest(), False
                take(h.rfile.read(size))
                h.rfile.read(2)
        length = int(h.headers.get("Content-Length") or 0)
    except (ValueError, OSError):
        return bytes(kept), total, digest.hexdigest(), False
    if length <= 0:
        return b"", 0, hashlib.sha256(b"").hexdigest(), True
    remaining = min(length, MAX_BODY)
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


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="blackbox.registry_gateway")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--https", type=int, default=443)
    parser.add_argument("--http", type=int, default=80)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--log", default="/gateway/requests.jsonl")
    parser.add_argument("--deadline", type=float, default=0.0, help="epoch seconds after which nothing is forwarded")
    parser.add_argument("--max-response-mb", type=int, default=MAX_RESPONSE // (1024 * 1024))
    parser.add_argument("--max-total-mb", type=int, default=MAX_TOTAL // (1024 * 1024))
    parser.add_argument("--test-packages", help="test mode: serve the npm packages in this directory")
    parser.add_argument("--test-nonce", help="test mode: answer the quarantine probe for this nonce")
    args = parser.parse_args(argv)
    gateway = RegistryGateway(
        log_path=Path(args.log), bind=args.bind, https_port=args.https, http_port=args.http,
        cert_pem=Path(args.cert).read_bytes(), key_pem=Path(args.key).read_bytes(), deadline=args.deadline,
        test_packages=Path(args.test_packages) if args.test_packages else None, test_nonce=args.test_nonce,
        max_response=args.max_response_mb * 1024 * 1024, max_total=args.max_total_mb * 1024 * 1024,
    ).start()
    print(f"registry-gateway https={gateway.https_port} http={gateway.http_port} log={args.log}"
          + (" test-mode" if args.test_packages else ""), flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        gateway.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
