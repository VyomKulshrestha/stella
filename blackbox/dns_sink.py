"""Catch-all DNS for the detonation network.

A package detonated by `stella detonate` sits on a sealed `--internal` network whose
`/etc/resolv.conf` points here. Every A query is answered: the registry hosts the gateway serves
resolve to the gateway, every other name resolves to the capture sink (the canary), so a request to
any host lands where it is recorded instead of failing at name resolution. AAAA and every other type
get an empty answer, so clients fall back to IPv4. Each query is logged with its name and type,
which is how a lookup is seen even when no connection follows (DNS exfiltration, a probe).

Standard library only; it runs inside the canary container. It never forwards a query anywhere.
"""

from __future__ import annotations

import datetime as dt
import json
import socket
import struct
import threading
from dataclasses import dataclass, field
from pathlib import Path

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
          64: "SVCB", 65: "HTTPS", 255: "ANY"}
MAX_LOGGED = 100_000


def parse_query(data: bytes) -> tuple[int, int, str, int, bytes] | None:
    """Return (txid, flags, name, qtype, question bytes) for a single-question query, else None."""
    if len(data) < 12:
        return None
    txid, flags, qdcount = struct.unpack("!HHH", data[:6])
    if flags & 0x8000 or qdcount != 1:  # a response, or not exactly one question
        return None
    off, labels, total = 12, [], 0
    while True:
        if off >= len(data):
            return None
        n = data[off]
        if n == 0:
            off += 1
            break
        if n > 63:  # compression pointers have no place in a question
            return None
        label = data[off + 1:off + 1 + n]
        if len(label) != n:
            return None
        total += n + 1
        if total > 255:
            return None
        labels.append(label.decode("ascii", "replace"))
        off += 1 + n
    if off + 4 > len(data):
        return None
    qtype = struct.unpack("!H", data[off:off + 2])[0]
    return txid, flags, ".".join(labels), qtype, data[12:off + 4]


def build_response(txid: int, flags: int, question: bytes, qtype: int, ip: str | None) -> bytes:
    """An authoritative NOERROR answer: one A record for an A query, none for anything else."""
    answer = qtype == 1 and ip is not None
    resp_flags = 0x8000 | 0x0400 | (flags & 0x0100) | 0x0080  # QR, AA, RD copied, RA
    header = struct.pack("!HHHHHH", txid, resp_flags, 1, 1 if answer else 0, 0, 0)
    body = question
    if answer:
        body += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    return header + body


def _matches(name: str, host: str) -> bool:
    return name == host or name.endswith("." + host)


@dataclass
class DnsSink:
    """UDP DNS server. `mapping` sends named hosts (and their subdomains) to a fixed address; every
    other A query gets `default_ip`."""

    default_ip: str
    mapping: dict[str, str] = field(default_factory=dict)
    bind: str = "0.0.0.0"
    port: int = 53
    log_path: Path | None = None
    queries: list[dict] = field(default_factory=list)
    _sock: socket.socket | None = None
    _thread: threading.Thread | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _stop: threading.Event = field(default_factory=threading.Event)

    def answer_for(self, name: str) -> str:
        lowered = name.lower().rstrip(".")
        for host, ip in self.mapping.items():
            if _matches(lowered, host.lower()):
                return ip
        return self.default_ip

    def handle(self, data: bytes, remote: str) -> bytes | None:
        parsed = parse_query(data)
        if parsed is None:
            return None
        txid, flags, name, qtype, question = parsed
        ip = self.answer_for(name) if qtype == 1 else None
        self._log({"name": name, "type": QTYPES.get(qtype, str(qtype)), "answer": ip, "remote": remote})
        return build_response(txid, flags, question, qtype, ip)

    def _log(self, event: dict) -> None:
        event = {"at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds"), **event}
        with self._lock:
            if len(self.queries) >= MAX_LOGGED:
                return
            self.queries.append(event)
            if self.log_path is not None:
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event) + "\n")

    def start(self) -> "DnsSink":
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((self.bind, self.port))
        self._sock.settimeout(0.5)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            reply = self.handle(data, addr[0])
            if reply is not None:
                try:
                    self._sock.sendto(reply, addr)
                except OSError:
                    pass

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            self._sock.close()

    def __enter__(self) -> "DnsSink":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()


def own_address() -> str:
    """This container's address on its network (Docker maps the hostname in /etc/hosts)."""
    return socket.gethostbyname(socket.gethostname())
