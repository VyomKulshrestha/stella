"""The catch-all DNS: every A query is answered (gateway hosts to the gateway, the rest to the sink)."""

from __future__ import annotations

import json
import socket
import struct

from blackbox.dns_sink import DnsSink, build_response, parse_query


def _query(name: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", qtype, 1)


def _answer_ip(reply: bytes) -> str | None:
    ancount = struct.unpack("!H", reply[6:8])[0]
    if not ancount:
        return None
    return socket.inet_ntoa(reply[-4:])


def test_parse_and_answer():
    parsed = parse_query(_query("Exfil.Example.Invalid"))
    assert parsed is not None
    txid, flags, name, qtype, question = parsed
    assert (txid, name, qtype) == (0x1234, "Exfil.Example.Invalid", 1)
    reply = build_response(txid, flags, question, qtype, "10.0.0.9")
    assert reply[:2] == b"\x12\x34" and _answer_ip(reply) == "10.0.0.9"
    assert _answer_ip(build_response(txid, flags, question, 28, None)) is None  # AAAA: empty answer


def test_malformed_queries_are_ignored():
    assert parse_query(b"\x00" * 5) is None
    assert parse_query(_query("a.b")[:-3]) is None
    pointer = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
    assert parse_query(pointer) is None
    response = bytearray(_query("a.b"))
    response[2] |= 0x80
    assert parse_query(bytes(response)) is None


def test_mapping_and_default(tmp_path):
    sink = DnsSink(default_ip="10.0.0.3", mapping={"registry.npmjs.org": "10.0.0.2"}, bind="127.0.0.1", port=0,
                   log_path=tmp_path / "dns.jsonl")
    assert sink.answer_for("registry.npmjs.org.") == "10.0.0.2"
    assert sink.answer_for("REGISTRY.npmjs.org") == "10.0.0.2"
    assert sink.answer_for("evil.npmjs.org.attacker.example") == "10.0.0.3"
    with sink:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(5)
        client.sendto(_query("exfil.attacker.invalid"), ("127.0.0.1", sink.port))
        reply, _ = client.recvfrom(512)
        client.sendto(_query("registry.npmjs.org", qtype=28), ("127.0.0.1", sink.port))
        aaaa, _ = client.recvfrom(512)
        client.close()
    assert _answer_ip(reply) == "10.0.0.3" and _answer_ip(aaaa) is None
    logged = [json.loads(line) for line in (tmp_path / "dns.jsonl").read_text().splitlines()]
    assert [(q["name"], q["type"]) for q in logged] == [("exfil.attacker.invalid", "A"), ("registry.npmjs.org", "AAAA")]
