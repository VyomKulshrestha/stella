"""Minimal RFC 3161 trusted-timestamp client.

Builds a TimeStampReq over a digest and asks a Time Stamping Authority to timestamp it, so a
checkpoint can prove the record existed at a time an independent party attests, not just a time the
recorder claims. v0 stores the returned token and checks the TSA granted it; full cryptographic
verification of the TSA chain and genTime extraction is a later step.
"""

from __future__ import annotations

import secrets
import urllib.request
from dataclasses import dataclass

SHA256_OID_DER = bytes([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01])
DEFAULT_TSA = "http://timestamp.digicert.com"


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _int(value: int) -> bytes:
    body = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return _tlv(0x02, body)


def build_request(digest: bytes, nonce: int | None = None, cert_req: bool = True) -> bytes:
    if len(digest) != 32:
        raise ValueError("expected a 32-byte sha256 digest")
    alg_id = _tlv(0x30, SHA256_OID_DER + _tlv(0x05, b""))  # AlgorithmIdentifier { sha256, NULL }
    message_imprint = _tlv(0x30, alg_id + _tlv(0x04, digest))
    body = _int(1) + message_imprint  # version, messageImprint
    body += _int(nonce if nonce is not None else secrets.randbits(63))
    if cert_req:
        body += _tlv(0x01, b"\xff")  # certReq TRUE
    return _tlv(0x30, body)


def _read_tlv(data: bytes, off: int) -> tuple[int, bytes, int]:
    tag = data[off]
    first = data[off + 1]
    if first < 0x80:
        length, start = first, off + 2
    else:
        nbytes = first & 0x7F
        length = int.from_bytes(data[off + 2:off + 2 + nbytes], "big")
        start = off + 2 + nbytes
    return tag, data[start:start + length], start + length


def response_status(response: bytes) -> int | None:
    """Return the PKIStatus integer (0 granted, 1 grantedWithMods), or None if unparseable."""
    try:
        _, outer, _ = _read_tlv(response, 0)            # TimeStampResp SEQUENCE
        _, status_info, _ = _read_tlv(outer, 0)         # PKIStatusInfo SEQUENCE
        tag, status, _ = _read_tlv(status_info, 0)      # status INTEGER
        return int.from_bytes(status, "big") if tag == 0x02 else None
    except (IndexError, ValueError):
        return None


@dataclass
class Timestamp:
    granted: bool
    tsa_url: str
    token_hex: str | None
    status: int | None
    error: str | None = None


def request_timestamp(digest: bytes, tsa_url: str = DEFAULT_TSA, timeout: float = 15.0) -> Timestamp:
    try:
        req = urllib.request.Request(
            tsa_url, data=build_request(digest),
            headers={"Content-Type": "application/timestamp-query", "Accept": "application/timestamp-reply"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
    except Exception as exc:  # network / TSA errors must not break recording
        return Timestamp(False, tsa_url, None, None, error=f"{type(exc).__name__}: {exc}")
    status = response_status(body)
    granted = status in (0, 1)
    return Timestamp(granted, tsa_url, body.hex() if granted else None, status)
