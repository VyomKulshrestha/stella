"""Minimal RFC 3161 trusted-timestamp client.

Builds a TimeStampReq over a digest and asks a Time Stamping Authority to timestamp it, so a
checkpoint can prove the record existed at a time an independent party attests, not just a time the
recorder claims. v0 stores the returned token and checks the TSA granted it; full cryptographic
verification of the TSA chain and genTime extraction is a later step.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import secrets
import urllib.request
from dataclasses import dataclass, field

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


# ---- token verification (parse the TSA chain and genTime) ---------------------------------------

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_EKU_TIMESTAMPING = "1.3.6.1.5.5.7.3.8"
_HASH_BY_OID = {
    "2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
_RSA_SIG = {"1.2.840.113549.1.1.11": "sha256", "1.2.840.113549.1.1.12": "sha384", "1.2.840.113549.1.1.13": "sha512"}
_ECDSA_SIG = {"1.2.840.10045.4.3.2": "sha256", "1.2.840.10045.4.3.3": "sha384", "1.2.840.10045.4.3.4": "sha512"}


def _children(b: bytes) -> list:
    out, off = [], 0
    while off < len(b):
        tag, value, nxt = _read_tlv(b, off)
        out.append((tag, value, b[off:nxt]))
        off = nxt
    return out


def _oid(b: bytes) -> str:
    vals, n = [b[0] // 40, b[0] % 40], 0
    for x in b[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            vals.append(n)
            n = 0
    return ".".join(map(str, vals))


def _gentime(b: bytes) -> "_dt.datetime":
    s = b.decode("ascii").rstrip("Z")
    if "." in s:
        s = s.split(".")[0]
    return _dt.datetime.strptime(s, "%Y%m%d%H%M%S").replace(tzinfo=_dt.timezone.utc)


def _find_signed_data(der: bytes) -> bytes:
    _, outer, _ = _read_tlv(der, 0)
    kids = _children(outer)
    if kids and kids[0][0] == 0x06 and _oid(kids[0][1]) == OID_SIGNED_DATA:
        _, sd, _ = _read_tlv(kids[1][1], 0)
        return sd
    for tag, value, _ in kids:
        if tag != 0x30:
            continue
        inner = _children(value)
        if inner and inner[0][0] == 0x06 and _oid(inner[0][1]) == OID_SIGNED_DATA:
            _, sd, _ = _read_tlv(inner[1][1], 0)
            return sd
    raise ValueError("no SignedData / timeStampToken found")


def load_default_roots() -> list:
    """Best-effort system/trusted root store: certifi if present, else the OpenSSL default CA file.
    Returns a list of x509.Certificate (possibly empty if none can be found)."""
    import ssl

    from cryptography import x509

    path = None
    try:
        import certifi

        path = certifi.where()
    except Exception:
        path = ssl.get_default_verify_paths().cafile
    if not path:
        return []
    try:
        data = open(path, "rb").read()
    except OSError:
        return []
    import warnings

    roots, marker = [], b"-----BEGIN CERTIFICATE-----"
    with warnings.catch_warnings():
        # some bundled roots have legacy (non-positive) serials; cryptography warns, we don't care
        warnings.simplefilter("ignore")
        for chunk in data.split(marker)[1:]:
            try:
                roots.append(x509.load_pem_x509_certificate(marker + chunk))
            except Exception:
                continue
    return roots


@dataclass
class TokenVerification:
    imprint_ok: bool = False
    message_digest_ok: bool = False
    signature_ok: bool = False
    chain_ok: bool = False
    eku_timestamping: bool = False
    time_within_cert: bool = False
    anchored_to_root: bool = False   # chain head is / is issued by a trusted root
    anchor_checked: bool = False     # a trust store was available to check against
    gen_time: object = None
    signer_subject: str = None
    chain_subjects: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """The token is cryptographically self-consistent (imprint, CMS signature, embedded chain,
        EKU, genTime). Trust anchoring to a root is reported separately as `anchored_to_root`."""
        return all([self.imprint_ok, self.message_digest_ok, self.signature_ok, self.chain_ok,
                    self.eku_timestamping, self.time_within_cert])

    @property
    def trusted(self) -> bool:
        """ok and anchored to a trusted root -- a timestamp you can rely on against a third party."""
        return self.ok and self.anchored_to_root


def verify_token(token_der: bytes, expected_digest: bytes, trust_roots: list | None = None) -> "TokenVerification":
    """Verify an RFC 3161 token covers `expected_digest`: parse TSTInfo, check the message imprint,
    verify the TSA's CMS signature over the signed attributes, validate the embedded cert chain and
    timestamping EKU, and anchor the chain to a trusted root store.

    `trust_roots` is a list of x509.Certificate; None uses the system/certifi default store. The
    chain-head must be a trusted root or directly issued by one for `anchored_to_root` (and hence
    `trusted`) to hold."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding

    v = TokenVerification()
    sd = _find_signed_data(token_der)
    sdf = _children(sd)
    seqs = [val for tag, val, _ in sdf if tag == 0x30]
    sets = [val for tag, val, _ in sdf if tag == 0x31]
    eci = _children(seqs[0])
    _, octet, _ = _read_tlv(eci[1][1], 0)
    _, tstinfo, _ = _read_tlv(octet, 0)
    tf = _children(tstinfo)
    imprint = _children([val for tag, val, _ in tf if tag == 0x30][0])
    imprint_hash = [val for tag, val, _ in imprint if tag == 0x04][0]
    v.imprint_ok = imprint_hash == expected_digest
    gt = [val for tag, val, _ in tf if tag == 0x18]
    if gt:
        v.gen_time = _gentime(gt[0])

    certs_blob = next((val for tag, val, _ in sdf if tag == 0xA0), b"")
    certs = [x509.load_der_x509_certificate(raw) for _, _, raw in _children(certs_blob)]
    v.chain_subjects = [c.subject.rfc4514_string() for c in certs]

    signer_info = _children(sets[-1])[0][1]
    si = _children(signer_info)
    serial = None
    for tag, val, _ in si:
        if tag == 0x30:
            ints = [v2 for t2, v2, _ in _children(val) if t2 == 0x02]
            if ints:
                serial = int.from_bytes(ints[-1], "big")
            break
    leaf = next((c for c in certs if c.serial_number == serial), certs[0] if certs else None)
    if leaf is None:
        v.errors.append("no signer certificate")
        return v
    v.signer_subject = leaf.subject.rfc4514_string()
    try:
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        v.eku_timestamping = any(e.dotted_string == OID_EKU_TIMESTAMPING for e in eku)
    except x509.ExtensionNotFound:
        v.eku_timestamping = False
    if v.gen_time is not None:
        v.time_within_cert = leaf.not_valid_before_utc <= v.gen_time <= leaf.not_valid_after_utc

    si_seqs = [val for t2, val, _ in si if t2 == 0x30]
    digest_alg = _oid(_children(si_seqs[1])[0][1])
    signed_attrs_raw = next((raw for tag, val, raw in si if tag == 0xA0), None)
    sig = next((val for tag, val, _ in si if tag == 0x04), None)
    sig_alg = _oid(_children(si_seqs[-1])[0][1])
    if signed_attrs_raw is None or sig is None:
        v.errors.append("no signed attributes or signature")
        return v
    attrs = _children(_read_tlv(signed_attrs_raw, 0)[1])
    md = None
    for _, aval, _ in attrs:
        ac = _children(aval)
        if ac and ac[0][0] == 0x06 and _oid(ac[0][1]) == OID_MESSAGE_DIGEST:
            md = _children(ac[1][1])[0][1]
    hash_name = _HASH_BY_OID.get(digest_alg, "sha256")
    v.message_digest_ok = md is not None and md == hashlib.new(hash_name, octet).digest()

    to_verify = b"\x31" + signed_attrs_raw[1:]
    sig_hash = _RSA_SIG.get(sig_alg) or _ECDSA_SIG.get(sig_alg) or hash_name
    halg = {"sha256": hashes.SHA256(), "sha384": hashes.SHA384(), "sha512": hashes.SHA512()}[sig_hash]
    try:
        pub = leaf.public_key()
        if sig_alg in _ECDSA_SIG:
            pub.verify(sig, to_verify, ec.ECDSA(halg))
        else:
            pub.verify(sig, to_verify, padding.PKCS1v15(), halg)
        v.signature_ok = True
    except Exception as exc:
        v.errors.append(f"signature: {type(exc).__name__}")

    # order the chain from the signer leaf upward by issuer links
    ordered = []
    if leaf is not None:
        by_subject = {c.subject.rfc4514_string(): c for c in certs}
        cur, seen = leaf, set()
        while cur is not None and cur.serial_number not in seen:
            ordered.append(cur)
            seen.add(cur.serial_number)
            issuer_name = cur.issuer.rfc4514_string()
            nxt = by_subject.get(issuer_name)
            cur = nxt if (nxt is not None and nxt.serial_number not in seen and issuer_name != cur.subject.rfc4514_string()) else None
    try:
        for child, issuer in zip(ordered, ordered[1:]):
            child.verify_directly_issued_by(issuer)
        v.chain_ok = len(ordered) >= 1
    except Exception as exc:
        v.errors.append(f"chain: {type(exc).__name__}")

    # anchor the chain to a trusted root store. The embedded chain can end in a cross-signed
    # intermediate whose own issuer (the self-signed root) lives only in the store, so the chain is
    # anchored if ANY link is itself a trusted root or is directly issued by one.
    roots = trust_roots if trust_roots is not None else load_default_roots()
    v.anchor_checked = bool(roots)
    if roots and ordered:
        root_fprs = {r.fingerprint(hashes.SHA256()) for r in roots}
        for cert in ordered:
            if cert.fingerprint(hashes.SHA256()) in root_fprs:
                v.anchored_to_root = True
                break
            if any(_issued_by(cert, r) for r in roots):
                v.anchored_to_root = True
                break
        if not v.anchored_to_root:
            v.errors.append("chain not anchored to a trusted root")
    return v


def _issued_by(child, issuer) -> bool:
    try:
        child.verify_directly_issued_by(issuer)
        return True
    except Exception:
        return False
