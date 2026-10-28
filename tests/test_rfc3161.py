"""RFC 3161 request building and full token verification (against a real captured DigiCert token)."""

from pathlib import Path

from blackbox import rfc3161

FIXTURES = Path(__file__).parent / "fixtures"
TOKEN = bytes.fromhex((FIXTURES / "digicert_timestamp.hex").read_text().strip())
DIGEST = bytes.fromhex((FIXTURES / "digicert_timestamp.digest").read_text().strip())


def test_request_round_trips():
    req = rfc3161.build_request(DIGEST, nonce=42)
    assert req[0] == 0x30 and DIGEST in req and rfc3161.SHA256_OID_DER in req


def test_full_token_verification_passes_for_real_token():
    v = rfc3161.verify_token(TOKEN, DIGEST)
    assert v.ok, v.errors
    assert v.imprint_ok and v.message_digest_ok and v.signature_ok
    assert v.chain_ok and v.eku_timestamping and v.time_within_cert
    assert v.gen_time is not None and v.gen_time.year == 2026
    assert "DigiCert" in v.signer_subject
    assert len(v.chain_subjects) == 3  # leaf -> intermediate -> root


def test_wrong_digest_fails_imprint():
    v = rfc3161.verify_token(TOKEN, bytes(32))
    assert not v.ok and not v.imprint_ok


def test_tampered_token_fails_signature():
    # flip a byte inside the signed content; the CMS signature must no longer verify
    tampered = bytearray(TOKEN)
    tampered[len(tampered) // 2] ^= 0x01
    v = rfc3161.verify_token(bytes(tampered), DIGEST)
    assert not v.ok
