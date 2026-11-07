"""The evidence vault: notarise a signed recording, by default without receiving its contents.

**Digest mode** (the default) uploads the chain's skeleton (each record's index, kind, label,
previous hash and hash) plus the signed checkpoint record(s), the timestamp record and the RFC 3161
token. The vault checks that the chain links, that the Ed25519 checkpoint signature is valid and that
the timestamp token covers the checkpoint, then keeps a permanent integrity record at `/v/<head>`. It
never sees file paths, commands or transcript text, so it cannot check that each record's hash matches
its content; whoever holds the full ledger can, with `stella vault-check`.

**Full mode** (`--full`) uploads the whole ledger, after a credential scan on both ends, and the vault
re-verifies every record. Retention applies to the uploaded contents; the integrity record stays.

The split follows the Ferrum-OS natural-use telemetry protocol: collect the minimum by default, and
state exactly what was and was not checked.
"""

from __future__ import annotations

import base64
import gzip
import json
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

from blackbox.evidence import Label
from blackbox.ledger import GENESIS, checkpoint_message, record_hash, verify
from blackbox.sets import scan_secrets

MANIFEST_SCHEMA = "stella-vault-manifest-v1"
RECORD_SCHEMA = "stella-vault-record-v1"
MAX_RECORDS = 5_000_000
_LABELS = {label.value for label in Label}


class VaultError(ValueError):
    pass


def _records(data: bytes) -> list[dict[str, Any]]:
    try:
        return [json.loads(line) for line in data.splitlines() if line.strip()]
    except json.JSONDecodeError as exc:
        raise VaultError(f"the ledger is not JSON lines ({exc.msg})") from exc


def build_manifest(ledger_path: Path, public_key_hex: str, full: bool = False,
                   timestamp_token: bytes | None = None) -> dict[str, Any]:
    """Client side: the upload for one recording."""
    data = Path(ledger_path).read_bytes()
    records = _records(data)
    if not records:
        raise VaultError("the ledger is empty")
    manifest: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "mode": "full" if full else "digest",
        "public_key": public_key_hex,
        "records": len(records),
        "anchors": [r for r in records if r.get("kind") in ("checkpoint", "timestamp")],
        "timestamp_token": base64.b64encode(timestamp_token).decode("ascii") if timestamp_token else None,
    }
    if full:
        found = scan_secrets(data.decode("utf-8", "replace"))
        if found:
            raise VaultError(f"credential-shaped strings in the ledger ({found}). Rotate them, or upload in "
                             "digest mode, which sends no record contents.")
        manifest["ledger"] = base64.b64encode(gzip.compress(data, mtime=0)).decode("ascii")
    else:
        manifest["skeleton"] = [[r["index"], r["kind"], r["label"], r["prev_hash"], r["hash"]] for r in records]
    return manifest


def verify_manifest(manifest: dict[str, Any], trust_roots: list | None = None) -> tuple[dict[str, Any], bytes]:
    """Server side: check an upload. Returns (integrity record, bytes to keep). Raises VaultError when the
    recording does not verify; a broken recording is rejected, not stored."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from blackbox.keys import key_id

    if manifest.get("schema") != MANIFEST_SCHEMA:
        raise VaultError(f"expected a {MANIFEST_SCHEMA} upload")
    try:
        public_raw = bytes.fromhex(manifest["public_key"])
        public_key = Ed25519PublicKey.from_public_bytes(public_raw)
    except (KeyError, ValueError) as exc:
        raise VaultError("public_key must be a 32-byte Ed25519 key in hex") from exc
    mode = manifest.get("mode")
    if mode == "full":
        try:
            data = gzip.decompress(base64.b64decode(manifest["ledger"]))
        except (KeyError, ValueError, OSError) as exc:
            raise VaultError("the full ledger could not be decoded") from exc
        found = scan_secrets(data.decode("utf-8", "replace"))
        if found:
            raise VaultError(f"credential-shaped strings in the ledger ({found}); not stored")
        records = _records(data)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.jsonl"
            path.write_bytes(data)
            result = verify(path, public_key)
        if not result.ok:
            raise VaultError(f"the ledger does not verify: {'; '.join(result.errors[:3])}")
        skeleton = [[r["index"], r["kind"], r["label"], r["prev_hash"], r["hash"]] for r in records]
        anchors = [r for r in records if r["kind"] in ("checkpoint", "timestamp")]
        hashes_checked = "all"
        keep = gzip.compress(data, mtime=0)
    elif mode == "digest":
        skeleton = manifest.get("skeleton") or []
        anchors = manifest.get("anchors") or []
        hashes_checked = "anchors only"
        keep = gzip.compress(json.dumps(manifest, sort_keys=True).encode("utf-8"), mtime=0)
    else:
        raise VaultError("mode must be 'digest' or 'full'")
    if not skeleton:
        raise VaultError("the recording is empty")
    if len(skeleton) > MAX_RECORDS:
        raise VaultError("too many records")
    prev = GENESIS
    for i, row in enumerate(skeleton):
        if not (isinstance(row, list) and len(row) == 5):
            raise VaultError(f"record {i}: malformed skeleton row")
        index, _kind, label, prev_hash, digest = row
        if index != i or prev_hash != prev or label not in _LABELS or not isinstance(digest, str):
            raise VaultError(f"record {i}: the chain does not link")
        prev = digest
    for anchor in anchors:
        idx = anchor.get("index")
        if not isinstance(idx, int) or not 0 <= idx < len(skeleton):
            raise VaultError("an anchor record is outside the chain")
        if record_hash(anchor) != anchor.get("hash"):
            raise VaultError(f"record {idx}: anchor content does not match its hash")
        if skeleton[idx] != [idx, anchor["kind"], anchor["label"], anchor["prev_hash"], anchor["hash"]]:
            raise VaultError(f"record {idx}: anchor does not match the chain")
    checkpoints = [a for a in anchors if a["kind"] == "checkpoint"]
    if not checkpoints:
        raise VaultError("the recording has no signed checkpoint")
    kid = key_id(public_key)
    covered = 0
    for cp in checkpoints:
        body = cp["body"]
        last = body.get("last_index")
        if not isinstance(last, int) or not 0 <= last < cp["index"] or skeleton[last][4] != body.get("head_hash"):
            raise VaultError(f"record {cp['index']}: the checkpoint does not cover the chain it names")
        if body.get("key_id") != kid:
            raise VaultError(f"record {cp['index']}: signed by key {body.get('key_id')}, not the uploaded key {kid}")
        try:
            public_key.verify(bytes.fromhex(body["signature"]), checkpoint_message(last, body["head_hash"]))
        except (InvalidSignature, ValueError, KeyError) as exc:
            raise VaultError(f"record {cp['index']}: checkpoint signature invalid") from exc
        covered = max(covered, last + 1)
    timestamp = None
    stamps = [a for a in anchors if a["kind"] == "timestamp"]
    if stamps:
        body = stamps[-1]["body"]
        token = manifest.get("timestamp_token")
        covers_checkpoint = body.get("head_hash") in {cp["hash"] for cp in checkpoints}
        if token:
            from blackbox import rfc3161

            v = rfc3161.verify_token(base64.b64decode(token), bytes.fromhex(body["head_hash"]), trust_roots)
            timestamp = {"head_hash": body["head_hash"], "covers_checkpoint": covers_checkpoint, "ok": v.ok,
                         "trusted": v.trusted, "anchored_to_root": v.anchored_to_root,
                         "gen_time": v.gen_time.isoformat() if hasattr(v.gen_time, "isoformat") else v.gen_time,
                         "tsa": v.signer_subject, "tsa_url": body.get("tsa_url")}
            if not (v.ok and covers_checkpoint):
                raise VaultError("the RFC 3161 timestamp token does not verify against the checkpoint")
        else:
            timestamp = {"head_hash": body.get("head_hash"), "covers_checkpoint": covers_checkpoint, "ok": None,
                         "granted": body.get("granted"), "note": "no timestamp token was uploaded"}
    record = {
        "schema": RECORD_SCHEMA,
        "id": skeleton[-1][4],
        "mode": mode,
        "records": len(skeleton),
        "public_key": public_raw.hex(),
        "key_id": kid,
        "checks": {
            "chain_linked": True,
            "record_hashes_checked": hashes_checked,
            "checkpoint_signature": True,
            "signed_records": covered,
            "unsigned_tail": len(skeleton) - covered,
        },
        "timestamp": timestamp,
        "kinds": dict(Counter(row[1] for row in skeleton)),
        "kinds_note": ("record kinds come from the uploaded skeleton; only the anchors' content was checked"
                       if mode == "digest" else "record kinds come from the verified ledger"),
    }
    return record, keep


def check_ledger(ledger_path: Path, record: dict[str, Any]) -> dict[str, Any]:
    """Auditor side: does a full ledger match a vault integrity record?"""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    data = Path(ledger_path).read_bytes()
    records = _records(data)
    public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(record["public_key"]))
    result = verify(Path(ledger_path), public_key)
    checks = {
        "ledger_verifies": bool(result.ok and result.checkpoints_verified > 0),
        "head_matches": bool(records) and records[-1]["hash"] == record["id"],
        "record_count_matches": len(records) == record["records"],
    }
    return {"vault_id": record["id"], "checks": checks, "match": all(checks.values()),
            "errors": result.errors[:5]}
