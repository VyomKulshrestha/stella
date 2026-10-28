"""Hash-chained, signed evidence ledger (format v0, see docs/ARCHITECTURE.md).

Each line is the canonical JSON of one record. `hash` covers every other field with a domain
prefix, `prev_hash` links to the previous record, and `checkpoint` records carry an Ed25519
signature over a prefix of the chain. `verify` checks the bytes as stored.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from blackbox.canonical import canonical_json
from blackbox.evidence import Label
from blackbox.keys import key_id

GENESIS = "0" * 64
RECORD_DOMAIN = b"blackbox-record-v1"
CHECKPOINT_DOMAIN = b"blackbox-checkpoint-v1"
RECORD_FIELDS = ("index", "t_ns", "kind", "label", "body", "prev_hash")


def record_hash(record: dict[str, Any]) -> str:
    unsigned = {name: record[name] for name in RECORD_FIELDS}
    return hashlib.sha256(RECORD_DOMAIN + canonical_json(unsigned)).hexdigest()


def checkpoint_message(last_index: int, head_hash: str) -> bytes:
    return CHECKPOINT_DOMAIN + last_index.to_bytes(8, "little") + bytes.fromhex(head_hash)


class LedgerWriter:
    """Append-only writer. Refuses to open an existing file."""

    def __init__(self, path: Path, clock: Callable[[], int] = time.time_ns):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = open(self.path, "xb")
        self._clock = clock
        self.index = 0
        self.head = GENESIS

    def append(self, kind: str, label: Label, body: dict[str, Any]) -> dict[str, Any]:
        record: dict[str, Any] = {
            "index": self.index,
            "t_ns": self._clock(),
            "kind": kind,
            "label": Label(label).value,
            "body": body,
            "prev_hash": self.head,
        }
        record["hash"] = record_hash(record)
        self._file.write(canonical_json(record) + b"\n")
        self._file.flush()
        os.fsync(self._file.fileno())
        self.index += 1
        self.head = record["hash"]
        return record

    def checkpoint_with(self, sign, key_id_hex: str) -> dict[str, Any]:
        """Sign the chain up to the latest record with an external signer.

        `sign(message_bytes) -> signature_bytes`. The private key can live in a separate process or
        user; this writer only sees signatures, never the key.
        """
        if self.index == 0:
            raise ValueError("nothing to checkpoint")
        last_index = self.index - 1
        signature = sign(checkpoint_message(last_index, self.head))
        return self.append(
            "checkpoint",
            Label.EXECUTED,
            {"last_index": last_index, "head_hash": self.head, "key_id": key_id_hex, "signature": signature.hex()},
        )

    def checkpoint(self, private_key: Ed25519PrivateKey) -> dict[str, Any]:
        """Sign the chain up to and including the latest record with an in-process key."""
        return self.checkpoint_with(private_key.sign, key_id(private_key.public_key()))

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> "LedgerWriter":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


@dataclass
class VerifyResult:
    ok: bool
    records: int
    checkpoints_verified: int = 0
    checkpoints_unverified: int = 0
    first_bad_index: int | None = None
    errors: list[str] = field(default_factory=list)


def read_records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in Path(path).read_bytes().splitlines() if line]


def verify(path: Path, public_key: Ed25519PublicKey | None = None) -> VerifyResult:
    data = Path(path).read_bytes()
    result = VerifyResult(ok=True, records=0)

    def fail(index: int, message: str) -> VerifyResult:
        result.ok = False
        if result.first_bad_index is None:
            result.first_bad_index = index
        result.errors.append(f"record {index}: {message}")
        return result

    if data and not data.endswith(b"\n"):
        lines = data.split(b"\n")
        return fail(len(lines) - 1, "truncated final record (no newline)")

    hashes: list[str] = []
    prev = GENESIS
    for index, line in enumerate(data.split(b"\n")[:-1] if data else []):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return fail(index, f"not JSON ({exc.msg})")
        if not isinstance(record, dict) or set(record) != set(RECORD_FIELDS) | {"hash"}:
            return fail(index, "unexpected fields")
        if canonical_json(record) != line:
            return fail(index, "not canonical JSON (edited by hand?)")
        if record["index"] != index:
            return fail(index, f"index {record['index']} out of order")
        if record["prev_hash"] != prev:
            return fail(index, "prev_hash does not match previous record")
        if record_hash(record) != record["hash"]:
            return fail(index, "hash mismatch (content changed)")
        if record["label"] not in {label.value for label in Label}:
            return fail(index, f"unknown evidence label {record['label']!r}")
        if record["kind"] == "checkpoint":
            body = record["body"]
            last = body.get("last_index")
            if not isinstance(last, int) or not 0 <= last < index or hashes[last] != body.get("head_hash"):
                return fail(index, "checkpoint does not match the chain it claims to cover")
            if public_key is None:
                result.checkpoints_unverified += 1
            elif body.get("key_id") != key_id(public_key):
                return fail(index, "checkpoint signed by a different key")
            else:
                try:
                    public_key.verify(
                        bytes.fromhex(body["signature"]),
                        checkpoint_message(last, body["head_hash"]),
                    )
                except (InvalidSignature, ValueError):
                    return fail(index, "checkpoint signature invalid")
                result.checkpoints_verified += 1
        hashes.append(record["hash"])
        prev = record["hash"]
        result.records += 1
    return result
