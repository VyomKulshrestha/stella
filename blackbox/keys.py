"""Ed25519 keys for signing ledger checkpoints.

Keys are stored as hex of the raw 32-byte values. The private key must live where the agent
under test cannot read it; in v0 the runner holds it.
"""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from blackbox.canonical import sha256_hex


def generate() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def private_raw(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def public_raw(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(key: Ed25519PublicKey) -> str:
    return sha256_hex(public_raw(key))[:16]


def save_keypair(key: Ed25519PrivateKey, out: Path) -> tuple[Path, Path]:
    """Write `<out>` (private) and `<out>.pub` (public). Refuses to overwrite."""
    out = Path(out)
    pub_path = out.with_name(out.name + ".pub")
    for path in (out, pub_path):
        if path.exists():
            raise FileExistsError(f"refusing to overwrite {path}")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(private_raw(key).hex() + "\n", encoding="ascii")
    try:
        os.chmod(out, 0o600)
    except OSError:
        pass
    pub_path.write_text(public_raw(key.public_key()).hex() + "\n", encoding="ascii")
    return out, pub_path


def load_private(path: Path) -> Ed25519PrivateKey:
    raw = bytes.fromhex(Path(path).read_text(encoding="ascii").strip())
    return Ed25519PrivateKey.from_private_bytes(raw)


def load_public(path: Path) -> Ed25519PublicKey:
    raw = bytes.fromhex(Path(path).read_text(encoding="ascii").strip())
    return Ed25519PublicKey.from_public_bytes(raw)
