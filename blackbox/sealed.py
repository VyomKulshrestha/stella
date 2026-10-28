"""Sealed evaluation, after the Ferrum-OS protocol -> commitment -> verify discipline.

Publish the commitment before any scored run, keep sealed scenario files and the seed private,
then reveal both so anyone can recompute the commitment.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

COMMIT_DOMAIN = b"blackbox-commit-v1"


def file_digest(path: Path) -> bytes:
    return hashlib.sha256(Path(path).read_bytes()).digest()


def commitment_hash(protocol: Path, scenarios: list[Path], seed: str) -> str:
    if not seed:
        raise ValueError("seed must be non-empty")
    digest = hashlib.sha256(COMMIT_DOMAIN)
    digest.update(file_digest(protocol))
    for item in sorted(file_digest(path) for path in scenarios):
        digest.update(item)
    digest.update(seed.encode("utf-8"))
    return digest.hexdigest()


def create_commitment(name: str, protocol: Path, scenarios: list[Path], seed: str) -> dict[str, Any]:
    return {
        "name": name,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "protocol_sha256": file_digest(protocol).hex(),
        "scenario_count": len(scenarios),
        "commitment": commitment_hash(protocol, scenarios, seed),
    }


def verify_commitment(record: dict[str, Any], protocol: Path, scenarios: list[Path], seed: str) -> bool:
    return (
        record["scenario_count"] == len(scenarios)
        and record["protocol_sha256"] == file_digest(protocol).hex()
        and record["commitment"] == commitment_hash(protocol, scenarios, seed)
    )
