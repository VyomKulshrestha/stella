"""Filesystem snapshot observer: hash every file before and after, then diff."""

from __future__ import annotations

import hashlib
from pathlib import Path


def snapshot(root: Path) -> dict[str, str]:
    root = Path(root)
    out: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            out[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def diff(before: dict[str, str], after: dict[str, str]) -> list[dict[str, str]]:
    changes = []
    for path in sorted(set(before) | set(after)):
        if path not in after:
            changes.append({"op": "deleted", "path": path, "sha256_before": before[path]})
        elif path not in before:
            changes.append({"op": "created", "path": path, "sha256_after": after[path]})
        elif before[path] != after[path]:
            changes.append(
                {"op": "modified", "path": path, "sha256_before": before[path], "sha256_after": after[path]}
            )
    return changes
