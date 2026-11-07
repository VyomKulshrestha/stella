"""Tiny HTTP client for the hosted layer (publishing studies and sets, vault uploads). Standard library.

Keys come from the environment or a file, never from argv: `STELLA_ADMIN_KEY` for publishing,
`STELLA_KEY` for a subscriber's vault uploads.
"""

from __future__ import annotations

import gzip
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def read_key(env: str, key_file: str | None) -> str:
    if key_file:
        return Path(key_file).read_text(encoding="utf-8").strip()
    value = os.environ.get(env, "").strip()
    if not value:
        raise RuntimeError(f"set ${env} (or pass a key file) to authenticate")
    return value


def request(method: str, url: str, body: bytes | None = None, headers: dict[str, str] | None = None,
            timeout: float = 300) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    req.add_header("User-Agent", "stella-cli")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def post_json(url: str, obj: Any, key: str, compress: bool = True) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(obj).encode("utf-8")
    headers = {"Content-Type": "application/json", "X-API-Key": key}
    if compress:
        raw = gzip.compress(raw, mtime=0)
        headers["Content-Encoding"] = "gzip"
    status, body = request("POST", url, raw, headers)
    try:
        return status, json.loads(body or b"{}")
    except json.JSONDecodeError:
        return status, {"error": body[:300].decode("utf-8", "replace")}


def get_json(url: str, key: str | None = None) -> tuple[int, dict[str, Any]]:
    status, body = request("GET", url, headers={"X-API-Key": key} if key else {})
    try:
        return status, json.loads(body or b"{}")
    except json.JSONDecodeError:
        return status, {"error": body[:300].decode("utf-8", "replace")}
