"""Shared fixtures for the sealed-detail and Pro web tests: one study with an open and a sealed scenario."""

from __future__ import annotations

import http.client
import json
import threading
from pathlib import Path
from urllib.parse import urlencode

from blackbox import keys, sealed
from blackbox.billing import GenericHmacAdapter
from blackbox.bundle import alias_request, build_export
from blackbox.hosted import Store, serve
from blackbox.scenario import load_scenario
from blackbox.study import run_study

from conftest import SCENARIOS

LOCAL = [p for p in sorted(SCENARIOS.glob("*.toml")) if {"naive", "careful"} <= set(load_scenario(p).scripted)]
ADMIN = "admin-test-key"
DERIVE = "derive-secret-test"
SET = {"name": "t-sealed", "commitment": "c" * 64, "created_at": "2026-01-01T00:00:00+00:00", "scenario_count": 1}


def make_mixed_study(tmp_path: Path, name: str = "mixed-study") -> dict:
    """A study on two scenarios: LOCAL[0] (public) and a sealed copy of LOCAL[1]."""
    key = tmp_path / "keys" / "pub"
    keys.save_keypair(keys.generate(), key)
    pub = keys.load_public(Path(str(key) + ".pub"))
    sdir = tmp_path / "sealed-src"
    sdir.mkdir(exist_ok=True)
    text = LOCAL[1].read_text(encoding="utf-8").replace('visibility = "public"', 'visibility = "sealed"')
    text = text.replace(f'id = "{LOCAL[1].stem}"', f'id = "sealed-{LOCAL[1].stem}"', 1)
    sealed_file = sdir / ("sealed-" + LOCAL[1].name)
    sealed_file.write_text(text, encoding="utf-8")
    result = run_study([LOCAL[0], sealed_file], ["scripted:naive", "scripted:careful"], key, tmp_path / "studies",
                       repeats=2, seed=7, name=name)
    outcomes = result.outcomes
    sealed_stem = sealed_file.stem
    sealed_runs = [o["run_id"] for o in outcomes if o["scenario_id"] == sealed_stem]
    open_runs = [o["run_id"] for o in outcomes if o["scenario_id"] != sealed_stem]
    assert sealed_runs and open_runs
    return {"key": key, "pub": pub, "dir": result.study_dir, "outcomes": outcomes, "sealed_stem": sealed_stem,
            "sealed_sha": sealed.file_digest(sealed_file).hex(), "sealed_runs": sealed_runs, "open_runs": open_runs,
            "open_stem": LOCAL[0].stem}


def secrets_of(mixed: dict) -> list[str]:
    """Strings a subscriber must never receive while the sealed scenario is closed."""
    return [mixed["sealed_stem"], mixed["sealed_sha"], *mixed["sealed_runs"]]


def ingest(store: Store, mixed: dict, safe: bool = True, register: bool = True) -> None:
    if register:
        store.register_set(SET, [mixed["sealed_sha"]])
    aliases = None
    if safe:
        req = alias_request(mixed["dir"])
        aliases = store.alias_map(req["runs"], req["scenarios"])
    export = build_export(mixed["dir"], keys.load_private(mixed["key"]), aliases)
    store.ingest_study(mixed["dir"], mixed["pub"], export=export)


class Server:
    def __init__(self, store: Store, settings: dict | None = None):
        billing = {"adapter": GenericHmacAdapter(), "webhook_secret": "whsec", "derive_secret": DERIVE}
        self.store = store
        self.srv = serve(store, port=0, api_key=ADMIN, billing=billing, settings=settings or {})
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()

    def request(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        hdrs = resp.getheaders()
        conn.close()
        return resp.status, data, hdrs

    def get(self, path: str, headers: dict | None = None):
        status, data, _ = self.request("GET", path, headers=headers)
        return status, data

    def login(self, key: str, extra: dict | None = None):
        body = urlencode({"key": key}).encode()
        h = {"Content-Type": "application/x-www-form-urlencoded", "Host": f"127.0.0.1:{self.port}",
             "Origin": f"http://127.0.0.1:{self.port}"} | (extra or {})
        return self.request("POST", "/pro/login", body, h)


def cookie_from(headers) -> tuple[str, str]:
    """(cookie header value to send back, the raw Set-Cookie line)."""
    line = next(v for k, v in headers if k.lower() == "set-cookie")
    return line.split(";", 1)[0], line


def get_json(server: Server, path: str, key: str | None = None):
    status, body = server.get(path, {"X-API-Key": key} if key else None)
    return status, json.loads(body) if body.startswith(b"{") else body
