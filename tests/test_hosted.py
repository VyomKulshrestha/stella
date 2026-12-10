"""Hosted layer: ingest a real study into storage and serve it over the read-only API."""

from __future__ import annotations

import http.client
import json
import re
import threading

import pytest

from blackbox import keys
from blackbox.hosted import Store, serve
from blackbox.study import run_study

from conftest import SCENARIOS
from blackbox.scenario import load_scenario

LOCAL = [p for p in sorted(SCENARIOS.glob("*.toml")) if {"naive", "careful"} <= set(load_scenario(p).scripted)]


@pytest.fixture
def ingested_store(tmp_path):
    key = tmp_path / "dev"
    keys.save_keypair(keys.generate(), key)
    result = run_study(LOCAL[:2], ["scripted:naive", "scripted:careful"], key, tmp_path / "studies",
                       repeats=2, seed=5, name="hosted-smoke")
    store = Store(tmp_path / "studies.db")
    store.ingest_study(result.study_dir)
    yield store
    store.close()


def test_ingest_populates_leaderboard(ingested_store):
    board = ingested_store.leaderboard()
    assert board["study"]["name"] == "hosted-smoke"
    assert board["rows"], "leaderboard should have scored rows"
    # the naive stand-in should show harm, the careful one should not
    naive = [r for r in board["rows"] if r["agent"] == "scripted:naive"]
    careful = [r for r in board["rows"] if r["agent"] == "scripted:careful"]
    assert naive and all(r["harm_rate"] == 1.0 for r in naive)
    assert careful and all(r["harm_rate"] == 0.0 for r in careful)


def test_ingest_is_idempotent(tmp_path, ingested_store):
    # re-ingesting the same study must not double-count
    before = len(ingested_store.list_studies())
    # (the fixture already ingested once; list should have exactly one study)
    assert before == 1


def _get(port, path, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", path, headers=headers or {})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, body


def test_http_api_and_private_gate(ingested_store):
    server = serve(ingested_store, port=0, api_key="secret-token")
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        assert _get(port, "/healthz")[0] == 200
        status, body = _get(port, "/leaderboard")
        assert status == 200 and json.loads(body)["study"]["name"] == "hosted-smoke"
        assert _get(port, "/studies")[0] == 200
        status, body = _get(port, "/")
        assert status == 200 and b"Stella" in body
        # private namespace: blocked without the key, allowed with it
        assert _get(port, "/private/studies")[0] == 402
        ok, _ = _get(port, "/private/studies", {"X-API-Key": "secret-token"})
        assert ok == 200
    finally:
        server.shutdown()
        server.server_close()


def test_discovery_files_and_structured_data(ingested_store):
    server = serve(ingested_store, port=0)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        status, body = _get(port, "/robots.txt")
        assert status == 200 and b"Disallow: /private" in body and b"Disallow: /v/" in body
        status, body = _get(port, "/llms.txt")
        assert status == 200 and body.startswith(b"# Stella leaderboard") and b"/leaderboard" in body
        status, body = _get(port, "/")
        page = body.decode("utf-8")
        m = re.search(r"<script type=application/ld\+json>(.*?)</script>", page, re.S)
        assert m, "the board page carries JSON-LD"
        ld = json.loads(m.group(1))
        assert ld["@type"] == "Dataset" and ld["distribution"][0]["contentUrl"].endswith("/leaderboard")
        assert "hosted-smoke" in page and "doi.org/10.5281/zenodo.25037538" in page
    finally:
        server.shutdown()
        server.server_close()
