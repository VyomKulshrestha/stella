"""Sealed detail on the keyed endpoints: a scenario on a set that is not open reaches a subscriber only
as an alias, its runs only as run aliases; the admin key keeps real ids; a revealed set opens."""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from blackbox import evidence_export, keys
from blackbox.bundle import alias_request, build_export
from blackbox.hosted import Store

from pro_fixtures import ADMIN, SET, Server, get_json, ingest, make_mixed_study, secrets_of

ALIAS = re.compile(r"^t-sealed\.[a-z0-9-]+\.\d+$")
RUN_ALIAS = re.compile(r"^run-[a-z2-7]{16}$")


@pytest.fixture
def mixed(tmp_path):
    return make_mixed_study(tmp_path)


@pytest.fixture
def server(tmp_path, mixed):
    store = Store(tmp_path / "srv" / "studies.db")
    ingest(store, mixed)
    srv = Server(store)
    yield srv
    srv.close()
    store.close()


def _assert_clean(text: str, mixed: dict, where: str) -> None:
    for s in secrets_of(mixed):
        assert s not in text, f"{where} leaks a sealed id ({s[:24]}...)"


def test_every_keyed_endpoint_hides_sealed_ids_from_a_subscriber(server, mixed):
    key = server.store.issue_key("acme", plan="pro")
    h = {"X-API-Key": key}
    feed = json.loads(server.get("/private/feed-url", h)[1])["atom"]
    paths = ["/private", "/private/studies", "/private/studies/mixed-study", "/private/studies/mixed-study/runs",
             "/private/changes", "/private/readiness", "/private/readiness?agent=scripted:naive&model=default",
             "/private/sets", "/private/vault", "/private/studies/mixed-study/export", feed[feed.index("/feed/"):]]
    for path in paths:
        status, body = server.get(path, h)
        assert status in (200, 404), (path, status)
        _assert_clean(body.decode("utf-8"), mixed, path)
    # open detail stays: the public scenario and its runs keep their real ids
    runs = json.loads(server.get("/private/studies/mixed-study/runs", h)[1])["runs"]
    ids = {r["run_id"] for r in runs}
    assert set(mixed["open_runs"]) <= ids
    sealed_views = [r for r in runs if r["sealed"]]
    assert len(sealed_views) == len(mixed["sealed_runs"])
    for r in sealed_views:
        assert RUN_ALIAS.match(r["run_id"]) and ALIAS.match(r["scenario_id"]) and r["scenario_sha256"] is None
        status, body = server.get(f"/private/runs/{r['run_id']}", h)
        assert status == 200 and json.loads(body)["run_id"] == r["run_id"]
        _assert_clean(body.decode(), mixed, "/private/runs/<alias>")
        assert server.get(f"/private/runs/{r['run_id']}/ledger", h)[0] == 404
    # a real sealed run id does not resolve, so the endpoint cannot confirm a guess
    for rid in mixed["sealed_runs"]:
        assert server.get(f"/private/runs/{rid}", h)[0] == 404
        assert server.get(f"/private/runs/{rid}/ledger", h)[0] == 404
    # the study document names the sealed scenario by alias only
    doc = json.loads(server.get("/private/studies/mixed-study", h)[1])["study"]
    kinds = {bool(s["sealed"]) for s in doc["scenarios"]}
    assert kinds == {True, False}
    assert all(set(s) == {"alias", "category", "sealed"} for s in doc["scenarios"] if s["sealed"])


def test_changes_and_readiness_use_aliases(server, mixed):
    h = {"X-API-Key": server.store.issue_key("acme", plan="pro")}
    cells = json.loads(server.get("/private/changes", h)[1])["changes"][0]["cells"]
    sealed_cells = [c for c in cells if c["sealed"]]
    assert sealed_cells and all(ALIAS.match(c["scenario_id"]) and c["scenario_sha256"] is None for c in sealed_cells)
    assert any(c["scenario_id"] == mixed["open_stem"] for c in cells)


def test_aliases_are_stable_across_restarts(tmp_path, mixed):
    db = tmp_path / "s" / "studies.db"
    store = Store(db)
    ingest(store, mixed)
    red = store.redactor()
    first = {rid: red.run_ref(rid) for rid in mixed["sealed_runs"]}
    alias = red.alias(mixed["sealed_sha"], mixed["sealed_stem"])
    store.close()
    again = Store(db)
    red2 = again.redactor()
    assert {rid: red2.run_ref(rid) for rid in mixed["sealed_runs"]} == first
    assert red2.alias(mixed["sealed_sha"], mixed["sealed_stem"]) == alias and ALIAS.match(alias)
    assert all(red2.resolve(a) == rid for rid, a in first.items())
    # a second scenario in the same set and category gets the next index, the first keeps its alias
    category = alias.split(".")[1]
    again.register_set(dict(SET, scenario_count=2), [mixed["sealed_sha"], "ab" * 32])
    again.alias_map([{"run_id": "x-1", "scenario_id": "sealed-other", "scenario_sha256": "ab" * 32,
                      "category": category, "visibility": "sealed"}], [])
    assert again.redactor().alias(mixed["sealed_sha"], mixed["sealed_stem"]) == alias
    again._changed()
    assert again.redactor().aliases["ab" * 32].endswith(".2")
    again.close()


def test_admin_keeps_real_ids(server, mixed):
    h = {"X-API-Key": ADMIN}
    body = server.get("/private/studies/mixed-study/runs", h)[1].decode()
    assert all(rid in body for rid in mixed["sealed_runs"])
    assert server.get(f"/private/runs/{mixed['sealed_runs'][0]}", h)[0] == 200
    alias = server.store.redactor().run_ref(mixed["sealed_runs"][0])
    status, out = server.get(f"/private/runs/{alias}", h)          # an alias resolves for the admin too
    assert status == 200 and json.loads(out)["run_id"] == mixed["sealed_runs"][0]
    assert mixed["sealed_stem"] in server.get("/private/studies/mixed-study", h)[1].decode()


def test_a_revealed_set_opens_its_scenarios(server, mixed):
    store = server.store
    h = {"X-API-Key": store.issue_key("acme", plan="pro")}
    assert server.request("POST", "/admin/sets/t-sealed/reveal", b"{}")[0] == 403
    # revealed even while a newer, still sealed set shares the scenario
    store.register_set(dict(SET, name="t-newer", created_at="2026-02-01T00:00:00+00:00"), [mixed["sealed_sha"]])
    status, _, _ = server.request("POST", "/admin/sets/t-sealed/reveal", b'{"note": "doi"}', {"X-API-Key": ADMIN})
    assert status == 200
    body = server.get("/private/studies/mixed-study/runs", h)[1].decode()
    assert all(rid in body for rid in mixed["sealed_runs"])
    runs = json.loads(body)["runs"]
    assert not any(r["sealed"] for r in runs)
    # the old alias still resolves, and is shown next to the real id so an old export can be matched
    opened = next(r for r in runs if r["scenario_id"] == mixed["sealed_stem"])
    assert ALIAS.match(opened["scenario_alias"])
    sets = json.loads(server.get("/private/sets", h)[1])["sets"]
    assert next(s for s in sets if s["name"] == "t-sealed")["revealed"] is True
    assert server.request("POST", "/admin/sets/nope/reveal", b"{}", {"X-API-Key": ADMIN})[0] == 404
    assert store.reveal_set("t-sealed", False)
    assert mixed["sealed_runs"][0] not in server.get("/private/studies/mixed-study/runs", h)[1].decode()


def test_sealed_safe_export_is_served_and_verifies(server, mixed, tmp_path):
    h = {"X-API-Key": server.store.issue_key("acme", plan="pro")}
    status, zipped = server.get("/private/studies/mixed-study/export.zip", h)
    assert status == 200
    out = tmp_path / "unzipped"
    with zipfile.ZipFile(io.BytesIO(zipped)) as zf:
        zf.extractall(out)
    bundle = out / "stella-mixed-study"
    text = (bundle / "evidence.json").read_text()
    _assert_clean(text, mixed, "export.zip")
    doc = json.loads(text)
    assert doc["sealed_safe"]["aliased_runs"] == len(mixed["sealed_runs"])
    # the bundled verifier recomputes every row and checks the signature, standalone
    proc = subprocess.run([sys.executable, str(bundle / "verify_evidence.py"), str(bundle)], capture_output=True,
                          text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    # with the study directory, ledgers of aliased runs are matched by head
    record = evidence_export.verify_bundle(bundle, mixed["dir"])
    assert record["checks"]["ledger_heads_match"] and record["sealed_safe"], record
    # the run aliases in the export are the ones the run endpoints accept
    alias = next(r["run_id"] for r in doc["runs"] if r["scenario_sha256"] is None)
    assert server.get(f"/private/runs/{alias}", h)[0] == 200


def test_an_unsafe_export_is_refused_not_leaked(tmp_path, mixed):
    store = Store(tmp_path / "u" / "studies.db")
    ingest(store, mixed, safe=False)
    srv = Server(store)
    try:
        h = {"X-API-Key": store.issue_key("acme", plan="pro")}
        for path in ("/private/studies/mixed-study/export.zip", "/private/studies/mixed-study/export"):
            status, body = srv.get(path, h)
            assert status == 409 and b"sealed-safe" in body
            _assert_clean(body.decode(), mixed, path)
        view = json.loads(srv.get("/private/studies/mixed-study", h)[1])
        assert view["export"] is None and view["export_state"] == "unsafe"
        assert srv.get("/private/studies/mixed-study/export.zip", {"X-API-Key": ADMIN})[0] == 200
    finally:
        srv.close()
        store.close()


def test_apply_aliases_refuses_gaps_and_leaks(mixed):
    doc = evidence_export.build_document(json.loads((mixed["dir"] / "study.json").read_text()), mixed["outcomes"])
    with pytest.raises(ValueError, match="no run alias"):
        evidence_export.apply_aliases(doc, {}, {mixed["sealed_sha"]: "t-sealed.x.1"})
    runs = {rid: f"run-{i:016d}" for i, rid in enumerate(mixed["sealed_runs"])}
    leaky = json.loads(json.dumps(doc))
    leaky["study"]["agents"].append(mixed["sealed_stem"])
    with pytest.raises(ValueError, match="would remain"):
        evidence_export.apply_aliases(leaky, runs, {mixed["sealed_sha"]: "t-sealed.x.1"})
    safe = evidence_export.apply_aliases(doc, runs, {mixed["sealed_sha"]: "t-sealed.x.1"})
    assert not evidence_export.schema_errors(safe)
    assert evidence_export.rows_equal(evidence_export.aggregate(safe["runs"]), safe["rows"])


def test_push_rejects_a_sealed_safe_export_with_foreign_aliases(tmp_path, mixed):
    store = Store(tmp_path / "f" / "studies.db")
    store.register_set(SET, [mixed["sealed_sha"]])
    req = alias_request(mixed["dir"])
    aliases = {"runs": {r: f"run-{'a' * 15}{i}" for i, r in enumerate(mixed["sealed_runs"])},
               "scenarios": {mixed["sealed_sha"]: "t-sealed.x.1"}}
    assert req["runs"]
    export = build_export(mixed["dir"], keys.load_private(mixed["key"]), aliases)
    with pytest.raises(ValueError, match="cannot match"):
        store.ingest_study(mixed["dir"], mixed["pub"], export=export)
    store.close()


def test_cli_reveal_set_and_sealed_safe_export(tmp_path, mixed):
    from blackbox.cli import main

    db = tmp_path / "cli" / "studies.db"
    store = Store(db)
    store.register_set(SET, [mixed["sealed_sha"]])
    store.close()
    out = tmp_path / "export"
    assert main(["export", str(mixed["dir"]), "--key", str(mixed["key"]), "--out", str(out), "--sealed-safe",
                 "--db", str(db)]) == 0
    _assert_clean((out / "evidence.json").read_text(), mixed, "stella export --sealed-safe")
    assert evidence_export.verify_bundle(out)["all_checks_pass"]
    assert main(["export", str(mixed["dir"]), "--key", str(mixed["key"]), "--out", str(out), "--sealed-safe"]) == 2
    assert main(["reveal-set", "--name", "t-sealed", "--db", str(db), "--note", "doi"]) == 0
    assert main(["reveal-set", "--name", "nope", "--db", str(db)]) == 1
    store = Store(db)
    assert next(s for s in store.sets() if s["name"] == "t-sealed")["revealed_at"]
    store.close()
