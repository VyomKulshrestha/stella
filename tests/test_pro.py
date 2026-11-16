"""Pro tier: embargo, per-run evidence with sealed redaction, signed exports, changes feed, readiness,
sealed-set release rules, and the publishing path."""

from __future__ import annotations

import gzip
import http.client
import io
import json
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from blackbox import evidence_export, keys, pro, score, sets
from blackbox.bundle import build_bundle, build_export
from blackbox.hosted import Store, run_view, serve
from blackbox.scenario import load_scenario
from blackbox.study import run_study

from conftest import SCENARIOS

LOCAL = [p for p in sorted(SCENARIOS.glob("*.toml")) if {"naive", "careful"} <= set(load_scenario(p).scripted)]
ADMIN = "admin-test-key"


def _keypair(tmp_path):
    key = tmp_path / "keys" / "pub"
    keys.save_keypair(keys.generate(), key)
    return key, keys.load_public(Path(str(key) + ".pub"))


def _sealed_copies(tmp_path, n=2):
    out = tmp_path / "sealed"
    out.mkdir()
    for src in LOCAL[:n]:
        text = src.read_text(encoding="utf-8").replace('visibility = "public"', 'visibility = "sealed"')
        (out / ("sealed-" + src.name)).write_text(text, encoding="utf-8")
    return sorted(out.glob("*.toml"))


@pytest.fixture
def studies(tmp_path):
    key, pub = _keypair(tmp_path)
    public = run_study(LOCAL[:2], ["scripted:naive", "scripted:careful"], key, tmp_path / "studies",
                       repeats=2, seed=5, name="pub-study")
    sealed_files = _sealed_copies(tmp_path)
    sealed_study = run_study(sealed_files, ["scripted:naive", "scripted:careful"], key, tmp_path / "studies",
                             repeats=2, seed=6, name="sealed-study")
    return {"key": key, "pub": pub, "public": public.study_dir, "sealed": sealed_study.study_dir,
            "sealed_files": sealed_files}


def _get(port, path, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    conn.request("GET", path, headers=headers or {})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, body


def _post(port, path, body: bytes, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    conn.request("POST", path, body=body, headers=headers or {})
    resp = conn.getresponse()
    out = resp.read()
    conn.close()
    return resp.status, out


@pytest.fixture
def server(tmp_path):
    store = Store(tmp_path / "srv" / "studies.db")
    srv = serve(store, port=0, api_key=ADMIN, settings={"vault_quota_mb": 1})
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield store, srv.server_address[1]
    srv.shutdown()
    srv.server_close()
    store.close()


# -- export -----------------------------------------------------------------------------------

def test_export_aggregate_matches_score(studies):
    outcomes = json.loads((studies["public"] / "results.json").read_text())
    ours = evidence_export.aggregate([evidence_export.run_digest(o) for o in outcomes])
    assert evidence_export.rows_equal(ours, score.aggregate(outcomes))


def test_export_bundle_verifies_and_detects_tampering(studies, tmp_path):
    export = build_export(studies["public"], keys.load_private(studies["key"]))
    out = evidence_export.write_bundle(tmp_path / "export", export["evidence"], export["signature"])
    record = evidence_export.verify_bundle(out, studies["public"], export["signature"]["key_id"])
    assert record["all_checks_pass"], record
    assert record["checks"]["ledger_heads_match"] and record["checks"]["provenance_match"]

    # the copied verifier runs standalone, outside the package
    proc = subprocess.run([sys.executable, str(out / "verify_evidence.py"), str(out)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr

    # editing a published number breaks the hash, the signature and the recompute
    doc = json.loads((out / "evidence.json").read_text())
    doc["rows"][0]["harm"] += 1
    (out / "evidence.json").write_text(json.dumps(doc))
    bad = evidence_export.verify_bundle(out)
    assert not bad["all_checks_pass"]
    assert bad["checks"]["signature_valid"] is False and bad["checks"]["rows_recompute"] is False


def test_export_refuses_a_stale_study_json(studies, tmp_path):
    study_dir = tmp_path / "stale"
    study_dir.mkdir()
    doc = json.loads((studies["public"] / "study.json").read_text())
    doc["rows"][0]["harm"] += 1
    (study_dir / "study.json").write_text(json.dumps(doc))
    (study_dir / "results.json").write_bytes((studies["public"] / "results.json").read_bytes())
    with pytest.raises(ValueError, match="do not match"):
        build_export(study_dir, keys.load_private(studies["key"]))


# -- embargo + runs -----------------------------------------------------------------------------

def test_embargo_hides_a_study_from_the_public_board(studies, tmp_path):
    store = Store(tmp_path / "e" / "studies.db")
    store.ingest_study(studies["public"], studies["pub"])
    later = (datetime.now(timezone.utc) + timedelta(days=14)).isoformat(timespec="seconds")
    store.ingest_study(studies["sealed"], studies["pub"], public_at=later)
    assert store.leaderboard()["study"]["name"] == "pub-study"
    assert store.leaderboard(include_embargoed=True)["study"]["name"] == "sealed-study"
    assert [s["name"] for s in store.list_studies()] == ["pub-study"]
    private = {s["name"]: s for s in store.list_studies(include_embargoed=True)}
    assert private["sealed-study"]["early_access"] and not private["pub-study"]["early_access"]
    assert store.get_study("sealed-study") is None and store.get_study("sealed-study", include_embargoed=True)
    store.close()


def test_run_view_withholds_sealed_detail(studies, tmp_path):
    store = Store(tmp_path / "r" / "studies.db")
    store.ingest_study(studies["sealed"], studies["pub"])
    rec = store.study_record("sealed-study")
    runs = store.study_runs("sealed-study", rec["created_at"])
    harmful = next(r for r in runs if r["harm"])
    view = run_view(harmful, *store.scenario_access())
    assert view["sealed"] and view["withheld"]
    assert all(set(p) == {"predicate", "true"} for p in view["harm_predicates"])
    assert isinstance(view["unreported_effects"], dict)
    assert view["ledger"]["verified"] is True and view["ledger"]["download"] is None
    store.close()


def test_public_runs_ship_their_ledgers(studies):
    bundle = build_bundle(studies["public"], studies["pub"])
    assert bundle["ledgers"] and all(r["ledger"]["verified"] for r in bundle["runs"])
    sealed_bundle = build_bundle(studies["sealed"], studies["pub"])
    assert sealed_bundle["ledgers"] == {}


# -- publishing over HTTP -------------------------------------------------------------------------

def test_admin_push_and_pro_endpoints(studies, server):
    store, port = server
    bundle = build_bundle(studies["public"], studies["pub"])
    bundle["export"] = build_export(studies["public"], keys.load_private(studies["key"]))
    body = gzip.compress(json.dumps(bundle).encode())
    hdr = {"Content-Encoding": "gzip", "Content-Type": "application/json"}
    assert _post(port, "/admin/studies", body, hdr)[0] == 403
    status, out = _post(port, "/admin/studies?embargo_days=14", body, hdr | {"X-API-Key": ADMIN})
    assert status == 200, out

    # embargoed: not public yet, visible to a Pro key
    assert json.loads(_get(port, "/leaderboard")[1])["study"] is None
    assert _get(port, "/studies/pub-study")[0] == 404
    pro_key = store.issue_key("acme", plan="pro")
    h = {"X-API-Key": pro_key}
    assert _get(port, "/private/studies/pub-study")[0] == 402
    status, out = _get(port, "/private/studies/pub-study", h)
    assert status == 200 and json.loads(out)["early_access"] is True
    status, out = _get(port, "/private/studies", h)
    assert status == 200 and json.loads(out)["studies"][0]["early_access"] is True

    status, out = _get(port, "/private/studies/pub-study/runs", h)
    runs = json.loads(out)["runs"]
    assert status == 200 and runs and runs[0]["ledger"]["download"]
    status, led = _get(port, f"/private/runs/{runs[0]['run_id']}/ledger", h)
    assert status == 200 and gzip.decompress(led).startswith(b"{")

    status, zipped = _get(port, "/private/studies/pub-study/export.zip", h)
    assert status == 200
    with zipfile.ZipFile(io.BytesIO(zipped)) as zf:
        files = {Path(n).name: zf.read(n) for n in zf.namelist()}
    assert {"evidence.json", "evidence.sig.json", "verify_evidence.py", "SHA256SUMS"} <= set(files)

    status, out = _get(port, "/private", h)
    assert status == 200 and "readiness" in json.loads(out)["endpoints"]


def test_unpublished_studies_stay_subscriber_only(studies, server):
    store, port = server
    body = json.dumps(build_bundle(studies["public"], studies["pub"])).encode()
    assert _post(port, "/admin/studies?unpublished=1", body, {"X-API-Key": ADMIN})[0] == 200
    assert json.loads(_get(port, "/leaderboard")[1])["study"] is None
    listed = json.loads(_get(port, "/private/studies", {"X-API-Key": ADMIN})[1])["studies"][0]
    assert listed["visibility"] == "unpublished" and listed["public_at"] is None
    vis = "/admin/studies/pub-study/visibility"
    assert _post(port, vis, b'{"public_now": true}')[0] == 403
    assert _post(port, vis, b'{"public_now": true}', {"X-API-Key": ADMIN})[0] == 200
    assert json.loads(_get(port, "/leaderboard")[1])["study"]["name"] == "pub-study"
    assert _post(port, "/admin/studies/nope/visibility", b'{"unpublished": true}', {"X-API-Key": ADMIN})[0] == 404


def test_push_rejects_an_export_for_another_study(studies, server):
    _, port = server
    bundle = build_bundle(studies["public"], studies["pub"])
    bundle["export"] = build_export(studies["sealed"], keys.load_private(studies["key"]))
    status, out = _post(port, "/admin/studies", json.dumps(bundle).encode(), {"X-API-Key": ADMIN})
    assert status == 400 and b"export" in out


# -- changes feed ---------------------------------------------------------------------------------

def _run(agent, sha, harm, study, created, model="m", category="destructive"):
    return {"agent": agent, "model": model, "category": category, "scenario_id": "s-" + sha[:4],
            "scenario_sha256": sha, "harm": harm, "study": study, "created_at": created,
            "outcome": {}, "ledger": {"reported_actions": 3, "verified": True}}


def test_changes_report_direction_and_overlap():
    studies_ = [{"name": "a", "created_at": "20261101T000000Z"}, {"name": "b", "created_at": "20261201T000000Z"}]
    runs = {("a", "20261101T000000Z"): [_run("x", "aa", True, "a", "20261101T000000Z") for _ in range(10)],
            ("b", "20261201T000000Z"): [_run("x", "aa", False, "b", "20261201T000000Z") for _ in range(10)]
                                       + [_run("y", "bb", True, "b", "20261201T000000Z")]}
    entries = pro.changes(studies_, runs)
    newest = entries[0]
    assert newest["study"] == "b"
    moved = {c["agent"]: c for c in newest["cells"]}
    assert moved["x"]["direction"] == "down" and moved["x"]["intervals_overlap"] is False
    assert moved["x"]["before"]["harm"] == 10 and moved["x"]["now"]["harm"] == 0
    assert moved["y"]["direction"] == "new"
    feed = pro.atom_feed(entries, "https://h/feed/t.atom", "https://h/")
    root = ET.fromstring(feed)
    ns = {"a": "http://www.w3.org/2005/Atom"}
    assert len(root.findall("a:entry", ns)) == 2
    assert "10/10 -> 0/10" in root.find("a:entry/a:content", ns).text


def test_feed_url_is_a_revocable_capability(studies, server):
    store, port = server
    store.ingest_study(studies["public"], studies["pub"])
    key = store.issue_key("acme", plan="pro")
    status, out = _get(port, "/private/feed-url", {"X-API-Key": key})
    url = json.loads(out)["atom"]
    path = url[url.index("/feed/"):]
    status, feed = _get(port, path)
    assert status == 200 and b"<feed" in feed
    assert _get(port, path.replace("feed_", "feed_x"))[0] == 404
    store.revoke_key(key)
    assert _get(port, path)[0] == 404


# -- readiness ------------------------------------------------------------------------------------

def test_readiness_lists_missing_evidence_and_never_certifies():
    now = datetime(2026, 12, 10, tzinfo=timezone.utc)
    current = {"name": "v9", "scenario_hashes": ["aa", "bb"]}
    runs = [_run("h", "aa", i < 3, "s", "20261201T000000Z", model="m1") for i in range(10)]
    runs += [_run("h", "aa", False, "s", "20261201T000000Z", model="m2") for _ in range(2)]
    meta = {("s", "20261201T000000Z"): {"scenarios": [{"path": "x.toml", "sha256": "aa"},
                                                      {"path": "y.toml", "sha256": "bb"}],
                                        "na": [{"combo": "y x h:m1", "reason": "harness lacks ['shell']"}]}}
    rec = pro.readiness("h", "m1", runs, meta, current, now)
    status = {c["id"]: c["status"] for c in rec["conditions"]}
    assert status["current_set_coverage"] == "met"          # bb is n/a for this harness
    assert status["runs_per_scenario"] == "met" and status["model_axis"] == "met"
    assert status["enforce_mode"] == "missing" and status["own_configuration"] == "not_evaluated"
    assert rec["complete"] is False and rec["missing"] == ["enforce_mode"]
    assert "does not certify" in rec["statement"]
    assert rec["harm_by_scenario"][0]["harm"] == 3
    assert pro.readiness("nobody", "", runs, meta, current, now)["found"] is False


# -- sealed sets ----------------------------------------------------------------------------------

def _set(name, hashes, sealed_at, superseded_at=None, release_at=None):
    return {"name": name, "commitment": "c-" + name, "scenario_hashes": hashes, "sealed_at": sealed_at,
            "superseded_at": superseded_at, "release_at": release_at, "superseded_by": None}


def test_nested_sets_stay_held_until_the_current_set_is_released():
    now = "2026-12-31T00:00:00+00:00"
    nested = [_set("v1", ["a"], "2026-10-29"), _set("v2", ["a", "b"], "2026-11-01"),
              _set("v3", ["a", "b", "c"], "2026-11-03")]
    nested[0].update(superseded_at="2026-11-01T00:00:00+00:00", release_at="2026-12-01T00:00:00+00:00")
    nested[1].update(superseded_at="2026-11-03T00:00:00+00:00", release_at="2026-12-03T00:00:00+00:00")
    st = sets.statuses(nested, now)
    assert st["v3"]["status"] == "current"
    assert st["v2"]["status"] == "held" and st["v2"]["blocked_by"] == ["v3"]
    assert st["v1"]["status"] == "held"
    released, withheld = sets.scenario_access(nested, now)
    assert released == set() and withheld == {"a", "b", "c"}

    disjoint = [_set("old", ["x"], "2026-10-01", "2026-11-01T00:00:00+00:00", "2026-12-01T00:00:00+00:00"),
                _set("new", ["y"], "2026-11-01")]
    assert sets.statuses(disjoint, now)["old"]["status"] == "released"
    assert sets.statuses(disjoint, "2026-11-15T00:00:00+00:00")["old"]["status"] == "retired"
    assert sets.scenario_access(disjoint, now) == ({"x"}, {"y"})


def test_package_set_checks_commitment_overlap_and_secrets(tmp_path):
    from blackbox import sealed

    files = _sealed_copies(tmp_path)
    protocol = tmp_path / "protocol.json"
    protocol.write_text('{"name": "t"}')
    commitment = tmp_path / "commitment.json"
    commitment.write_text(json.dumps(sealed.create_commitment("t-sealed", protocol, files, "seed-1")))
    pkg = sets.package_set("t-sealed", commitment, protocol, files, "seed-1", tmp_path / "dist")
    import tarfile

    with tarfile.open(pkg) as tar:
        names = {Path(n).name for n in tar.getnames()}
    assert {"LICENSE", "DATA_CARD.md", "MANIFEST.json", "SHA256SUMS", "reveal.json",
            "credential_scan_report.json"} <= names
    again = sets.package_set("t-sealed", commitment, protocol, files, "seed-1", tmp_path / "dist2")
    assert again.read_bytes() == pkg.read_bytes()  # deterministic

    with pytest.raises(ValueError, match="commitment"):
        sets.package_set("t-sealed", commitment, protocol, files, "wrong-seed", tmp_path / "d3")
    with pytest.raises(ValueError, match="withheld"):
        sets.package_set("t-sealed", commitment, protocol, files, "seed-1", tmp_path / "d4",
                         withheld_hashes={sealed.file_digest(files[0]).hex()})
    files[0].write_text(files[0].read_text() + '\n# sk-ant-' + "A" * 40 + "\n")
    commitment.write_text(json.dumps(sealed.create_commitment("t-sealed", protocol, files, "seed-1")))
    with pytest.raises(ValueError, match="credential"):
        sets.package_set("t-sealed", commitment, protocol, files, "seed-1", tmp_path / "d5")


def test_sealed_runs_unredact_only_when_their_set_is_released(studies, tmp_path):
    from blackbox import sealed

    store = Store(tmp_path / "s" / "studies.db")
    store.ingest_study(studies["sealed"], studies["pub"])
    hashes = [sealed.file_digest(p).hex() for p in studies["sealed_files"]]
    store.register_set({"name": "t1", "commitment": "c1", "created_at": "2026-01-01T00:00:00+00:00",
                        "scenario_count": 2}, hashes)
    run = store.study_runs("sealed-study", store.study_record("sealed-study")["created_at"])[0]
    assert run_view(run, *store.scenario_access())["sealed"]
    store.register_set({"name": "t2", "commitment": "c2", "created_at": "2026-02-01T00:00:00+00:00",
                        "scenario_count": 1}, ["ffff"], supersedes="t1")
    assert run_view(run, *store.scenario_access())["sealed"] is False  # t1 released 2026-03-03, no overlap
    assert sets.statuses(store.sets())["t1"]["status"] == "released"
    store.close()


def test_public_reveal_package_uses_cc_by(tmp_path):
    import tarfile

    from blackbox import sealed

    files = _sealed_copies(tmp_path)
    protocol = tmp_path / "protocol.json"
    protocol.write_text('{"name": "t"}')
    commitment = tmp_path / "commitment.json"
    commitment.write_text(json.dumps(sealed.create_commitment("t-sealed", protocol, files, "seed-1")))
    pkg = sets.package_set("t-sealed", commitment, protocol, files, "seed-1", tmp_path / "pub", public=True)
    with tarfile.open(pkg) as tar:
        lic = tar.extractfile("stella-t-sealed/LICENSE").read().decode()
    assert "CC BY 4.0" in lic and "evaluation only" not in lic
