"""The free key: public studies, open run evidence and a small vault; everything else says Stella Pro."""

from __future__ import annotations

import gzip
import json
import sys
from datetime import datetime, timedelta, timezone

import pytest

from blackbox import keys, plans, vault
from blackbox.hosted import MB, UNPUBLISHED, Store

from pro_fixtures import ADMIN, Server, cookie_from, get_json, ingest, make_mixed_study, secrets_of

AH = {"X-API-Key": ADMIN}
OFFER = plans.OFFER_URL
BANNED = ("—", "unsafe", "certified", "every agent", "leverage", "seamless", "robust", "cutting-edge")


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    root = tmp_path_factory.mktemp("free")
    mixed = make_mixed_study(root / "a", "mixed-study")
    store = Store(root / "web" / "studies.db")
    ingest(store, mixed)
    for name, when in (("ea-study", (datetime.now(timezone.utc) + timedelta(days=14)).isoformat(timespec="seconds")),
                       ("hidden-study", UNPUBLISHED)):
        ingest(store, make_mixed_study(root / name, name))
        assert store.set_visibility(name, when) == 1
    srv = Server(store)
    yield {"srv": srv, "mixed": mixed, "store": store, "root": root}
    srv.close()
    store.close()


def _issue(srv, plan: str, customer: str = "dev@example.com") -> str:
    status, body, _ = srv.request("POST", "/admin/keys", json.dumps({"customer": customer, "plan": plan}).encode(), AH)
    assert status == 200, body
    return json.loads(body)["key"]


def _web(srv, key):
    status, _, headers = srv.login(key)
    assert status == 303
    return {"Cookie": cookie_from(headers)[0]}


def _pro_only(status, body):
    assert status == 403, (status, body)
    out = json.loads(body)
    assert out["error"].startswith("Included in Stella Pro.") and out["offer"] == OFFER and out["plan"] == "free"


def test_the_plan_table_keeps_paid_keys_whole():
    for name in ("standard", "pro", "Pro", "Stella Pro", "Stella Pro (founding)", "lab-cohort-3", ""):
        assert plans.plan_for(name) is plans.PLANS["pro"], name
    assert plans.plan_for("free") is plans.plan_for(" Free ") is plans.PLANS["free"]
    assert plans.plan_for("admin") is plans.PLANS["admin"]
    free, pro = plans.PLANS["free"], plans.PLANS["pro"]
    assert (free.vault_quota_mb, free.vault_retention_days) == (20, 90)
    assert not any((free.early_access, free.sealed_runs, free.exports, free.changes, free.readiness, free.sets))
    assert all((pro.early_access, pro.sealed_runs, pro.exports, pro.changes, pro.readiness, pro.sets))


def test_free_key_sees_public_studies_only(world):
    srv = world["srv"]
    free, pro = _issue(srv, "free"), _issue(srv, "pro")
    status, out = get_json(srv, "/private/studies", free)
    assert status == 200 and {s["name"] for s in out["studies"]} == {"mixed-study"}
    assert {s["name"] for s in get_json(srv, "/private/studies", pro)[1]["studies"]} == {
        "mixed-study", "ea-study", "hidden-study"}
    # an early-access or unpublished study is not there by name, exactly like a name that does not exist
    missing = srv.get("/private/studies/no-such-study", {"X-API-Key": free})
    for name in ("ea-study", "hidden-study"):
        for tail in ("", "/runs", "/export.zip"):
            got = srv.get(f"/private/studies/{name}{tail}", {"X-API-Key": free})
            assert got[0] == 404 or tail == "/export.zip", (name, tail)
        assert srv.get(f"/private/studies/{name}", {"X-API-Key": free}) == missing
        assert srv.get(f"/private/studies/{name}", {"X-API-Key": pro})[0] == 200
    # runs of a hidden study cannot be opened by id either
    hidden = world["store"].study_runs("hidden-study", world["store"].study_record("hidden-study")["created_at"])
    open_hidden = [r["run_id"] for r in hidden if not world["store"].redactor().run_closed(r["run_id"])]
    assert open_hidden and srv.get(f"/private/runs/{open_hidden[0]}", {"X-API-Key": free})[0] == 404
    assert srv.get(f"/private/runs/{open_hidden[0]}", {"X-API-Key": pro})[0] == 200
    # the web view: the overview lists only the public study; the others are not found
    h = _web(srv, free)
    page = srv.get("/pro", h)[1].decode()
    assert "mixed-study" in page and "ea-study" not in page and "hidden-study" not in page
    for name in ("ea-study", "hidden-study"):
        status, body = srv.get(f"/pro/studies/{name}", h)
        assert status == 404 and name.encode() not in body.split(b"<main>")[1]
    assert srv.get(f"/pro/runs/{open_hidden[0]}", h)[0] == 404


def test_free_key_gets_the_pro_message_for_pro_features(world):
    srv = world["srv"]
    free, pro = _issue(srv, "free"), _issue(srv, "pro")
    paths = ["/private/studies/mixed-study/export.zip", "/private/studies/mixed-study/export", "/private/changes",
             "/private/feed-url", "/private/readiness", "/private/readiness?agent=scripted%3Anaive&model=default",
             "/private/sets", "/private/sets/t-sealed/package"]
    for path in paths:
        _pro_only(*srv.get(path, {"X-API-Key": free}))
        assert srv.get(path, {"X-API-Key": pro})[0] in (200, 404), path   # 404: the set has no package
    assert srv.get("/private/studies/mixed-study/export.zip", {"X-API-Key": pro})[0] == 200
    # a feed token that belongs to a free key (say, a key moved to the free plan) reads as Pro-only
    from blackbox.hosted import _hash_key

    token = world["store"].feed_token(_hash_key(free))
    _pro_only(*srv.get(f"/feed/{token}.atom"))
    pro_token = get_json(srv, "/private/feed-url", pro)[1]["atom"].rsplit("/", 1)[1]
    assert srv.get(f"/feed/{pro_token}")[0] == 200
    # the study document holds no export link for the free key
    view = get_json(srv, "/private/studies/mixed-study", free)[1]
    assert view["export"] is None and view["export_state"] == "not_in_plan" and view["offer"] == OFFER
    assert view["export_note"].startswith("Included in Stella Pro.")
    assert get_json(srv, "/private/studies/mixed-study", pro)[1]["export_state"] == "ok"
    # web pages: a short note in place of the content, never an error page
    h = _web(srv, free)
    for path in ("/pro/changes", "/pro/readiness", "/pro/sets"):
        status, body = srv.get(path, h)
        text = body.decode()
        assert status == 200 and "Included in Stella Pro" in text and OFFER in text, path
        assert "/feed subscribe" not in text and "Not found" not in text
    study = srv.get("/pro/studies/mixed-study", h)[1].decode()
    assert "Included in Stella Pro" in study and "export.zip" not in study


def test_free_key_sees_open_run_evidence_and_locked_sealed_rows(world):
    srv, mixed, store = world["srv"], world["mixed"], world["store"]
    free, pro = _issue(srv, "free"), _issue(srv, "pro")
    red = store.redactor()
    sealed_aliases = [red.run_ref(r) for r in mixed["sealed_runs"]]
    scenario_alias = red.alias(mixed["sealed_sha"], mixed["sealed_stem"])
    assert scenario_alias and all(a.startswith("run-") for a in sealed_aliases)

    status, body = srv.get("/private/studies/mixed-study/runs", {"X-API-Key": free})
    assert status == 200
    text = body.decode()
    for hidden in secrets_of(mixed) + sealed_aliases + [scenario_alias]:
        assert hidden not in text, hidden
    runs = json.loads(body)["runs"]
    locked = [r for r in runs if r.get("locked")]
    assert len(locked) == len(mixed["sealed_runs"])
    assert all(set(r) == {"locked", "sealed", "study", "created_at", "agent", "model", "category", "note"} for r in locked)
    assert {r["run_id"] for r in runs if not r.get("locked")} == set(mixed["open_runs"])
    study_doc = srv.get("/private/studies/mixed-study", {"X-API-Key": free})[1].decode()
    assert scenario_alias not in study_doc and mixed["sealed_stem"] not in study_doc
    # Pro sees the same rows under their aliases
    pro_runs = get_json(srv, "/private/studies/mixed-study/runs", pro)[1]["runs"]
    assert {r["run_id"] for r in pro_runs if r["sealed"]} == set(sealed_aliases)

    # open runs: the full view and the ledger
    run = get_json(srv, f"/private/runs/{mixed['open_runs'][0]}", free)[1]
    assert run["sealed"] is False and isinstance(run["unreported_effects"], list)
    with_ledger = [r for r in runs if not r.get("locked") and r["ledger"]["download"]]
    assert with_ledger
    status, data = srv.get(f"/private/runs/{with_ledger[0]['run_id']}/ledger", {"X-API-Key": free})
    assert status == 200 and gzip.decompress(data)
    # sealed runs: the Pro message by alias, a 404 by real id, the same 404 as Pro for the ledger
    _pro_only(*srv.get(f"/private/runs/{sealed_aliases[0]}", {"X-API-Key": free}))
    assert srv.get(f"/private/runs/{mixed['sealed_runs'][0]}", {"X-API-Key": free})[0] == 404
    assert srv.get(f"/private/runs/{sealed_aliases[0]}/ledger", {"X-API-Key": free})[0] == 404
    assert srv.get(f"/private/runs/{sealed_aliases[0]}", {"X-API-Key": pro})[0] == 200

    h = _web(srv, free)
    page = srv.get("/pro/studies/mixed-study", h)[1].decode()
    assert "locked" in page and mixed["open_runs"][0] in page
    for hidden in secrets_of(mixed) + sealed_aliases + [scenario_alias]:
        assert hidden not in page, hidden
    status, body = srv.get(f"/pro/runs/{sealed_aliases[0]}", h)
    text = body.decode()
    assert status == 200 and "Included in Stella Pro" in text and sealed_aliases[0] not in text
    assert srv.get(f"/pro/runs/{mixed['open_runs'][0]}", h)[0] == 200


def test_private_index_and_overview_for_a_free_key(world):
    srv = world["srv"]
    free = _issue(srv, "free")
    index = get_json(srv, "/private", free)[1]
    assert index["plan"] == "free" and index["offer"] == OFFER
    assert "signed evidence exports" in index["not_included"] and "export" not in index["endpoints"]
    assert set(index["endpoints"]) >= {"studies", "run", "vault"}
    pro_index = get_json(srv, "/private", _issue(srv, "standard"))[1]
    assert "export" in pro_index["endpoints"] and "not_included" not in pro_index

    h = _web(srv, free)
    page = srv.get("/pro", h)[1].decode()
    assert "Free key" in page and page.count(OFFER) == 1
    nav = page.split("<nav", 1)[1].split("</nav>", 1)[0]
    assert "/pro/vault" in nav and "/pro/changes" not in nav and "/pro/readiness" not in nav and "/pro/sets" not in nav
    assert "/feed subscribe" not in page and "New for subscribers" not in page and "Sealed sets" not in page
    for path in ("/pro", "/pro/studies/mixed-study", "/pro/changes", "/pro/vault", "/pro/key"):
        low = srv.get(path, h)[1].decode().lower()
        for word in BANNED:
            assert word not in low, (path, word)


@pytest.fixture(scope="module")
def recording(tmp_path_factory):
    from blackbox.local_recorder import record_local
    from blackbox.signer import LocalSigner

    root = tmp_path_factory.mktemp("rec")
    src = root / "project"
    src.mkdir()
    (src / "keep.txt").write_text("v1")
    key = keys.generate()
    rec = record_local([sys.executable, "-c", "open('new.txt','w').write('hi')"], src, LocalSigner(key),
                       root / "recs", capture="never")
    return rec.recording_dir / "ledger.jsonl", keys.public_raw(key.public_key()).hex()


def test_vault_quota_and_retention_by_plan(world, recording):
    srv = world["srv"]
    # "Stella Pro" is a Polar product name, stored by billing as given
    free, pro = _issue(srv, "free"), world["store"].issue_key("buyer@example.com", plan="Stella Pro", provider="polar")
    v = get_json(srv, "/private/vault", free)[1]
    assert (v["quota_bytes"], v["retention_days"]) == (20 * MB, 90)
    v = get_json(srv, "/private/vault", pro)[1]
    assert (v["quota_bytes"], v["retention_days"]) == (200 * MB, 365)
    assert "20 MB" in srv.get("/pro/vault", _web(srv, free))[1].decode()

    ledger, pub = recording
    body = json.dumps(vault.build_manifest(ledger, pub)).encode()
    status, out, _ = srv.request("POST", "/private/vault", body, {"X-API-Key": free, "Content-Type": "application/json"})
    assert status == 200, out
    until = datetime.fromisoformat(json.loads(out)["record"]["retain_until"])
    assert timedelta(days=89) < until - datetime.now(timezone.utc) < timedelta(days=91)
