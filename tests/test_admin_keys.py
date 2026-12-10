"""Issuing, listing and revoking access keys over HTTP, as the admin."""

from __future__ import annotations

import json

import pytest

from blackbox.cli import main
from blackbox.hosted import Store

from pro_fixtures import ADMIN, Server, cookie_from

AH = {"X-API-Key": ADMIN}


@pytest.fixture
def server(tmp_path):
    store = Store(tmp_path / "k" / "studies.db")
    srv = Server(store)
    yield srv
    srv.close()
    store.close()


def _post(server, path, obj, headers=AH):
    raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    status, body, _ = server.request("POST", path, raw, headers)
    return status, json.loads(body)


def test_issue_opens_private_and_list_hides_the_raw_key(server):
    status, out = _post(server, "/admin/keys", {"customer": "Acme", "plan": "pro", "ref": "PO-17"})
    assert status == 200 and out["customer"] == "Acme" and out["plan"] == "pro" and out["ref"] == "PO-17"
    key = out["key"]
    assert server.get("/private", {"X-API-Key": key})[0] == 200

    status, body = server.get("/admin/keys", AH)
    assert status == 200 and key.encode() not in body
    rows = json.loads(body)
    row = next(r for r in rows if r["key_hash"] == out["key_hash"])
    assert row["customer"] == "Acme" and row["status"] == "active" and row["provider_ref"] == "PO-17"
    assert "key" not in row

    status, body = server.get("/admin/keys?active=1", AH)
    assert [r["key_hash"] for r in json.loads(body)] == [out["key_hash"]]


def test_revoke_by_token_and_by_hash_ends_the_key_and_its_sessions(server):
    first = _post(server, "/admin/keys", {"customer": "a"})[1]
    second = _post(server, "/admin/keys", {"customer": "b"})[1]
    other = _post(server, "/admin/keys", {"customer": "c"})[1]
    reference_status, reference_body = server.get("/private", {"X-API-Key": "stella_never-issued"})

    cookie = {}
    for key in (first["key"], second["key"]):
        status, _, headers = server.login(key)
        assert status == 303
        cookie[key] = {"Cookie": cookie_from(headers)[0]}
        assert server.get("/private", cookie[key])[0] == 200

    assert _post(server, "/admin/keys/revoke", {"token": first["key"]}) == (200, {"ok": True, "revoked": 1})
    assert _post(server, "/admin/keys/revoke", {"key_hash": second["key_hash"][:12]}) == (200, {"ok": True, "revoked": 1})
    assert _post(server, "/admin/keys/revoke", {"token": first["key"]}) == (200, {"ok": True, "revoked": 0})

    for key in (first["key"], second["key"]):
        # the same rejection any invalid key gets, with the key or with its old browser session
        assert server.get("/private", {"X-API-Key": key}) == (reference_status, reference_body)
        assert server.get("/private", cookie[key])[0] != 200
    assert server.store.db.execute("SELECT COUNT(*) FROM sessions WHERE key_hash IN (?,?)",
                                   (first["key_hash"], second["key_hash"])).fetchone()[0] == 0
    assert server.get("/private", {"X-API-Key": other["key"]})[0] == 200


def test_revoke_never_treats_input_as_a_pattern(server):
    out = _post(server, "/admin/keys", {"customer": "a"})[1]
    for body in ({"token": "%"}, {"token": "%%%%%%%%"}, {"key_hash": "%%%%%%%%"}, {"key_hash": "abc"}, {"key_hash": ""}):
        assert _post(server, "/admin/keys/revoke", body)[0] in (200, 400)
    assert server.get("/private", {"X-API-Key": out["key"]})[0] == 200


def test_only_the_admin_key_may_call_the_routes(server):
    issued = _post(server, "/admin/keys", {"customer": "a"})[1]["key"]
    asked = [("POST", "/admin/keys", b'{"customer": "x"}'), ("GET", "/admin/keys", None),
             ("POST", "/admin/keys/revoke", b'{"token": "stella_x"}')]
    reference = server.request("POST", "/admin/keys/replace", b'{"ref": "x"}')[:2]
    for headers in ({}, {"X-API-Key": issued}, {"X-API-Key": "wrong"}):
        assert server.request("POST", "/admin/keys/replace", b'{"ref": "x"}', headers)[:2] == reference
        for method, path, body in asked:
            status, out, _ = server.request(method, path, body, headers)
            assert (status, out) == (403, reference[1]), (method, path, headers)
    assert [r["customer"] for r in json.loads(server.get("/admin/keys", AH)[1])] == ["a"]
    assert server.get("/private", {"X-API-Key": issued})[0] == 200


@pytest.mark.parametrize("path,body", [
    ("/admin/keys", b"not json"), ("/admin/keys", b"[]"), ("/admin/keys", b"null"), ("/admin/keys", b"{}"),
    ("/admin/keys", b'{"customer": ""}'), ("/admin/keys", b'{"customer": 5}'),
    ("/admin/keys", b'{"customer": "a", "plan": 3}'), ("/admin/keys", b'{"customer": "a", "ref": []}'),
    ("/admin/keys/revoke", b"not json"), ("/admin/keys/revoke", b"null"), ("/admin/keys/revoke", b"{}"),
    ("/admin/keys/revoke", b'{"token": ""}'), ("/admin/keys/revoke", b'{"token": 7}'),
    ("/admin/keys/revoke", b'{"key_hash": "xyz"}'), ("/admin/keys/revoke", b'{"token": "a", "key_hash": "abcdef01"}'),
])
def test_bad_bodies_are_400(server, path, body):
    status, out, _ = server.request("POST", path, body, AH)
    assert status == 400 and "error" in json.loads(out)
    assert server.get("/admin/keys", AH)[1] == b"[]"


def test_the_raw_key_is_not_logged(server, capsys):
    key = _post(server, "/admin/keys", {"customer": "a"})[1]["key"]
    _post(server, "/admin/keys/revoke", {"token": key})
    seen = capsys.readouterr()
    assert key not in seen.out and key not in seen.err


def test_cli_over_http(server, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("STELLA_ADMIN_KEY", ADMIN)
    url = f"http://127.0.0.1:{server.port}"
    assert main(["issue-key", "--customer", "Acme", "--plan", "pro", "--url", url]) == 0
    key = next(line.strip() for line in capsys.readouterr().out.splitlines() if line.strip().startswith("stella_"))
    assert server.get("/private", {"X-API-Key": key})[0] == 200
    assert main(["keys", "--url", url]) == 0
    listing = capsys.readouterr().out
    assert "Acme" in listing and key not in listing
    assert main(["revoke-key", listing.split()[0], "--url", url]) == 0
    assert main(["revoke-key", key, "--url", url]) == 1
    assert server.get("/private", {"X-API-Key": key})[0] != 200
    monkeypatch.setenv("STELLA_ADMIN_KEY", "wrong")
    assert main(["keys", "--url", url]) == 1
    # --db keeps working on a local store
    db = tmp_path / "local.db"
    assert main(["issue-key", "--customer", "L", "--db", str(db)]) == 0
    assert main(["keys", "--db", str(db)]) == 0


def test_local_revoke_needs_an_exact_key_a_long_hash_prefix_or_an_exact_ref(tmp_path, capsys):
    db = tmp_path / "local.db"
    store = Store(db)
    keys = [store.issue_key(f"c{i}", provider_ref="PO-17" if i == 0 else None) for i in range(4)]
    hashes = [r["key_hash"] for r in sorted(store.list_keys(), key=lambda r: r["customer"])]
    store.close()

    def active() -> int:
        s = Store(db)
        n = len(s.list_keys(include_revoked=False))
        s.close()
        return n

    # empty, blank, short, wildcard and partial values revoke nothing and say what is accepted
    for token in ("", "   ", "a", hashes[1][:7], "%", "%%%%%%%%", "_" * 8, keys[1][:12], "PO-1", "stella_sk_"):
        assert main(["revoke-key", token, "--db", str(db)]) == 1, token
        assert "raw key" in capsys.readouterr().err
    assert active() == 4
    # an exact raw key, an 8-character hash prefix and an exact order ref each revoke that key only
    assert main(["revoke-key", keys[1], "--db", str(db)]) == 0 and active() == 3
    assert main(["revoke-key", hashes[2][:8], "--db", str(db)]) == 0 and active() == 2
    assert main(["revoke-key", "PO-17", "--db", str(db)]) == 0 and active() == 1
    s = Store(db)
    assert s.check_key(keys[3]) is not None and s.revoke_key("") == 0 and s.revoke_key("%") == 0
    assert s.find_active_keys("%%%%%%%%") == [] and s.find_active_keys("_" * 8) == []
    s.close()


@pytest.mark.parametrize("given,stored", [("free", "free"), ("FREE", "free"), (" Free ", "free"), ("pro", "pro"),
                                          ("Pro", "pro"), ("standard", "standard"), ("STANDARD", "standard"),
                                          ("lab", "lab"), ("Lab", "lab")])
def test_issue_accepts_the_four_plan_names_in_any_case(server, tmp_path, monkeypatch, capsys, given, stored):
    status, out = _post(server, "/admin/keys", {"customer": "a", "plan": given})
    assert status == 200 and out["plan"] == stored
    row = next(r for r in json.loads(server.get("/admin/keys", AH)[1]) if r["key_hash"] == out["key_hash"])
    assert row["plan"] == stored
    monkeypatch.setenv("STELLA_ADMIN_KEY", ADMIN)
    assert main(["issue-key", "--customer", "b", "--plan", given, "--url", f"http://127.0.0.1:{server.port}"]) == 0
    db = tmp_path / "local.db"
    assert main(["issue-key", "--customer", "c", "--plan", given, "--db", str(db)]) == 0
    s = Store(db)
    assert [r["plan"] for r in s.list_keys()] == [stored]
    s.close()
    plans_seen = {r["plan"] for r in json.loads(server.get("/admin/keys", AH)[1])}
    assert plans_seen == {stored}


def test_issue_refuses_a_typo_unless_overridden(server, tmp_path, monkeypatch, capsys):
    for typo in ("fre", "Pr0", "free key", "Stella Pro"):
        status, out = _post(server, "/admin/keys", {"customer": "a", "plan": typo})
        assert status == 400 and out["accepted"] == ["free", "pro", "standard", "lab"]
        assert all(name in out["error"] for name in ("free", "pro", "standard", "lab", "custom"))
    assert _post(server, "/admin/keys", {"customer": "a", "plan": "fre", "custom_plan": "yes"})[0] == 400
    assert server.get("/admin/keys", AH)[1] == b"[]"

    monkeypatch.setenv("STELLA_ADMIN_KEY", ADMIN)
    url = f"http://127.0.0.1:{server.port}"
    db = tmp_path / "local.db"
    for target in (["--url", url], ["--db", str(db)]):
        capsys.readouterr()
        assert main(["issue-key", "--customer", "a", "--plan", "fre", *target]) == 1
        err = capsys.readouterr().err
        assert "unknown plan 'fre'" in err and "free, pro, standard, lab" in err and "--custom-plan" in err
    assert server.get("/admin/keys", AH)[1] == b"[]" and Store(db).list_keys() == []

    # the explicit override issues the name as given (a paid plan: full Pro access)
    status, out = _post(server, "/admin/keys", {"customer": "a", "plan": "Partner Q1", "custom_plan": True})
    assert status == 200 and out["plan"] == "Partner Q1"
    assert server.get("/private/changes", {"X-API-Key": out["key"]})[0] == 200
    assert main(["issue-key", "--customer", "b", "--plan", "Partner Q2", "--custom-plan", "--url", url]) == 0
    assert main(["issue-key", "--customer", "c", "--plan", "Partner Q3", "--custom-plan", "--db", str(db)]) == 0
    assert {r["plan"] for r in json.loads(server.get("/admin/keys", AH)[1])} == {"Partner Q1", "Partner Q2"}
    s = Store(db)
    assert [r["plan"] for r in s.list_keys()] == ["Partner Q3"]
    s.close()
