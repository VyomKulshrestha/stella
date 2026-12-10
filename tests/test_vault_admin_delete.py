"""Deleting vault contents: the holder while the key works, the admin after it stops working."""

from __future__ import annotations

import json

import pytest

from blackbox.cli import main
from blackbox.hosted import Store, _hash_key

from pro_fixtures import ADMIN, Server
from test_key_delete import real_record

AH = {"X-API-Key": ADMIN}


@pytest.fixture
def server(tmp_path):
    store = Store(tmp_path / "v" / "studies.db")
    srv = Server(store)
    yield srv
    srv.close()
    store.close()


def _post(server, path, obj, headers=AH):
    status, body, _ = server.request("POST", path, json.dumps(obj).encode(), headers)
    return status, json.loads(body)


def test_self_serve_delete_still_works_for_an_active_key(server, tmp_path):
    key = server.store.issue_key("dev@example.com", plan="pro")
    record, contents = real_record(tmp_path)
    server.store.vault_put(_hash_key(key), record, contents, 365)
    other = server.store.issue_key("other@example.com", plan="pro")
    path = f"/private/vault/{record['id']}"
    assert server.request("DELETE", path, None, {"X-API-Key": other})[0] == 404   # not the owner
    status, body, _ = server.request("DELETE", path, None, {"X-API-Key": key})
    assert status == 200 and json.loads(body)["ok"] is True
    assert server.store.vault_get(record["id"])["contents_deleted_at"]
    assert server.get(f"/v/{record['id']}.json")[0] == 200


def test_admin_deletes_contents_after_the_key_stops_working(server, tmp_path, monkeypatch, capfd):
    store = server.store
    key = store.issue_key("dev@example.com", plan="pro")
    record, contents = real_record(tmp_path)
    vid = record["id"]
    store.vault_put(_hash_key(key), record, contents, 365)
    blob = store.db.execute("SELECT blob FROM vault WHERE id=?", (vid,)).fetchone()[0]
    store.revoke_key(key)
    # the holder can no longer delete
    assert server.request("DELETE", f"/private/vault/{vid}", None, {"X-API-Key": key})[0] == 402

    # admin only, and the id is checked
    for headers in ({}, {"X-API-Key": key}, {"X-API-Key": "wrong"}):
        assert server.request("POST", "/admin/vault/delete", json.dumps({"id": vid}).encode(), headers)[0] == 403
    for body in ({}, {"id": 5}, {"id": vid[:16]}, {"id": vid.upper()}):
        assert _post(server, "/admin/vault/delete", body)[0] == 400
    assert _post(server, "/admin/vault/delete", {"id": "0" * 64})[0] == 404

    monkeypatch.setenv("STELLA_ADMIN_KEY", ADMIN)
    url = f"http://127.0.0.1:{server.port}"
    capfd.readouterr()
    assert main(["vault-delete", f"{url}/v/{vid}", "--url", url]) == 0
    out = capfd.readouterr()
    assert "contents deleted" in out.out and f"vault contents deleted ({vid[:16]})" in out.err
    assert not (store.blob_dir / blob[:2] / blob).exists()
    rec = store.vault_get(vid)
    assert rec["contents_deleted_at"] and rec["owner"] == _hash_key(key)   # the record stays, still the holder's
    assert server.get(f"/v/{vid}")[0] == 200
    # again: nothing left to delete, said plainly
    assert main(["vault-delete", vid, "--url", url]) == 0 and "already deleted" in capfd.readouterr().out
    assert main(["vault-delete", "not-an-id", "--url", url]) == 1
    assert main(["vault-delete", "0" * 64, "--url", url]) == 1


def test_vault_delete_on_a_local_store(tmp_path, capsys):
    db = tmp_path / "local.db"
    store = Store(db)
    record, contents = real_record(tmp_path)
    store.vault_put("owner", record, contents, 365)
    store.close()
    assert main(["vault-delete", record["id"], "--db", str(db)]) == 0 and "contents deleted" in capsys.readouterr().out
    store = Store(db)
    assert store.vault_get(record["id"])["contents_deleted_at"]
    store.close()
