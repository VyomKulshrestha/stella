"""Retention on a timer: vault contents past their date and expired sessions go without an upload or restart."""

from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone

from blackbox.hosted import RETENTION_INTERVAL, RetentionSweeper, Store, _hash_key, serve


class FakeClock:
    def __init__(self, start: datetime):
        self.now = start
        self.lock = threading.Lock()

    def __call__(self) -> datetime:
        with self.lock:
            return self.now

    def advance(self, **kw) -> None:
        with self.lock:
            self.now += timedelta(**kw)


def _setup(store: Store) -> tuple[str, str]:
    key = store.issue_key("dev@example.com", plan="free")
    store.vault_put(_hash_key(key), {"id": "a" * 64, "mode": "digest"}, b"kept 90 days", 90)
    store.vault_put(_hash_key(key), {"id": "b" * 64, "mode": "digest"}, b"kept 365 days", 365)
    token = store.create_session(_hash_key(key), days=30)
    return key, token


def test_a_pass_drops_what_is_due_and_nothing_else(tmp_path):
    store = Store(tmp_path / "s.db")
    key, token = _setup(store)
    clock = FakeClock(datetime.now(timezone.utc))
    sweeper = RetentionSweeper(store, clock=clock)
    assert sweeper.sweep() == {"recordings": 0, "sessions": 0}
    clock.advance(days=31)
    assert sweeper.sweep() == {"recordings": 0, "sessions": 1}
    assert store.db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    clock.advance(days=60)                                 # 91 days on
    assert sweeper.sweep() == {"recordings": 1, "sessions": 0}
    assert store.vault_get("a" * 64)["contents_deleted_at"] and not store.vault_get("b" * 64)["contents_deleted_at"]
    assert store.vault_get("a" * 64)["id"] == "a" * 64   # the integrity record stays
    clock.advance(days=300)
    assert sweeper.sweep()["recordings"] == 1 and store.vault_usage(_hash_key(key)) == 0
    store.close()


def test_the_interval_is_at_most_an_hour():
    store = Store()
    assert RetentionSweeper(store, interval=86400).interval == RETENTION_INTERVAL == 3600
    assert RetentionSweeper(store, interval=60).interval == 60
    store.close()


def test_the_server_runs_retention_on_a_timer_and_stops_with_it(tmp_path):
    store = Store(tmp_path / "s.db")
    _setup(store)
    clock = FakeClock(datetime.now(timezone.utc))
    srv = serve(store, port=0, retention_interval=0.02, clock=clock)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        assert srv.sweeper.thread.is_alive()
        time.sleep(0.1)
        assert not store.vault_get("a" * 64)["contents_deleted_at"]     # nothing due yet
        clock.advance(days=400)                                        # no upload, no restart
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not store.vault_get("b" * 64)["contents_deleted_at"]:
            time.sleep(0.02)
        assert store.vault_get("a" * 64)["contents_deleted_at"] and store.vault_get("b" * 64)["contents_deleted_at"]
        assert store.db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    finally:
        srv.shutdown()
        srv.server_close()
    assert not srv.sweeper.thread.is_alive()
    store.close()


def test_a_failed_pass_does_not_end_the_timer(tmp_path, capfd):
    store = Store(tmp_path / "s.db")
    calls = []

    def flaky(now=None):
        calls.append(now)
        if len(calls) == 1:
            raise RuntimeError("database is locked")
        return 0

    store.vault_purge = flaky
    sweeper = RetentionSweeper(store, interval=0.01).start()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and len(calls) < 3:
        time.sleep(0.01)
    sweeper.stop()
    assert len(calls) >= 3 and not sweeper.thread.is_alive()
    assert "retention: pass failed (RuntimeError)" in capfd.readouterr().err
    store.close()
