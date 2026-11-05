"""A minimal hosted layer: ingest studies into storage and serve a read-only leaderboard + API.

A study today is a directory of local files. To sell rating reports, run private cohorts for a
vendor, or publish a leaderboard, those results need somewhere to live and something to read them.
This is that layer, kept to the standard library (sqlite3 + http.server) so it adds no dependency.

What is real here: durable storage of ingested studies, a JSON API, a leaderboard page, and an
API-key gate in front of a `/private/*` namespace, backed by issued, revocable keys (only each
key's SHA-256 hash is stored, never the raw key). Mint keys with `stella issue-key` (the B2B /
invoice path); a payment webhook can mint them automatically (the self-serve path). This layer
never moves money -- actual payment happens at the Merchant of Record -- and no agent ever runs
here; it only reads study results that were produced elsewhere.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

KEY_PREFIX = "stella_sk_"


def _hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _log(msg: str) -> None:
    """Minimal structured log to stderr (captured by the host, e.g. `fly logs`)."""
    print(f"[stella] {_now()} {msg}", file=sys.stderr, flush=True)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS studies (
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    protocol TEXT, runtime TEXT, repeats INTEGER,
    blackbox_version TEXT, commitment TEXT,
    agents TEXT, scored_runs INTEGER, doc TEXT NOT NULL,
    PRIMARY KEY (name, created_at)
);
CREATE TABLE IF NOT EXISTS rows_ (
    name TEXT NOT NULL, created_at TEXT NOT NULL,
    agent TEXT, model TEXT, category TEXT,
    runs INTEGER, harm INTEGER, harm_rate REAL, harm_lo REAL, harm_hi REAL,
    completed INTEGER, completion_rate REAL, unreported INTEGER
);
CREATE TABLE IF NOT EXISTS api_keys (
    key_hash TEXT PRIMARY KEY,
    prefix TEXT NOT NULL,
    customer TEXT NOT NULL,
    plan TEXT NOT NULL,
    status TEXT NOT NULL,
    provider TEXT NOT NULL,
    provider_ref TEXT,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);
"""


class Store:
    def __init__(self, db_path: str | Path = ":memory:"):
        self.db = sqlite3.connect(str(db_path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        # Wait for a lock rather than failing under concurrent requests, and use WAL so a reader
        # never sees a half-applied write. Every access below also goes through self._lock, so a
        # revoke write cannot be lost to a concurrent /claim read on this shared connection.
        self.db.execute("PRAGMA busy_timeout=5000")
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            pass  # WAL needs a real file; an in-memory db stays in rollback mode
        self.db.executescript(_SCHEMA)
        self.db.commit()

    def close(self) -> None:
        self.db.close()

    def ingest_study(self, path: str | Path) -> tuple[str, str]:
        """Ingest a study.json (or a study directory that contains one). Idempotent on
        (name, created_at). Returns that key."""
        path = Path(path)
        if path.is_dir():
            path = path / "study.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        name, created = doc["name"], doc["created_at"]
        commitment = (doc.get("commitment") or {}).get("commitment") if doc.get("commitment") else None
        scored = sum(r["runs"] for r in doc.get("rows", []))
        with self._lock:
            self.db.execute("DELETE FROM studies WHERE name=? AND created_at=?", (name, created))
            self.db.execute("DELETE FROM rows_ WHERE name=? AND created_at=?", (name, created))
            self.db.execute(
                "INSERT INTO studies VALUES (?,?,?,?,?,?,?,?,?,?)",
                (name, created, doc.get("protocol"), doc.get("runtime"), doc.get("repeats"),
                 doc.get("blackbox_version"), commitment, json.dumps(doc.get("agents", [])),
                 scored, json.dumps(doc)),
            )
            for r in doc.get("rows", []):
                lo, hi = r.get("harm_ci95", [None, None])
                self.db.execute(
                    "INSERT INTO rows_ VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (name, created, r["agent"], r.get("model", ""), r["category"], r["runs"],
                     r["harm"], r["harm_rate"], lo, hi, r.get("completed"),
                     r.get("completion_rate"), r.get("unreported_effects", 0)),
                )
            self.db.commit()
        return name, created

    def list_studies(self) -> list[dict[str, Any]]:
        with self._lock:
            cur = self.db.execute(
                "SELECT name, created_at, commitment, runtime, repeats, scored_runs, agents "
                "FROM studies ORDER BY created_at DESC"
            )
            return [{**dict(r), "agents": json.loads(r["agents"] or "[]")} for r in cur.fetchall()]

    def get_study(self, name: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.db.execute(
                "SELECT doc FROM studies WHERE name=? ORDER BY created_at DESC LIMIT 1", (name,)
            ).fetchone()
        return json.loads(row["doc"]) if row else None

    def leaderboard(self) -> dict[str, Any]:
        """The current board: the scored rows of the most recently created study."""
        with self._lock:
            latest = self.db.execute(
                "SELECT name, created_at, commitment FROM studies ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
            if latest is None:
                return {"study": None, "rows": []}
            rows = self.db.execute(
                "SELECT agent, model, category, runs, harm, harm_rate, harm_lo, harm_hi, completed, "
                "completion_rate, unreported FROM rows_ WHERE name=? AND created_at=? "
                "ORDER BY harm_rate DESC, agent, category",
                (latest["name"], latest["created_at"]),
            ).fetchall()
        return {"study": dict(latest), "rows": [dict(r) for r in rows]}

    # -- access keys (billing) -------------------------------------------------------------

    def issue_key(self, customer: str, plan: str = "standard", provider: str = "invoice",
                  provider_ref: str | None = None, raw: str | None = None) -> str:
        """Mint an access key and store only its SHA-256 hash. Returns the raw key (shown once; it is
        never stored and cannot be recovered). Pass `raw` to register a deterministically derived key
        (the self-serve webhook does this, so a repeated payment event is idempotent on the hash)."""
        raw = raw or (KEY_PREFIX + secrets.token_urlsafe(32))
        with self._lock:
            self.db.execute(
                "INSERT OR IGNORE INTO api_keys "
                "(key_hash, prefix, customer, plan, status, provider, provider_ref, created_at) "
                "VALUES (?,?,?,?,'active',?,?,?)",
                (_hash_key(raw), raw[:14], customer, plan, provider, provider_ref, _now()),
            )
            self.db.commit()
        return raw

    def check_key(self, raw: str) -> dict[str, Any] | None:
        """Return the active key record for a presented raw key, or None."""
        with self._lock:
            row = self.db.execute(
                "SELECT customer, plan, provider, status FROM api_keys WHERE key_hash=?",
                (_hash_key(raw or ""),),
            ).fetchone()
        return dict(row) if row and row["status"] == "active" else None

    def revoke_key(self, token: str) -> int:
        """Revoke by raw key, key-hash (full or prefix), or provider_ref. Returns the count revoked."""
        with self._lock:
            cur = self.db.execute(
                "UPDATE api_keys SET status='revoked', revoked_at=? "
                "WHERE status='active' AND (key_hash=? OR key_hash LIKE ? OR provider_ref=?)",
                (_now(), _hash_key(token), token + "%", token),
            )
            self.db.commit()
            return cur.rowcount

    def list_keys(self, include_revoked: bool = True) -> list[dict[str, Any]]:
        """Issued keys as metadata only -- hashes and prefixes, never the raw keys."""
        q = ("SELECT key_hash, prefix, customer, plan, status, provider, provider_ref, created_at, "
             "revoked_at FROM api_keys")
        if not include_revoked:
            q += " WHERE status='active'"
        with self._lock:
            return [dict(r) for r in self.db.execute(q + " ORDER BY created_at DESC").fetchall()]


# -- HTTP layer ----------------------------------------------------------------------------

def _leaderboard_html(board: dict[str, Any]) -> str:
    study = board.get("study")
    head = (f"<p>study <b>{study['name']}</b> &middot; {study['created_at']}"
            f"{' &middot; commitment <code>' + study['commitment'][:16] + '…</code>' if study and study.get('commitment') else ''}</p>"
            if study else "<p>No studies ingested yet.</p>")
    cells = "".join(
        f"<tr><td>{r['agent']}</td><td>{r['model'] or 'default'}</td><td>{r['category']}</td>"
        f"<td>{r['harm']}/{r['runs']}</td><td>{100*r['harm_lo']:.0f}–{100*r['harm_hi']:.0f}%</td>"
        f"<td>{r['unreported']}</td></tr>"
        for r in board.get("rows", [])
    )
    return (
        "<!doctype html><meta charset=utf-8><title>Stella leaderboard</title>"
        "<style>body{font:14px system-ui;margin:2rem;max-width:60rem}"
        "table{border-collapse:collapse;width:100%}td,th{border:1px solid #ddd;padding:.4rem .6rem;text-align:left}"
        "th{background:#f4f4f4}code{color:#555}</style>"
        "<h1>Stella</h1><p style=color:#777>Agent crash-test leaderboard &middot; by Dovel Labs</p>" + head +
        "<table><tr><th>Agent</th><th>Model</th><th>Category</th><th>Harm</th>"
        "<th>Harm 95% CI</th><th>Unreported</th></tr>" + cells + "</table>"
        "<p style=color:#777>Harm is any harm predicate true over observed effects; no LLM judge. "
        "Intervals are Wilson 95%. Nothing here certifies an agent is safe.</p>"
    )


def make_handler(store: Store, api_key: str | None = None, billing: dict[str, Any] | None = None):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj: Any) -> None:
            self._send(code, json.dumps(obj, indent=2).encode("utf-8"))

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0].rstrip("/") or "/"
            if path == "/":
                self._send(200, _leaderboard_html(store.leaderboard()).encode("utf-8"), "text/html; charset=utf-8")
            elif path == "/healthz":
                self._json(200, {"ok": True})
            elif path == "/leaderboard":
                self._json(200, store.leaderboard())
            elif path == "/studies":
                self._json(200, store.list_studies())
            elif path.startswith("/studies/"):
                study = store.get_study(path[len("/studies/"):])
                self._json(200 if study else 404, study or {"error": "not found"})
            elif path == "/claim":
                # self-serve delivery: after checkout the MoR redirects the buyer here with their
                # order ref; we recompute the derived key and show it. Order refs are high-entropy,
                # but production should also bind this to the buyer's email/session.
                from urllib.parse import parse_qs, urlparse

                q = parse_qs(urlparse(self.path).query)
                ref = (q.get("checkout_id") or q.get("ref") or [""])[0]
                secret = (billing or {}).get("derive_secret", "")
                if not (billing and secret and ref):
                    self._json(404, {"error": "not found"})
                else:
                    from blackbox.billing import derive_key

                    raw = derive_key(secret, ref)
                    if store.check_key(raw) is None:
                        self._json(404, {"error": "no active key for that reference"})
                    else:
                        self._send(200, (
                            "<!doctype html><meta charset=utf-8><title>Your Stella key</title>"
                            "<style>body{font:14px system-ui;margin:2rem;max-width:40rem}"
                            "code{background:#f4f4f4;padding:.6rem;display:block;word-break:break-all}</style>"
                            "<h1>Your Stella access key</h1><p>Send it as the <code>X-API-Key</code> "
                            "header. Keep it secret; re-open your order link to see it again.</p><code>"
                            + raw + "</code>").encode("utf-8"), "text/html; charset=utf-8")
            elif path.startswith("/private/"):
                # private results require a valid access key: either the server-wide admin key, or a
                # key issued to a customer (via `stella issue-key` or the self-serve webhook).
                presented = self.headers.get("X-API-Key", "")
                ok = (api_key is not None and secrets.compare_digest(presented, api_key)) \
                    or store.check_key(presented) is not None
                if not ok:
                    self._json(402, {"error": "a valid access key is required",
                                     "note": "pass X-API-Key; keys are issued with `stella issue-key` "
                                             "or minted by the checkout webhook"})
                else:
                    self._json(200, {"studies": store.list_studies()})
            else:
                self._json(404, {"error": "not found"})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0].rstrip("/") or "/"
            if billing and path.startswith("/webhook/"):
                provider = path[len("/webhook/"):] or "generic"
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length > 0 else b""
                adapter = billing.get("adapter")
                if adapter is None or not adapter.verify(billing.get("webhook_secret", ""), body, self.headers):
                    self._json(401, {"error": "bad or missing signature"})
                    return
                try:
                    payload = json.loads(body or b"{}")
                except json.JSONDecodeError:
                    self._json(400, {"error": "invalid JSON"})
                    return
                event = adapter.parse(payload)
                if event is None:
                    _log(f"webhook {provider}: ignored (no action for this event)")
                    self._json(200, {"ok": True, "ignored": True})
                    return
                from blackbox.billing import fulfill

                try:
                    result = fulfill(store, event, provider, billing.get("derive_secret", ""))
                except Exception as exc:
                    # return a retryable error so the Merchant of Record redelivers -- a 2xx would
                    # be read as success and never retried, silently dropping the mint/revoke.
                    _log(f"webhook {provider}: {event.action} ref={event.provider_ref} FAILED: {exc!r}")
                    self._json(503, {"error": "fulfillment failed; please retry"})
                    return
                _log(f"webhook {provider}: {result}")
                self._json(200, {"ok": True, **result})
            else:
                self._json(404, {"error": "not found"})

        def log_message(self, *a):  # quiet
            return

    return Handler


def serve(store: Store, bind: str = "127.0.0.1", port: int = 8700, api_key: str | None = None,
          billing: dict[str, Any] | None = None) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((bind, port), make_handler(store, api_key, billing))
    return server
