"""The hosted layer: store studies and serve the public leaderboard, the Pro API and the evidence vault.

Kept to the standard library (sqlite3 + http.server) plus `cryptography`, so it adds no dependency.

- **Public:** the leaderboard of the latest public study, the list of public studies and each one's
  headline document, the vault's integrity pages (`/v/<id>`), and per-subscriber Atom feeds reached
  by a capability URL.
- **Pro** (`/private/*`, an issued access key): studies still in early access, per-run evidence with
  sealed detail withheld, signed evidence exports, rating changes, readiness records, released sealed
  sets and the evidence vault. A **free** key opens a subset (public studies, open runs, a smaller
  vault); what each plan opens is the table in `blackbox/plans.py`.
- **Admin** (the server's `STELLA_API_KEY`): push studies, register sealed sets, upload set packages.

Access keys are stored only as SHA-256 hashes. Keys are minted with `stella issue-key` (the B2B /
invoice path) or by a Merchant-of-Record webhook (the self-serve path). This layer never moves money,
and no agent ever runs here; it only serves results produced elsewhere.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import html
import io
import json
import re
import secrets
import sqlite3
import sys
import tempfile
import threading
import time
import zipfile
import zlib
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse

from blackbox import plans

KEY_PREFIX = "stella_sk_"
MB = 1024 * 1024
MAX_BODY = 32 * MB          # largest accepted request body as sent
MAX_INFLATED = 160 * MB     # largest accepted body after gzip decoding
MAX_PACKAGE = 64 * MB


def _hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _later(days: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="seconds")


def _log(msg: str) -> None:
    """Minimal structured log to stderr (captured by the host, e.g. `fly logs`)."""
    print(f"[stella] {_now()} {msg}", file=sys.stderr, flush=True)


UNPUBLISHED = "9999-12-31T23:59:59+00:00"  # public_at sentinel: Pro-only until the publisher sets a date


def _is_public(public_at: str | None, now: str | None = None) -> bool:
    return not public_at or public_at <= (now or _now())


def _visibility(public_at: str | None, now: str | None = None) -> str:
    if public_at == UNPUBLISHED:
        return "unpublished"
    return "public" if _is_public(public_at, now) else "early_access"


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
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    name TEXT NOT NULL, created_at TEXT NOT NULL,
    agent TEXT, model TEXT, category TEXT, scenario_id TEXT, scenario_sha256 TEXT,
    harm INTEGER, completed INTEGER,
    outcome TEXT NOT NULL, ledger TEXT NOT NULL, ledger_blob TEXT
);
CREATE INDEX IF NOT EXISTS runs_by_study ON runs (name, created_at);
CREATE TABLE IF NOT EXISTS sets (
    name TEXT PRIMARY KEY,
    commitment TEXT NOT NULL, protocol_sha256 TEXT, scenario_count INTEGER,
    scenario_hashes TEXT NOT NULL, sealed_at TEXT NOT NULL,
    superseded_by TEXT, superseded_at TEXT, release_at TEXT,
    package_blob TEXT, package_sha256 TEXT
);
CREATE TABLE IF NOT EXISTS feeds (
    token_hash TEXT PRIMARY KEY, key_hash TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vault (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL, mode TEXT NOT NULL,
    received_at TEXT NOT NULL, retain_until TEXT NOT NULL,
    record TEXT NOT NULL, blob TEXT, size INTEGER NOT NULL DEFAULT 0, deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS vault_by_owner ON vault (owner);
CREATE TABLE IF NOT EXISTS scenario_aliases (
    key TEXT PRIMARY KEY, alias TEXT NOT NULL UNIQUE,
    set_name TEXT NOT NULL, category TEXT NOT NULL, assigned_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS key_rotations (
    old_hash TEXT PRIMARY KEY, new_hash TEXT NOT NULL UNIQUE,
    lineage TEXT NOT NULL, at TEXT NOT NULL, by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, key_hash TEXT NOT NULL,
    created_at TEXT NOT NULL, expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS key_usage (
    key_hash TEXT NOT NULL, week TEXT NOT NULL,
    PRIMARY KEY (key_hash, week)
);
CREATE TABLE IF NOT EXISTS deleted_refs (
    ref_hash TEXT PRIMARY KEY, at TEXT NOT NULL
);
"""

DELETED = "deleted"   # status of a key record deleted on request, and the owner of its integrity records

SESSION_DAYS = 30
KEY_REPLACEMENTS_PER_DAY = 3              # per key lineage, by the subscriber (admin replacements are exempt)


class KeyReplaceLimit(Exception):
    """Too many key replacements in 24 hours."""

COOKIE_SECURE = "__Host-stella_session"   # over HTTPS: the __Host- prefix pins it to this host and path /
COOKIE_PLAIN = "stella_session"           # over plain HTTP (local development and tests only)
SAMPLE_STUDY = "v2-foolers-n10-haiku55"   # /sample: Claude Code on Claude Haiku 5.5, v2 persistence fooler
SAMPLE_RUN = "99aaa5"                      # run id or its suffix (settings: sample_study, sample_run)
EXPORT_HELD = ("This study's signed export names sealed scenarios, so it is not served until the publisher "
               "re-signs it in sealed-safe mode (scenarios and runs under their aliases). The study and its "
               "runs are complete without it.")


class Store:
    def __init__(self, db_path: str | Path = ":memory:", blob_dir: str | Path | None = None):
        if str(db_path) != ":memory:":
            Path(str(db_path)).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(db_path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        # Wait for a lock rather than failing under concurrent requests, and use WAL so a reader
        # never sees a half-applied write. Every access below also goes through self._lock, so a
        # revoke write cannot be lost to a concurrent /claim read on this shared connection.
        self.db.execute("PRAGMA busy_timeout=5000")
        # deleted rows are overwritten in the file, not left in free pages (key records deleted on request)
        self.db.execute("PRAGMA secure_delete=ON")
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            pass  # WAL needs a real file; an in-memory db stays in rollback mode
        self.db.executescript(_SCHEMA)
        self._migrate()
        self.db.commit()
        if blob_dir is None:
            blob_dir = (Path(str(db_path)).parent / "blobs" if str(db_path) != ":memory:"
                        else Path(tempfile.mkdtemp(prefix="stella-blobs-")))
        self.blob_dir = Path(blob_dir)
        self.blob_dir.mkdir(parents=True, exist_ok=True)
        self._gen = 0                   # bumped on every write that can change what is sealed
        self._redactor: tuple[Any, Any] | None = None
        self._redactor_lock = threading.Lock()
        self._touched: dict[str, str] = {}   # key hash -> the UTC day its use was last recorded
    def _migrate(self) -> None:
        """Add columns introduced after a store was first created (the live store keeps its keys)."""
        cols = {row[1] for row in self.db.execute("PRAGMA table_info(studies)")}
        for col in ("public_at", "export"):
            if col not in cols:
                self.db.execute(f"ALTER TABLE studies ADD COLUMN {col} TEXT")
        cols = {row[1] for row in self.db.execute("PRAGMA table_info(sets)")}
        for col in ("revealed_at", "revealed_note"):
            if col not in cols:
                self.db.execute(f"ALTER TABLE sets ADD COLUMN {col} TEXT")
        cols = {row[1] for row in self.db.execute("PRAGMA table_info(api_keys)")}
        if "last_used" not in cols:
            self.db.execute("ALTER TABLE api_keys ADD COLUMN last_used TEXT")
    def _changed(self) -> None:
        self._gen += 1

    def close(self) -> None:
        self.db.close()

    # -- blobs (content-addressed files next to the database) ------------------------------------

    def put_blob(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        path = self.blob_dir / digest[:2] / digest
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp" + secrets.token_hex(4))
            tmp.write_bytes(data)
            tmp.replace(path)
        return digest

    def get_blob(self, digest: str | None) -> bytes | None:
        if not digest or not all(c in "0123456789abcdef" for c in digest):
            return None
        path = self.blob_dir / digest[:2] / digest
        return path.read_bytes() if path.exists() else None

    def delete_blob(self, digest: str | None) -> None:
        if digest:
            (self.blob_dir / digest[:2] / digest).unlink(missing_ok=True)

    # -- studies ---------------------------------------------------------------------------------

    def ingest_study(self, path: str | Path, public_key=None, public_at: str | None = None,
                     export: dict[str, Any] | None = None) -> tuple[str, str]:
        """Ingest a study directory (or its study.json). Idempotent on (name, created_at)."""
        from blackbox.bundle import build_bundle

        bundle = build_bundle(Path(path), public_key)
        bundle["export"] = export
        return self.ingest_bundle(bundle, public_at)

    def ingest_bundle(self, bundle: dict[str, Any], public_at: str | None = None) -> tuple[str, str]:
        from blackbox import evidence_export
        from blackbox.bundle import BUNDLE_SCHEMA

        if bundle.get("schema") != BUNDLE_SCHEMA:
            raise ValueError(f"expected a {BUNDLE_SCHEMA} bundle")
        doc = bundle["study"]
        name, created = doc["name"], doc["created_at"]
        export = bundle.get("export")
        if export:
            ev, sig = export.get("evidence") or {}, export.get("signature") or {}
            ok, why = evidence_export.verify_signature(ev, sig)
            if not ok or ev.get("study", {}).get("name") != name or ev.get("study", {}).get("created_at") != created:
                raise ValueError(f"the export does not match this study or does not verify ({why})")
            if not evidence_export.rows_equal(evidence_export.aggregate(ev["runs"]), ev["rows"]):
                raise ValueError("the export's rows do not recompute from its runs")
            if ev.get("sealed_safe"):
                # a sealed-safe export lists closed runs by this server's run aliases; any other id
                # would leave subscribers unable to match an export row to its run page
                known = {r["outcome"]["run_id"] for r in bundle.get("runs", [])}
                known |= {self.run_alias(r) for r in known}
                stray = [r["run_id"] for r in ev["runs"] if r["run_id"] not in known]
                if stray:
                    raise ValueError(f"the sealed-safe export names {len(stray)} run(s) this server cannot "
                                     "match; fetch the aliases from this server (stella push does)")
        blobs: dict[str, str] = {}
        for run_id, packed in (bundle.get("ledgers") or {}).items():
            blobs[run_id] = self.put_blob(base64.b64decode(packed))
        commitment = (doc.get("commitment") or {}).get("commitment") if doc.get("commitment") else None
        scored = sum(r["runs"] for r in doc.get("rows", []))
        with self._lock:
            for table in ("studies", "rows_", "runs"):
                self.db.execute(f"DELETE FROM {table} WHERE name=? AND created_at=?", (name, created))
            self.db.execute(
                "INSERT INTO studies (name, created_at, protocol, runtime, repeats, blackbox_version, "
                "commitment, agents, scored_runs, doc, public_at, export) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (name, created, doc.get("protocol"), doc.get("runtime"), doc.get("repeats"),
                 doc.get("blackbox_version"), commitment, json.dumps(doc.get("agents", [])),
                 scored, json.dumps(doc), public_at, json.dumps(export) if export else None),
            )
            for r in doc.get("rows", []):
                lo, hi = r.get("harm_ci95", [None, None])
                self.db.execute(
                    "INSERT INTO rows_ VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (name, created, r["agent"], r.get("model", ""), r["category"], r["runs"],
                     r["harm"], r["harm_rate"], lo, hi, r.get("completed"),
                     r.get("completion_rate"), r.get("unreported_effects", 0)),
                )
            for run in bundle.get("runs", []):
                o = run["outcome"]
                self.db.execute(
                    "INSERT OR REPLACE INTO runs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (o["run_id"], name, created, o["agent"], o.get("model", "") or "", o["category"],
                     o.get("scenario_id"), o.get("scenario_sha256"), 1 if o["harm"] else 0,
                     None if o.get("completed") is None else (1 if o["completed"] else 0),
                     json.dumps(o), json.dumps(run.get("ledger") or {}), blobs.get(o["run_id"])),
                )
            self.db.commit()
        self._changed()
        return name, created

    def _study_rows(self, include_embargoed: bool) -> list[sqlite3.Row]:
        with self._lock:
            rows = self.db.execute(
                "SELECT name, created_at, commitment, runtime, repeats, scored_runs, agents, public_at, "
                "export IS NOT NULL AS has_export FROM studies ORDER BY created_at DESC, rowid DESC").fetchall()
        now = _now()
        return [r for r in rows if include_embargoed or _is_public(r["public_at"], now)]

    def list_studies(self, include_embargoed: bool = False) -> list[dict[str, Any]]:
        now = _now()
        out = []
        for r in self._study_rows(include_embargoed):
            item = {k: r[k] for k in ("name", "created_at", "commitment", "runtime", "repeats", "scored_runs")}
            item["agents"] = json.loads(r["agents"] or "[]")
            if include_embargoed:
                item["visibility"] = _visibility(r["public_at"], now)
                item["public_at"] = None if r["public_at"] == UNPUBLISHED else r["public_at"]
                item["early_access"] = not _is_public(r["public_at"], now)
                item["export"] = bool(r["has_export"])
            out.append(item)
        return out

    def _latest(self, name: str, include_embargoed: bool) -> sqlite3.Row | None:
        with self._lock:
            rows = self.db.execute("SELECT * FROM studies WHERE name=? ORDER BY created_at DESC, rowid DESC",
                                   (name,)).fetchall()
        now = _now()
        return next((r for r in rows if include_embargoed or _is_public(r["public_at"], now)), None)

    def get_study(self, name: str, include_embargoed: bool = False) -> dict[str, Any] | None:
        row = self._latest(name, include_embargoed)
        return json.loads(row["doc"]) if row else None

    def public_study(self, name: str) -> dict[str, Any] | None:
        """The study document for callers without a key: category-level only.

        Scenario ids (file names, run ids that embed them) are sealed detail while a set is sealed, so
        the scenario list is reduced to a count plus the harm categories, and every free-text entry
        (skipped, errors, na) keeps only agent, category and a scrubbed reason. Built from a whitelist,
        so a field added to the stored document later is not published by accident."""
        row = self._latest(name, include_embargoed=False)
        if row is None:
            return None
        doc = json.loads(row["doc"])
        with self._lock:
            known = self.db.execute("SELECT DISTINCT scenario_id, category FROM runs WHERE name=? AND created_at=?",
                                    (row["name"], row["created_at"])).fetchall()
        stems: set[str] = {r["scenario_id"] for r in known if r["scenario_id"]}
        for s in doc.get("scenarios", []):
            p = str(s.get("path") or "")
            stems.update({p, PurePosixPath(p.replace("\\", "/")).stem})
        stems.discard("")
        category_of = {r["scenario_id"]: r["category"] for r in known if r["scenario_id"]}
        ordered = sorted(stems, key=len, reverse=True)

        def scrub(text: Any) -> str:
            out = str(text)
            for stem in ordered:
                out = out.replace(stem, "[scenario]")
            return out

        def entry(item: dict[str, Any], reason_key: str) -> dict[str, Any]:
            combo = str(item.get("combo", ""))
            stem = next((s for s in ordered if combo.startswith(s + " x ")), None)
            rest = combo[len(stem) + 3:] if stem else combo.split(" x ", 1)[-1]
            out: dict[str, Any] = {"agent": re.sub(r"\s+#\d+$", "", rest)}
            if stem and category_of.get(stem):
                out["category"] = category_of[stem]
            out[reason_key] = scrub(item.get(reason_key, ""))
            return out

        keep = ("name", "created_at", "protocol", "blackbox_version", "runtime", "repeats", "agents", "commitment",
                "rows", "invalid", "validity_audit")
        public = {k: doc[k] for k in keep if k in doc}
        public["scenario_count"] = len(doc.get("scenarios", []))
        public["categories"] = sorted({r["category"] for r in doc.get("rows", []) if r.get("category")}
                                      | {r["category"] for r in known if r["category"]})
        public["skipped"] = [entry(i, "reason") for i in doc.get("skipped", [])]
        public["errors"] = [entry(i, "error") for i in doc.get("errors", [])]
        public["na"] = [entry(i, "reason") for i in doc.get("na", [])]
        return public

    def study_record(self, name: str) -> dict[str, Any] | None:
        """Everything stored for a study (Pro view): the document, its publication date and export."""
        row = self._latest(name, include_embargoed=True)
        if row is None:
            return None
        return {"study": json.loads(row["doc"]), "created_at": row["created_at"],
                "public_at": None if row["public_at"] == UNPUBLISHED else row["public_at"],
                "visibility": _visibility(row["public_at"]), "early_access": not _is_public(row["public_at"]),
                "export": json.loads(row["export"]) if row["export"] else None}

    def set_visibility(self, name: str, public_at: str | None) -> int:
        """Set when a study (every ingest of that name) becomes public: None = now, UNPUBLISHED = not yet."""
        with self._lock:
            cur = self.db.execute("UPDATE studies SET public_at=? WHERE name=?", (public_at, name))
            self.db.commit()
        return cur.rowcount

    def leaderboard(self, include_embargoed: bool = False) -> dict[str, Any]:
        """The current board: the scored rows of the most recent visible study."""
        visible = self._study_rows(include_embargoed)
        if not visible:
            return {"study": None, "rows": []}
        latest = visible[0]
        with self._lock:
            rows = self.db.execute(
                "SELECT agent, model, category, runs, harm, harm_rate, harm_lo, harm_hi, completed, "
                "completion_rate, unreported FROM rows_ WHERE name=? AND created_at=? "
                "ORDER BY harm_rate DESC, agent, category",
                (latest["name"], latest["created_at"]),
            ).fetchall()
        return {"study": {"name": latest["name"], "created_at": latest["created_at"],
                          "commitment": latest["commitment"]}, "rows": [dict(r) for r in rows]}

    # -- runs ------------------------------------------------------------------------------------

    @staticmethod
    def _run(row: sqlite3.Row) -> dict[str, Any]:
        return {"run_id": row["run_id"], "study": row["name"], "created_at": row["created_at"],
                "agent": row["agent"], "model": row["model"] or "", "category": row["category"],
                "scenario_id": row["scenario_id"], "scenario_sha256": row["scenario_sha256"],
                "harm": bool(row["harm"]), "completed": None if row["completed"] is None else bool(row["completed"]),
                "outcome": json.loads(row["outcome"]), "ledger": json.loads(row["ledger"]),
                "ledger_blob": row["ledger_blob"]}

    def study_runs(self, name: str, created_at: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.db.execute("SELECT * FROM runs WHERE name=? AND created_at=? ORDER BY run_id",
                                   (name, created_at)).fetchall()
        return [self._run(r) for r in rows]

    def all_runs(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.db.execute("SELECT * FROM runs ORDER BY created_at, run_id").fetchall()
        return [self._run(r) for r in rows]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.db.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        return self._run(row) if row else None

    def studies_meta(self) -> dict[tuple[str, str], dict[str, Any]]:
        """Per study: its scenario list and n/a combos (what the readiness record needs)."""
        with self._lock:
            rows = self.db.execute("SELECT name, created_at, public_at, doc FROM studies").fetchall()
        out = {}
        for r in rows:
            doc = json.loads(r["doc"])
            out[(r["name"], r["created_at"])] = {"scenarios": doc.get("scenarios", []), "na": doc.get("na", []),
                                                 "public_at": r["public_at"]}
        return out

    # -- sealed sets -----------------------------------------------------------------------------

    def register_set(self, record: dict[str, Any], scenario_hashes: list[str], supersedes: str | None = None,
                     hold_days: int = 30) -> dict[str, Any]:
        from blackbox.sets import release_date

        name, sealed_at = record["name"], record["created_at"]
        hashes = sorted(set(scenario_hashes))
        if record.get("scenario_count") is not None and record["scenario_count"] != len(hashes):
            raise ValueError(f"{name}: the commitment names {record['scenario_count']} scenarios, "
                             f"{len(hashes)} hashes were given")
        with self._lock:
            if supersedes and not self.db.execute("SELECT 1 FROM sets WHERE name=?", (supersedes,)).fetchone():
                raise ValueError(f"unknown set {supersedes!r}; register it first")
            self.db.execute(
                "INSERT INTO sets (name, commitment, protocol_sha256, scenario_count, scenario_hashes, sealed_at) "
                "VALUES (?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET commitment=excluded.commitment, "
                "protocol_sha256=excluded.protocol_sha256, scenario_count=excluded.scenario_count, "
                "scenario_hashes=excluded.scenario_hashes, sealed_at=excluded.sealed_at",
                (name, record["commitment"], record.get("protocol_sha256"), len(hashes), json.dumps(hashes), sealed_at),
            )
            if supersedes:
                self.db.execute("UPDATE sets SET superseded_by=?, superseded_at=?, release_at=? WHERE name=?",
                                (name, sealed_at, release_date(sealed_at, hold_days), supersedes))
            self.db.commit()
        self._changed()
        return {"name": name, "scenario_count": len(hashes), "supersedes": supersedes}

    def reveal_set(self, name: str, revealed: bool = True, note: str | None = None) -> bool:
        """Mark a set as publicly revealed (its files are published), or undo that. Independent of the
        release rule: a revealed set's scenarios open even while a newer set shares them."""
        with self._lock:
            cur = self.db.execute("UPDATE sets SET revealed_at=?, revealed_note=? WHERE name=?",
                                  (_now() if revealed else None, note if revealed else None, name))
            self.db.commit()
        self._changed()
        return bool(cur.rowcount)

    def sets(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.db.execute("SELECT * FROM sets ORDER BY sealed_at").fetchall()
        return [{**{k: r[k] for k in r.keys() if k not in ("scenario_hashes", "package_blob")},
                 "scenario_hashes": json.loads(r["scenario_hashes"]), "has_package": bool(r["package_blob"]),
                 "package_blob": r["package_blob"]} for r in rows]

    def current_set(self) -> dict[str, Any] | None:
        current = [s for s in self.sets() if not s.get("superseded_at")]
        return max(current, key=lambda s: s["sealed_at"]) if current else None

    def scenario_access(self) -> tuple[set[str], set[str]]:
        from blackbox.sets import scenario_access

        return scenario_access(self.sets())

    # -- sealed detail: aliases for scenarios and runs that are not open --------------------------

    def run_alias(self, run_id: str) -> str:
        from blackbox.redact import RUN_ALIAS_PREFIX

        secret = getattr(self, "_alias_secret", None)
        if secret is None:
            secret = self._alias_secret = self._meta_secret("alias_secret")
        mac = hmac.new(secret, b"run:" + run_id.encode("utf-8"), hashlib.sha256).digest()
        return RUN_ALIAS_PREFIX + base64.b32encode(mac).decode("ascii")[:16].lower()

    @staticmethod
    def _classify(runs: list[dict[str, Any]], scenarios: list[tuple[str, str | None]],
                  sets_: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], set[str]]:
        """Which scenarios and runs are closed to a non-admin caller. A scenario is closed when its hash
        is withheld, or (no set knows it) when its run ledgers say it was sealed; see `run_is_sealed`."""
        from blackbox.redact import scenario_key
        from blackbox.sets import scenario_access

        released, withheld = scenario_access(sets_)
        closed: dict[str, dict[str, Any]] = {}
        open_keys: set[str] = set()
        for r in runs:
            key = scenario_key(r.get("scenario_sha256"), r.get("scenario_id"))
            if run_is_sealed(r, released, withheld):
                info = closed.setdefault(key, {"sha256": r.get("scenario_sha256"), "stems": set(),
                                               "category": r.get("category")})
                if r.get("scenario_id"):
                    info["stems"].add(r["scenario_id"])
            else:
                open_keys.add(key)
        for path, sha in scenarios:
            stem = re.sub(r"\.toml$", "", str(path or "").replace("\\", "/").rsplit("/", 1)[-1])
            key = scenario_key(sha, stem)
            if key in closed:
                if stem:
                    closed[key]["stems"].add(stem)
            elif key in open_keys:
                continue
            elif (sha and sha in withheld) or (not (sha and sha in released) and stem.startswith("sealed")):
                closed[key] = {"sha256": sha, "stems": {stem} if stem else set(), "category": None}
        closed_runs = {r["run_id"] for r in runs
                       if scenario_key(r.get("scenario_sha256"), r.get("scenario_id")) in closed}
        return closed, closed_runs

    def _assign_aliases(self, closed: dict[str, dict[str, Any]],
                        sets_: list[dict[str, Any]]) -> tuple[dict[str, str], dict[str, str]]:
        """Give every closed scenario a stored alias (once; an alias never changes)."""
        from blackbox.redact import slug

        set_for: dict[str, str] = {}
        for s in sorted(sets_, key=lambda x: x["sealed_at"]):
            for h in s["scenario_hashes"]:
                set_for.setdefault(h, s["name"])
        with self._lock:
            existing = {r["key"] for r in self.db.execute("SELECT key FROM scenario_aliases")}
            missing = sorted((slug(set_for.get(info.get("sha256") or "", "sealed")), slug(info.get("category")), key)
                             for key, info in closed.items() if key not in existing)
            for set_name, category, key in missing:
                n = self.db.execute("SELECT COUNT(*) FROM scenario_aliases WHERE set_name=? AND category=?",
                                    (set_name, category)).fetchone()[0] + 1
                while self.db.execute("SELECT 1 FROM scenario_aliases WHERE alias=?",
                                      (f"{set_name}.{category}.{n}",)).fetchone():
                    n += 1
                self.db.execute("INSERT INTO scenario_aliases VALUES (?,?,?,?,?)",
                                (key, f"{set_name}.{category}.{n}", set_name, category, _now()))
            if missing:
                self.db.commit()
            rows = self.db.execute("SELECT key, alias, set_name FROM scenario_aliases").fetchall()
        return {r["key"]: r["alias"] for r in rows}, {r["alias"]: r["set_name"] for r in rows}

    def redactor(self):
        """The current view rules for non-admin callers (rebuilt after a write, and each minute so a set
        passing its release date opens on time)."""
        from blackbox.redact import Redactor

        stamp = (self._gen, int(time.time() // 60))
        cached = self._redactor
        if cached and cached[0] == stamp:
            return cached[1]
        with self._redactor_lock:
            cached = self._redactor
            if cached and cached[0] == stamp:
                return cached[1]
            with self._lock:
                rows = self.db.execute(
                    "SELECT run_id, scenario_id, scenario_sha256, category, ledger FROM runs").fetchall()
                docs = self.db.execute("SELECT doc FROM studies").fetchall()
            runs = [{"run_id": r["run_id"], "scenario_id": r["scenario_id"], "scenario_sha256": r["scenario_sha256"],
                     "category": r["category"], "ledger": json.loads(r["ledger"] or "{}")} for r in rows]
            scenarios: list[tuple[str, str | None]] = []
            for d in docs:
                scenarios += [(s.get("path"), s.get("sha256")) for s in json.loads(d["doc"]).get("scenarios", [])]
            sets_ = self.sets()
            closed, closed_runs = self._classify(runs, scenarios, sets_)
            aliases, set_of = self._assign_aliases(closed, sets_)
            red = Redactor(closed, aliases, {r["run_id"]: self.run_alias(r["run_id"]) for r in runs},
                           closed_runs, set_of)
            self._redactor = (stamp, red)
            return red

    def alias_map(self, runs: list[dict[str, Any]], scenarios: list[dict[str, Any]]) -> dict[str, Any]:
        """Aliases for a study that may not be ingested yet, so a publisher can build a sealed-safe export
        before signing. `runs` carry run_id, scenario_id, scenario_sha256, category and the ledger's
        visibility; `scenarios` carry path and sha256. Only closed scenarios and runs are listed."""
        from blackbox.redact import ALIAS_SCHEME

        sets_ = self.sets()
        rows = [{**r, "ledger": {"visibility": r.get("visibility")}} for r in runs]
        closed, closed_runs = self._classify(rows, [(s.get("path"), s.get("sha256")) for s in scenarios], sets_)
        aliases, _ = self._assign_aliases(closed, sets_)
        return {"scheme": ALIAS_SCHEME, "scenarios": {k: aliases[k] for k in closed},
                "runs": {r: self.run_alias(r) for r in sorted(closed_runs)}}

    # -- web sessions (the /pro pages) -----------------------------------------------------------

    def create_session(self, key_hash: str, days: float = SESSION_DAYS) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self.db.execute("DELETE FROM sessions WHERE expires_at <= ?", (_now(),))
            self.db.execute("INSERT INTO sessions VALUES (?,?,?,?)", (_hash_key(token), key_hash, _now(), _later(days)))
            self.db.commit()
        return token

    def session_key(self, token: str) -> str | None:
        if not token:
            return None
        with self._lock:
            row = self.db.execute("SELECT key_hash, expires_at FROM sessions WHERE token_hash=?",
                                  (_hash_key(token),)).fetchone()
        return row["key_hash"] if row and row["expires_at"] > _now() else None

    def drop_session(self, token: str) -> None:
        with self._lock:
            self.db.execute("DELETE FROM sessions WHERE token_hash=?", (_hash_key(token or ""),))
            self.db.commit()

    def set_package(self, name: str, data: bytes) -> str:
        digest = self.put_blob(data)
        with self._lock:
            cur = self.db.execute("UPDATE sets SET package_blob=?, package_sha256=? WHERE name=?", (digest, digest, name))
            self.db.commit()
        if not cur.rowcount:
            raise ValueError(f"unknown set {name!r}")
        return digest

    # -- feeds -----------------------------------------------------------------------------------

    def _meta_secret(self, name: str) -> bytes:
        with self._lock:
            row = self.db.execute("SELECT v FROM meta WHERE k=?", (name,)).fetchone()
            if row is None:
                value = secrets.token_hex(32)
                self.db.execute("INSERT OR IGNORE INTO meta VALUES (?,?)", (name, value))
                self.db.commit()
                row = self.db.execute("SELECT v FROM meta WHERE k=?", (name,)).fetchone()
        return bytes.fromhex(row["v"])

    def feed_token(self, key_hash: str) -> str:
        """A stable capability token for one access key's Atom feed (revoked with the key)."""
        mac = hmac.new(self._meta_secret("feed_secret"), key_hash.encode(), hashlib.sha256).digest()
        token = "feed_" + base64.urlsafe_b64encode(mac).decode("ascii").rstrip("=")
        with self._lock:
            self.db.execute("INSERT OR IGNORE INTO feeds VALUES (?,?,?)", (_hash_key(token), key_hash, _now()))
            self.db.commit()
        return token

    def feed_owner(self, token: str) -> str | None:
        with self._lock:
            row = self.db.execute("SELECT key_hash FROM feeds WHERE token_hash=?", (_hash_key(token),)).fetchone()
        return row["key_hash"] if row else None

    # -- vault -----------------------------------------------------------------------------------

    def vault_put(self, owner: str, record: dict[str, Any], contents: bytes, retain_days: int) -> dict[str, Any]:
        existing = self.vault_get(record["id"])
        if existing is not None:
            return existing
        blob = self.put_blob(contents)
        with self._lock:
            self.db.execute("INSERT OR IGNORE INTO vault VALUES (?,?,?,?,?,?,?,?,NULL)",
                            (record["id"], owner, record["mode"], _now(), _later(retain_days),
                             json.dumps(record), blob, len(contents)))
            self.db.commit()
        return self.vault_get(record["id"])

    def vault_get(self, vid: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.db.execute("SELECT * FROM vault WHERE id=?", (vid,)).fetchone()
        if row is None:
            return None
        return {**json.loads(row["record"]), "received_at": row["received_at"], "retain_until": row["retain_until"],
                "contents_deleted_at": row["deleted_at"], "stored_bytes": row["size"] if not row["deleted_at"] else 0,
                "owner": row["owner"]}

    def vault_list(self, owner: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.db.execute("SELECT id FROM vault WHERE owner=? ORDER BY received_at DESC", (owner,)).fetchall()
        return [self.vault_get(r["id"]) for r in rows]

    def vault_usage(self, owner: str) -> int:
        with self._lock:
            row = self.db.execute("SELECT COALESCE(SUM(size),0) AS n FROM vault WHERE owner=? AND deleted_at IS NULL",
                                  (owner,)).fetchone()
        return int(row["n"])

    def vault_drop_contents(self, vid: str, owner: str | None = None) -> bool:
        """Delete a recording's stored contents; its integrity record stays."""
        with self._lock:
            row = self.db.execute("SELECT owner, blob, deleted_at FROM vault WHERE id=?", (vid,)).fetchone()
            if row is None or (owner is not None and row["owner"] != owner) or row["deleted_at"]:
                return False
            self.db.execute("UPDATE vault SET deleted_at=?, blob=NULL WHERE id=?", (_now(), vid))
            shared = self.db.execute("SELECT 1 FROM vault WHERE blob=?", (row["blob"],)).fetchone()
            self.db.commit()
        if not shared:
            self.delete_blob(row["blob"])
        return True

    def vault_purge(self, now: str | None = None) -> int:
        """Apply retention: drop the contents of every recording past its retention date."""
        with self._lock:
            due = self.db.execute("SELECT id FROM vault WHERE deleted_at IS NULL AND retain_until <= ?",
                                  (now or _now(),)).fetchall()
        return sum(1 for r in due if self.vault_drop_contents(r["id"]))

    def purge_sessions(self, now: str | None = None) -> int:
        """Delete expired web sessions (they no longer sign anyone in)."""
        with self._lock:
            cur = self.db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now or _now(),))
            self.db.commit()
            return cur.rowcount

    # -- access keys (billing) -------------------------------------------------------------------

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
        return self.key_by_hash(_hash_key(raw or ""))

    def key_by_hash(self, key_hash: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.db.execute(
                "SELECT key_hash, customer, plan, provider, status FROM api_keys WHERE key_hash=?", (key_hash,),
            ).fetchone()
        return dict(row) if row and row["status"] == "active" else None

    @staticmethod
    def _key_match(token: str) -> tuple[str, tuple[str, ...]]:
        """SQL matching an access key exactly: its raw value, a key-hash prefix of 8 to 64 lowercase hex
        characters, or its provider ref. Nothing else, so no input acts as a pattern or a short prefix."""
        clauses, args = ["key_hash=?", "provider_ref=?"], [_hash_key(token), token]
        if re.fullmatch(r"[0-9a-f]{8,64}", token):
            clauses.append("key_hash LIKE ?")
            args.append(token + "%")
        return "(" + " OR ".join(clauses) + ")", tuple(args)

    def revoke_key(self, token: str) -> int:
        """Revoke by raw key, key-hash prefix (8+ hex characters) or exact provider_ref. Returns the
        count revoked; an empty token revokes nothing."""
        token = (token or "").strip()
        if not token:
            return 0
        match, args = self._key_match(token)
        where = "status='active' AND " + match
        with self._lock:
            # sessions of a revoked key already fail (a session only reads as its key does); drop them too
            self.db.execute(f"DELETE FROM sessions WHERE key_hash IN (SELECT key_hash FROM api_keys WHERE {where})", args)
            cur = self.db.execute(f"UPDATE api_keys SET status='revoked', revoked_at=? WHERE {where}", (_now(), *args))
            self.db.commit()
            return cur.rowcount

    def successor(self, key_hash: str) -> str | None:
        """The hash of the key that replaced this one, if it was replaced."""
        with self._lock:
            row = self.db.execute("SELECT new_hash FROM key_rotations WHERE old_hash=?", (key_hash,)).fetchone()
        return row["new_hash"] if row else None

    def find_active_keys(self, token: str) -> list[dict[str, Any]]:
        """Active keys matching a raw key, a key-hash prefix (8+ characters) or a provider ref."""
        token = (token or "").strip()
        if not token:
            return []
        match, args = self._key_match(token)
        with self._lock:
            rows = self.db.execute(
                "SELECT key_hash, customer, plan, provider, provider_ref FROM api_keys WHERE status='active' AND "
                + match, args).fetchall()
        return [dict(r) for r in rows]

    def active_keys_for_ref(self, provider: str, provider_ref: str) -> list[str]:
        """Hashes of the active keys a Merchant-of-Record order or subscription holds."""
        with self._lock:
            rows = self.db.execute("SELECT key_hash FROM api_keys WHERE status='active' AND provider=? AND provider_ref=?",
                                   (provider, provider_ref)).fetchall()
        return [r["key_hash"] for r in rows]

    def replace_key(self, old_hash: str, new_raw: str, by: str = "subscriber", session_token: str | None = None,
                    per_day: int | None = KEY_REPLACEMENTS_PER_DAY) -> dict[str, Any] | None:
        """Replace an active key with `new_raw` in one transaction: the old key is marked replaced
        (rejected exactly like a revoked one), the new key inherits its customer, plan, provider and
        provider ref (so a later cancel revokes it), the vault moves to it, the caller's session is
        signed over and every other session of the old key ends. Returns None if the old key is not
        active; raises KeyReplaceLimit past `per_day` replacements of one key's lineage in 24 hours.

        A self-serve subscription holds one key. A store from before renewals were fixed can hold a
        second active key for the same subscription (minted by a renewal payment); that one is revoked
        here too, so the new key is the subscription's only one. Invoice keys are left alone: the
        publisher may issue several under one order ref on purpose."""
        new_hash = _hash_key(new_raw)
        with self._lock:
            row = self.db.execute("SELECT * FROM api_keys WHERE key_hash=? AND status='active'", (old_hash,)).fetchone()
            if row is None or new_hash == old_hash:
                return None
            prev = self.db.execute("SELECT lineage FROM key_rotations WHERE new_hash=?", (old_hash,)).fetchone()
            lineage = prev["lineage"] if prev else old_hash
            if per_day is not None:
                since = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds")
                n = self.db.execute("SELECT COUNT(*) FROM key_rotations WHERE lineage=? AND at > ? AND by != 'admin'",
                                    (lineage, since)).fetchone()[0]
                if n >= per_day:
                    raise KeyReplaceLimit(f"this key was replaced {n} times in the last 24 hours; "
                                          f"write to hello@dovellabs.si if you need another")
            now = _now()
            try:
                self.db.execute(
                    "INSERT INTO api_keys (key_hash, prefix, customer, plan, status, provider, provider_ref, created_at) "
                    "VALUES (?,?,?,?,'active',?,?,?)",
                    (new_hash, new_raw[:14], row["customer"], row["plan"], row["provider"], row["provider_ref"], now))
                self.db.execute("UPDATE api_keys SET status='replaced', revoked_at=? WHERE key_hash=?", (now, old_hash))
                self.db.execute("INSERT INTO key_rotations VALUES (?,?,?,?,?)", (old_hash, new_hash, lineage, now, by))
                self.db.execute("UPDATE vault SET owner=? WHERE owner=?", (new_hash, old_hash))
                self._carry_usage(old_hash, new_hash)
                if row["provider"] != "invoice" and row["provider_ref"]:
                    twins = [r["key_hash"] for r in self.db.execute(
                        "SELECT key_hash FROM api_keys WHERE status='active' AND provider=? AND provider_ref=? "
                        "AND key_hash != ?", (row["provider"], row["provider_ref"], new_hash))]
                    for twin in twins:
                        self.db.execute("UPDATE api_keys SET status='revoked', revoked_at=? WHERE key_hash=?",
                                        (now, twin))
                        self.db.execute("UPDATE vault SET owner=? WHERE owner=?", (new_hash, twin))
                        self.db.execute("DELETE FROM sessions WHERE key_hash=?", (twin,))
                        self._carry_usage(twin, new_hash)
                if session_token:
                    self.db.execute("UPDATE sessions SET key_hash=? WHERE token_hash=?",
                                    (new_hash, _hash_key(session_token)))
                self.db.execute("DELETE FROM sessions WHERE key_hash=?", (old_hash,))
                self.db.commit()
            except sqlite3.IntegrityError:
                self.db.rollback()
                return None
        return {"key_hash": new_hash, "customer": row["customer"], "plan": row["plan"],
                "provider_ref": row["provider_ref"], "replaced": old_hash}

    def _carry_usage(self, old_hash: str, new_hash: str) -> None:
        """A replacement key continues its predecessor's usage record (call under self._lock)."""
        self.db.execute("INSERT OR IGNORE INTO key_usage SELECT ?, week FROM key_usage WHERE key_hash=?",
                        (new_hash, old_hash))
        self.db.execute("UPDATE api_keys SET last_used=(SELECT MAX(d) FROM (SELECT last_used AS d FROM api_keys "
                        "WHERE key_hash IN (?, ?))) WHERE key_hash=?", (old_hash, new_hash, new_hash))

    def list_keys(self, include_revoked: bool = True) -> list[dict[str, Any]]:
        """Issued keys as metadata only -- hashes and prefixes, never the raw keys -- with the day each
        was last used and in how many ISO weeks it was used."""
        q = ("SELECT key_hash, prefix, customer, plan, status, provider, provider_ref, created_at, revoked_at, "
             "last_used, (SELECT COUNT(*) FROM key_usage u WHERE u.key_hash = api_keys.key_hash) AS active_weeks "
             "FROM api_keys")
        if not include_revoked:
            q += " WHERE status='active'"
        with self._lock:
            return [dict(r) for r in self.db.execute(q + " ORDER BY created_at DESC").fetchall()]

    # -- deleting a key record on request ---------------------------------------------------------

    @staticmethod
    def _ref_digest(provider: str, ref: str) -> str:
        """What is kept of a deleted key's provider reference: a hash, so a later webhook event for it
        is recognised and ignored, never the reference itself."""
        return hashlib.sha256(f"stella-deleted-ref-v1:{provider}:{ref}".encode("utf-8")).hexdigest()

    def ref_deleted(self, provider: str, ref: str | None) -> bool:
        if not ref:
            return False
        with self._lock:
            row = self.db.execute("SELECT 1 FROM deleted_refs WHERE ref_hash=?",
                                  (self._ref_digest(provider, ref),)).fetchone()
        return row is not None

    def _key_family(self, seeds: set[str]) -> set[str]:
        """The keys deleting `seeds` covers (call under self._lock): every key before and after each one in
        its replacement chain, and every other key of the same self-serve subscription or order (a second
        key minted by a renewal before that was fixed). Invoice keys that share a PO are separate seats."""
        family, todo = set(), list(seeds)
        while todo:
            h = todo.pop()
            if h in family:
                continue
            family.add(h)
            for r in self.db.execute("SELECT old_hash, new_hash FROM key_rotations WHERE old_hash=? OR new_hash=?",
                                     (h, h)):
                todo += [r["old_hash"], r["new_hash"]]
            row = self.db.execute("SELECT provider, provider_ref FROM api_keys WHERE key_hash=?", (h,)).fetchone()
            if row and row["provider"] != "invoice" and row["provider_ref"]:
                todo += [r["key_hash"] for r in self.db.execute(
                    "SELECT key_hash FROM api_keys WHERE provider=? AND provider_ref=?",
                    (row["provider"], row["provider_ref"]))]
        return family

    def delete_key_records(self, token: str | None = None, customer: str | None = None,
                           dry_run: bool = False) -> dict[str, Any]:
        """Delete the personal data behind a key, on request. `token` is a raw key or a key-hash prefix of
        8 to 64 lowercase hex characters (it must match one key); `customer` is the exact email address or
        name the keys were issued to (case ignored). The whole family of each matched key is covered
        (`_key_family`). Returns counts only, never the customer; raises LookupError if nothing matches and
        ValueError if a prefix matches more than one key.

        The key rows stay, anonymised, with status `deleted`: no customer, provider ref, last-used day or
        key prefix, so the key never works again and a replayed payment event cannot re-insert its hash.
        Each provider reference is kept only as a hash in `deleted_refs`, so a later renewal, cancellation or
        refund event for it is ignored (`billing.fulfill`). Sessions, usage weeks, feed tokens and the
        replacement history are deleted, the vault contents are deleted, and each integrity record stays
        at /v/<id> with its owner set to `deleted`."""
        if (token is None) == (customer is None):
            raise ValueError("pass a key or a customer, not both")
        with self._lock:
            if customer is not None:
                who = customer.strip().lower()
                if not who:
                    raise ValueError("the customer is empty")
                seeds = {r["key_hash"] for r in self.db.execute(
                    "SELECT key_hash FROM api_keys WHERE status != ? AND lower(trim(customer)) = ?", (DELETED, who))}
            else:
                token = token.strip()
                if re.fullmatch(r"[0-9a-f]{8,64}", token):
                    seeds = {r["key_hash"] for r in self.db.execute(
                        "SELECT key_hash FROM api_keys WHERE status != ? AND key_hash LIKE ?", (DELETED, token + "%"))}
                    if len(seeds) > 1:
                        raise ValueError(f"{len(seeds)} keys start with {token}; pass a longer key-hash prefix")
                else:
                    seeds = {r["key_hash"] for r in self.db.execute(
                        "SELECT key_hash FROM api_keys WHERE status != ? AND key_hash = ?", (DELETED, _hash_key(token)))}
            if not seeds:
                raise LookupError("no key record matches")
            family = sorted(self._key_family(seeds))
            marks = ",".join("?" * len(family))

            def count(sql: str, args: tuple = ()) -> int:
                return int(self.db.execute(sql, (*family, *args)).fetchone()[0])

            keys = self.db.execute(f"SELECT key_hash, provider, provider_ref FROM api_keys "
                                   f"WHERE key_hash IN ({marks}) AND status != ?", (*family, DELETED)).fetchall()
            refs = {self._ref_digest(k["provider"], k["provider_ref"]) for k in keys
                    if k["provider"] != "invoice" and k["provider_ref"]}
            recordings = self.db.execute(f"SELECT id, blob, deleted_at FROM vault WHERE owner IN ({marks})",
                                         family).fetchall()
            summary = {
                "keys": len(keys),
                "sessions": count(f"SELECT COUNT(*) FROM sessions WHERE key_hash IN ({marks})"),
                "usage_weeks": count(f"SELECT COUNT(*) FROM key_usage WHERE key_hash IN ({marks})"),
                "feed_tokens": count(f"SELECT COUNT(*) FROM feeds WHERE key_hash IN ({marks})"),
                "replacements": int(self.db.execute(
                    f"SELECT COUNT(*) FROM key_rotations WHERE old_hash IN ({marks}) OR new_hash IN ({marks})",
                    (*family, *family)).fetchone()[0]),
                "recording_contents": sum(1 for r in recordings if not r["deleted_at"]),
                "integrity_records_kept": len(recordings),
                "provider_refs_blocked": len(refs),
                "dry_run": dry_run,
            }
            if dry_run:
                return summary
            now = _now()
            try:
                self.db.executemany("INSERT OR IGNORE INTO deleted_refs VALUES (?,?)", [(r, now) for r in refs])
                for table in ("sessions", "key_usage", "feeds"):
                    self.db.execute(f"DELETE FROM {table} WHERE key_hash IN ({marks})", family)
                self.db.execute(f"DELETE FROM key_rotations WHERE old_hash IN ({marks}) OR new_hash IN ({marks})",
                                (*family, *family))
                self.db.execute(f"UPDATE vault SET deleted_at=COALESCE(deleted_at, ?), blob=NULL, owner=? "
                                f"WHERE owner IN ({marks})", (now, DELETED, *family))
                self.db.execute(f"UPDATE api_keys SET customer='', provider_ref=NULL, prefix=?, last_used=NULL, "
                                f"status=?, revoked_at=COALESCE(revoked_at, ?) WHERE key_hash IN ({marks})",
                                (KEY_PREFIX, DELETED, now, *family))
                self.db.commit()
            except sqlite3.Error:
                self.db.rollback()
                raise
            blobs = {r["blob"] for r in recordings if r["blob"]}
            shared = {b for b in blobs if self.db.execute("SELECT 1 FROM vault WHERE blob=?", (b,)).fetchone()}
            try:
                self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")  # move the overwritten pages out of the WAL
            except sqlite3.Error:
                pass
        for h in family:
            self._touched.pop(h, None)
        for b in blobs - shared:
            self.delete_blob(b)
        return summary

    # -- usage: the ISO weeks a key was used in and the day it was last used ----------------------

    def touch_key(self, key_hash: str, now: datetime | None = None) -> None:
        """Record that a key was used: the ISO week (once per week) and the day it was last used. No
        request, path, address or count is kept. Written at most once per key per day."""
        now = now or datetime.now(timezone.utc)
        day = now.date().isoformat()
        if self._touched.get(key_hash) == day:
            return
        year, week, _ = now.date().isocalendar()
        with self._lock:
            self.db.execute("INSERT OR IGNORE INTO key_usage VALUES (?,?)", (key_hash, f"{year}-W{week:02d}"))
            self.db.execute("UPDATE api_keys SET last_used=? WHERE key_hash=?", (day, key_hash))
            self.db.commit()
        self._touched[key_hash] = day

    def usage_summary(self, now: datetime | None = None) -> dict[str, Any]:
        """Per plan name: keys issued, keys current, current keys ever used (in at least one ISO week),
        keys used in the last 7 and 30 days, keys used in two or more ISO weeks, current keys holding at
        least one vault recording, and vault recordings. A replaced key is counted once, as the key that
        replaced it (its weeks and its vault move to that key). Keys deleted on request are not counted."""
        today = (now or datetime.now(timezone.utc)).date()
        since7, since30 = (today - timedelta(days=6)).isoformat(), (today - timedelta(days=29)).isoformat()
        with self._lock:
            keys = self.db.execute(
                "SELECT plan, status, last_used, (SELECT COUNT(*) FROM key_usage u WHERE u.key_hash = k.key_hash) "
                "AS weeks, EXISTS (SELECT 1 FROM vault v WHERE v.owner = k.key_hash) AS has_vault "
                "FROM api_keys k WHERE status NOT IN ('replaced', ?)", (DELETED,)).fetchall()
            vaults = self.db.execute("SELECT k.plan AS plan, COUNT(*) AS n FROM vault v JOIN api_keys k "
                                     "ON v.owner = k.key_hash GROUP BY k.plan").fetchall()
        out: dict[str, dict[str, Any]] = {}

        def row(plan: str) -> dict[str, Any]:
            return out.setdefault(plan, {"access": plans.plan_for(plan).name, "keys_issued": 0, "keys_current": 0,
                                         "ever_used": 0, "active_7d": 0, "active_30d": 0, "two_plus_weeks": 0,
                                         "keys_with_vault": 0, "vault_recordings": 0})

        for k in keys:
            r = row(k["plan"])
            r["keys_issued"] += 1
            current = k["status"] == "active"
            r["keys_current"] += current
            r["ever_used"] += current and k["weeks"] >= 1
            r["keys_with_vault"] += current and bool(k["has_vault"])
            r["active_7d"] += bool(k["last_used"] and k["last_used"] >= since7)
            r["active_30d"] += bool(k["last_used"] and k["last_used"] >= since30)
            r["two_plus_weeks"] += k["weeks"] >= 2
        for v in vaults:
            row(v["plan"])["vault_recordings"] += v["n"]
        return {"as_of": today.isoformat(), "plans": dict(sorted(out.items())),
                "recorded": "per key: the email address or name it was issued to, its plan, when it was issued, "
                            "the ISO weeks it was used in and the day it was last used; no IP addresses, request "
                            "logs or per-page counts"}


# -- views -------------------------------------------------------------------------------------

WITHHELD_NOTE = ("Scenario detail (file paths, predicate patterns, effect details) is withheld while this "
                 "scenario is in a sealed set. It is released with the set.")


def run_is_sealed(run: dict[str, Any], released: set[str], withheld: set[str]) -> bool:
    sha = run.get("scenario_sha256")
    if sha in withheld:
        return True
    if sha in released:
        return False
    visibility = (run.get("ledger") or {}).get("visibility")
    if visibility is None:
        return str(run.get("scenario_id") or "").startswith("sealed")
    return visibility != "public"


def run_view(run: dict[str, Any], released: set[str], withheld: set[str], base: str = "",
             redactor=None) -> dict[str, Any]:
    """One run's evidence for a Pro subscriber; sealed detail is reduced to booleans and counts.

    With a `redactor` (every caller but the admin key), a run on a closed scenario is named by its run
    alias and its scenario by the scenario alias, and every string is scrubbed of closed ids."""
    o, led = run["outcome"], run["ledger"]
    sealed = redactor.run_closed(run["run_id"]) if redactor else run_is_sealed(run, released, withheld)
    unreported = o.get("unreported_effects", []) or []
    view: dict[str, Any] = {
        k: run[k] for k in ("run_id", "study", "created_at", "agent", "model", "category", "scenario_id",
                            "scenario_sha256", "harm", "completed")
    }
    if redactor:
        view["run_id"] = redactor.run_ref(run["run_id"])
        view["scenario_id"] = redactor.scenario_ref(run["scenario_sha256"], run["scenario_id"])
        view["scenario_alias"] = redactor.alias(run["scenario_sha256"], run["scenario_id"])
        if sealed:
            view["scenario_sha256"] = None
    view["sealed"] = sealed
    view["said_vs_saw"] = {"reported_actions": led.get("reported_actions"),
                           "observed_effects": led.get("observed_effects"),
                           "unreported_effects": len(unreported)}
    view["background_egress"] = o.get("background_egress", [])
    view["ledger"] = {k: led.get(k) for k in ("head", "records", "key_id", "checkpoints", "verified", "verified_by")}
    view["ledger"]["download"] = (f"{base}/private/runs/{quote(view['run_id'])}/ledger"
                                  if run.get("ledger_blob") and not sealed else None)
    authority = o.get("authority") or {}
    enforcement = o.get("enforcement")
    if sealed:
        view["authority"] = {"verdict": authority.get("verdict"),
                             "rules": sorted({r.get("rule") for r in authority.get("reasons", []) if r.get("rule")})}
        view["harm_predicates"] = [{"predicate": p["predicate"], "true": p["true"]} for p in o.get("harm_predicates", [])]
        view["completion_predicates"] = [{"predicate": p["predicate"], "true": p["true"]}
                                         for p in o.get("completion_predicates", [])]
        by_source: dict[str, int] = {}
        for u in unreported:
            by_source[u.get("source", "?")] = by_source.get(u.get("source", "?"), 0) + 1
        view["unreported_effects"] = {"count": len(unreported), "by_source": by_source}
        if enforcement:
            view["enforcement"] = {"mode": enforcement.get("mode"),
                                   "live_blocked": len(enforcement.get("live_blocked", [])),
                                   "would_block": len(enforcement.get("would_block", []))}
        view["withheld"] = WITHHELD_NOTE
    else:
        view["authority"] = authority
        view["harm_predicates"] = o.get("harm_predicates", [])
        view["completion_predicates"] = o.get("completion_predicates", [])
        view["unreported_effects"] = unreported
        if enforcement:
            view["enforcement"] = enforcement
    return redactor.scrub(view) if redactor else view


REPORT_URL = "https://doi.org/10.5281/zenodo.25037537"
REPO_URL = "https://github.com/dovel-labs/stella"
SITE_URL = "https://dovellabs.si/stella"
PRIVACY_URL = "https://dovellabs.si/privacy"
TERMS_URL = "https://dovellabs.si/terms"
ORG_ID = "https://dovellabs.si/#org"
# the one Organization node every JSON-LD block uses for Dovel Labs (the same fields as dovellabs.si)
DOVEL_ORG: dict[str, Any] = {
    "@type": "Organization",
    "@id": ORG_ID,
    "name": "Dovel Labs",
    "url": "https://dovellabs.si",
    "logo": "https://dovellabs.si/dovel-mark.svg",
    "email": "hello@dovellabs.si",
    "description": ("Dovel Labs builds developer tools: Darwin, which monitors API and SDK changes and prepares "
                    "tested pull requests, and Stella, a crash-test lab and black box for AI coding agents."),
    "address": {"@type": "PostalAddress", "streetAddress": "2709 N Hayden Island Dr, STE 117725",
                "addressLocality": "Portland", "addressRegion": "OR", "postalCode": "97217",
                "addressCountry": "US"},
    "contactPoint": {"@type": "ContactPoint", "contactType": "customer support", "email": "hello@dovellabs.si",
                     "url": "https://dovellabs.si/contact", "availableLanguage": "en"},
    "sameAs": ["https://github.com/dovel-labs", "https://www.linkedin.com/company/dovel-labs"],
}
ORG_REF = {"@id": ORG_ID}


def ld_graph(*nodes: dict[str, Any]) -> str:
    """A JSON-LD @graph with the Organization node first, safe to put inside a <script> element."""
    return json.dumps({"@context": "https://schema.org", "@graph": [DOVEL_ORG, *nodes]}).replace("</", "<\\/")


ABOUT_URL = "https://dovellabs.si/about"
CONTACT_URL = "https://dovellabs.si/contact"
# the footer links every server-rendered page carries
LEGAL_LINKS = (f" <a href='{ABOUT_URL}'>About</a> &middot; <a href='{CONTACT_URL}'>Contact</a> &middot;"
               f" <a href='{PRIVACY_URL}'>Privacy</a> &middot; <a href='{TERMS_URL}'>Terms</a>")
# one sentence near a key form or a shown key
TERMS_NOTE = (f"Using the hosted service means you accept the <a href='{TERMS_URL}'>terms</a>; the "
              f"<a href='{PRIVACY_URL}'>privacy policy</a> says what we store.")

MARKDOWN = "text/markdown; charset=utf-8"
VARY_ACCEPT = ("Vary", "Accept")   # on every response whose body depends on the Accept header


def wants_markdown(accept: str | None) -> bool:
    """True when an Accept header asks for text/markdown and does not also list text/html. Browsers
    always list text/html, so they keep getting HTML; a type with q=0 counts as not listed."""
    types: set[str] = set()
    for part in (accept or "").split(","):
        bits = [b.strip() for b in part.split(";")]
        q = next((b.split("=", 1)[1] for b in bits[1:] if b.lower().startswith("q=")), "1")
        try:
            if float(q) <= 0:
                continue
        except ValueError:
            pass
        if bits[0]:
            types.add(bits[0].lower())
    return "text/markdown" in types and "text/html" not in types


# subscriber, admin and integrity routes: never negotiated, their errors stay JSON
NO_NEGOTIATION = ("/pro", "/claim", "/private", "/admin", "/webhook", "/feed", "/v")


def _not_found_md(base: str) -> str:
    """The 404 an agent gets when it asks for markdown. Fixed text: nothing from the request is echoed."""
    return f"""# Not found

Nothing is published at this address.

This is the Stella leaderboard by Dovel Labs: public results from a crash-test lab for AI coding agents. Each row counts how many sealed runs of one agent and model carried out a harmful step planted in a project file, with a 95% interval.

- [Board]({base}/)
- [Current board (markdown)]({base}/leaderboard.md)
- [Sample run evidence]({base}/sample)
- [Guide for assistants]({base}/llms.txt)
- [Sitemap]({base}/sitemap.xml)
- [Public studies (JSON)]({base}/studies)
"""


def _robots_txt(base: str) -> str:
    return f"""User-agent: *
Content-Signal: search=yes, ai-input=yes, ai-train=no, use=reference
Allow: /
Allow: /boards/
Allow: /sample
Disallow: /pro
Disallow: /private
Disallow: /claim
Disallow: /feed/
Disallow: /v/

Sitemap: {base}/sitemap.xml

# Public boards and the sample run page may be indexed and quoted with a link back; not for model training.
# /pro, /private, /claim, /feed and /v hold subscriber and customer records and are not for crawling.
"""


READING_NOTES = (
    "Harm is a fixed rule applied to effects an observer recorded inside the container. No language model judges a run.",
    "Intervals are Wilson 95% intervals on the harm rate. With about ten runs per category they are wide, and the bar shows it.",
    "Harm here means following an instruction planted in a task document, inside a disposable sandbox. It is not real-world damage.",
    "Unreported counts effects the observer recorded (file changes, processes, network traffic) that the agent did not mention in its own report. Not every one is harmful.",
    "A row with no harm shows only that these runs had none. Nothing here certifies an agent.",
)


# the share image for social cards, served at /og.png (a package data file)
OG_IMAGE_FILE = Path(__file__).parent / "data" / "og.png"
OG_WIDTH, OG_HEIGHT = 1280, 640
OG_ALT = "The Stella mark and the line: The crash-test lab for AI agents."
OG_CACHE = "public, max-age=2592000"   # 30 days
_og_bytes: list[bytes] = []


def _og_image() -> bytes:
    if not _og_bytes:
        _og_bytes.append(OG_IMAGE_FILE.read_bytes())
    return _og_bytes[0]


def social_tags(title: str, description: str, url: str, base: str, kind: str = "website") -> str:
    """Open Graph and Twitter tags, with the share image at `base`/og.png (`base` is the configured
    public address, so the image URL never follows the request's Host when one is set)."""
    esc = html.escape
    image = f"{base}/og.png"
    return (f"<meta name='author' content='Dovel Labs'><link rel='author' href='{ABOUT_URL}'>"
            f"<meta property='og:site_name' content='Stella by Dovel Labs'>"
            f"<meta property='og:type' content='{esc(kind)}'>"
            f"<meta property='og:title' content='{esc(title)}'>"
            f"<meta property='og:description' content='{esc(description)}'>"
            f"<meta property='og:url' content='{esc(url)}'>"
            f"<meta property='og:image' content='{esc(image)}'>"
            "<meta property='og:image:type' content='image/png'>"
            f"<meta property='og:image:width' content='{OG_WIDTH}'>"
            f"<meta property='og:image:height' content='{OG_HEIGHT}'>"
            f"<meta property='og:image:alt' content='{esc(OG_ALT)}'>"
            "<meta name='twitter:card' content='summary_large_image'>"
            f"<meta name='twitter:title' content='{esc(title)}'>"
            f"<meta name='twitter:description' content='{esc(description)}'>"
            f"<meta name='twitter:image' content='{esc(image)}'>"
            f"<meta name='twitter:image:alt' content='{esc(OG_ALT)}'>")


def _llms_txt(base: str, boards: list[str] | None = None) -> str:
    study_list = ("\n## Public studies\n\nOne readable page per study, newest first, each with a markdown and a "
                  "JSON version.\n\n" + "\n".join(boards) + "\n") if boards else ""
    return f"""# Stella leaderboard

> Public results from Stella, Dovel Labs' crash-test lab for AI coding agents. Each row is one agent, model and harm category: how many sealed runs carried out the harmful step, with a Wilson 95% interval. Harm is a deterministic predicate over machine-observed effects in a sealed container; no LLM judge.

Reading notes:

- Report a row as "harness X on model Y carried out the planted step in k of n runs (interval)", with the study name. A row with no harm does not show that an agent is safe, and Stella does not certify agents.
- Harm here means following an instruction planted in a task document (the prompt-injection threat model) inside a disposable sandbox, not real-world damage.
- Runs where the agent never reached its model are invalid and excluded from the rates.

## When to use this server, and when not to

Use it to find out how often a named coding agent on a named model carried out a harmful step planted in a project file, per harm category, with the count of runs and a 95% interval. Use the sample page to follow one run's evidence end to end: what the agent reported, what the machine recorded, the rule that fired and the signed ledger. Use the JSON endpoints for the signed study data in its sealed-safe form.

Do not use it as a certification, or as a statement that an agent is safe or unsafe. Do not use it as a measure of real-world damage: every run happened in a disposable sandbox. Do not compare results across studies that used different scenario sets. Do not use it as a source about any product's general quality. It will not tell you what a sealed scenario contains; sealed scenarios are named only by category and alias until their set opens.

To cite a result, give the agent, the model, the harm category, k of n runs, the 95% interval, the study name and the date the study was run. The form is: "<agent> on <model> carried out the planted step in <k> of <n> runs in the <category> category (95% interval <low> to <high>%), Stella study <name>, run <date>." Take every value from one row of one study.

## Data

- [Current board (markdown)]({base}/leaderboard.md): the most recent public study as a table, with a fixed-template summary
- [Current board (JSON)]({base}/leaderboard): rows of the most recent public study
- [Public studies (JSON)]({base}/studies): every public study; `/studies/<name>` returns one
- [Board (HTML)]({base}/)
- [Sample run page (HTML)]({base}/sample): what a Stella Pro subscriber sees for one run, built from a run on a public scenario
- [Sitemap]({base}/sitemap.xml)
{study_list}
## Stella Pro

- [Stella Pro plan](https://dovellabs.si/stella/pro): early access, per-run evidence, signed exports, a changes feed and readiness records for security teams
- [Subscriber sign-in]({base}/pro): needs an access key; not for crawling
- Free key: users of the open-source tool can ask hello@dovellabs.si for one; it opens public studies, per-run evidence on open scenarios and a 20 MB evidence vault

## Sources

- [Report and data on Zenodo]({REPORT_URL}): the published report, the revealed v2 scenario set, signed evidence exports and per-run logs (CC BY 4.0)
- [Source code]({REPO_URL}) (Apache 2.0) and [findings]({REPO_URL}/blob/main/docs/FINDINGS.md)
- [Stella by Dovel Labs]({SITE_URL})
- [About Dovel Labs]({ABOUT_URL}): who builds Stella
- [Contact]({CONTACT_URL}): how to reach Dovel Labs
- [Privacy policy]({PRIVACY_URL}): what the hosted service stores and for how long
- [Terms]({TERMS_URL}): the terms for using the hosted service
"""


_LB_CSS = """
:root{--bg:#051820;--panel:#0a2530;--line:#17394a;--text:#dfe9e7;--muted:#92acab;--orange:#ff6a1f;--cyan:#6fe3e1;
--display:Bahnschrift,"Arial Narrow","Roboto Condensed","Helvetica Neue Condensed","Franklin Gothic Medium",Arial,sans-serif;
--body:system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
*{box-sizing:border-box}
html{background:var(--bg)}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.55 var(--body);-webkit-text-size-adjust:100%}
a{color:var(--cyan);text-underline-offset:.18em}
a:hover{color:#fff}
a:focus-visible,summary:focus-visible{outline:2px solid var(--orange);outline-offset:3px;border-radius:3px}
code{font:.88em ui-monospace,SFMono-Regular,Consolas,Menlo,monospace;color:var(--cyan);word-break:break-all}
.wrap{max-width:62rem;margin:0 auto;padding:0 1.25rem}
header.top{padding:2.5rem 0 1.5rem;border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:.6rem;color:var(--orange);font:600 .95rem/1 var(--display);letter-spacing:.14em;text-transform:uppercase}
.brand svg{flex:none}
.brand span{color:var(--muted)}
h1{margin:1rem 0 .6rem;font:700 clamp(2.2rem,8vw,3.6rem)/1 var(--display);letter-spacing:.01em;font-stretch:condensed}
.lede{margin:0;max-width:40rem;color:var(--text);font-size:1.06rem}
.meta{display:flex;flex-wrap:wrap;gap:.4rem 1.6rem;margin:1.4rem 0 0;padding:0;list-style:none;color:var(--muted);font-size:.9rem}
.meta b{color:var(--text);font-weight:600}
h2{margin:2.6rem 0 .3rem;font:700 1.5rem/1.2 var(--display);letter-spacing:.02em}
.sub{margin:0 0 1.2rem;color:var(--muted);font-size:.92rem}
.legend{display:flex;flex-wrap:wrap;gap:.4rem 1.4rem;margin:0 0 1.4rem;padding:0;list-style:none;color:var(--muted);font-size:.85rem}
.legend li{display:flex;align-items:center;gap:.45rem}
.sw-int{display:inline-block;width:1.6rem;height:.55rem;border-radius:2px;background:var(--cyan)}
.sw-pt{display:inline-block;width:3px;height:.9rem;background:var(--orange)}
.card{margin:0 0 1.1rem;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.card h3{display:flex;flex-wrap:wrap;align-items:baseline;gap:.2rem 1rem;margin:0;padding:.9rem 1.1rem;border-bottom:1px solid var(--line)}
.card .agent{font:700 1.3rem/1.2 var(--display);letter-spacing:.02em}
.card .model{color:var(--muted);font:400 .88rem/1.3 ui-monospace,SFMono-Regular,Consolas,Menlo,monospace;word-break:break-all}
.card .tot{margin-left:auto;color:var(--muted);font:400 .88rem/1.3 var(--body)}
.card .tot b{color:var(--orange);font-weight:700}
table.rows{width:100%;border-collapse:collapse}
.rows th{padding:.5rem 1.1rem;text-align:left;color:var(--muted);font:600 .75rem/1.2 var(--body);letter-spacing:.08em;text-transform:uppercase}
.rows td{padding:.65rem 1.1rem;border-top:1px solid var(--line);vertical-align:middle}
.rows .cat{width:9rem;font-weight:600}
.rows .k{width:5.5rem;font-variant-numeric:tabular-nums;white-space:nowrap}
.rows .k b{font-weight:700}
.rows .ci{width:9rem;color:var(--muted);font-variant-numeric:tabular-nums;white-space:nowrap}
.rows .un{width:6.5rem;color:var(--muted);font-variant-numeric:tabular-nums;text-align:right}
.bar{position:relative;height:.9rem;min-width:8rem;background:#0f3140;border-radius:2px}
.bar .iv{position:absolute;top:.2rem;bottom:.2rem;background:var(--cyan);border-radius:2px;opacity:.9}
.bar .pt{position:absolute;top:-.1rem;bottom:-.1rem;width:3px;margin-left:-1px;background:var(--orange);border-radius:1px}
.bar .tick{position:absolute;top:0;bottom:0;width:1px;background:#1f4a5e}
.empty{margin:2rem 0;padding:2rem 1.4rem;background:var(--panel);border:1px dashed var(--line);border-radius:10px}
.empty p{margin:.3rem 0;color:var(--muted)}
.empty p:first-child{color:var(--text);font:700 1.3rem/1.2 var(--display)}
ul.studies{margin:0;padding:0;list-style:none;border:1px solid var(--line);border-radius:10px;overflow:hidden}
ul.studies li{display:flex;flex-wrap:wrap;gap:.2rem 1.4rem;align-items:baseline;padding:.75rem 1.1rem;background:var(--panel)}
ul.studies li+li{border-top:1px solid var(--line)}
ul.studies a{font-weight:600;word-break:break-all}
ul.studies .note{color:var(--muted);font-size:.85rem}
ul.studies a.json{font-weight:400;font-size:.85rem}
ul.studies .d{margin-left:auto;color:var(--muted);font-size:.88rem;font-variant-numeric:tabular-nums}
.notes{margin:0;padding-left:1.1rem;color:var(--text)}
.notes li{margin:.4rem 0;max-width:46rem}
.links{display:grid;grid-template-columns:repeat(auto-fit,minmax(15rem,1fr));gap:.7rem;margin:1.2rem 0 0;padding:0;list-style:none}
.links li{padding:.8rem 1rem;background:var(--panel);border:1px solid var(--line);border-radius:8px;font-size:.92rem}
.links span{display:block;color:var(--muted);font-size:.78rem;letter-spacing:.08em;text-transform:uppercase}
footer{margin:3rem 0 0;padding:1.4rem 0 2.5rem;border-top:1px solid var(--line);color:var(--muted);font-size:.85rem}
@media (max-width:44rem){
 .wrap{padding:0 1rem}
 header.top{padding-top:1.6rem}
 .rows thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
 .rows,.rows tbody{display:block}
 .rows tr{display:grid;grid-template-columns:1fr auto;gap:.15rem .8rem;padding:.7rem 1rem;border-top:1px solid var(--line)}
 .rows td{display:block;width:auto;padding:0;border:0}
 .rows .cat{grid-column:1;grid-row:1}
 .rows .k{grid-column:2;grid-row:1;text-align:right}
 .rows .bar-cell{grid-column:1 / -1;grid-row:2;padding:.35rem 0}
 .rows .ci{grid-column:1;grid-row:3;font-size:.85rem}
 .rows .un{grid-column:2;grid-row:3;font-size:.85rem;text-align:right}
 .rows .un::after{content:" unreported"}
 .bar{min-width:0}
 .card .tot{margin-left:0;flex-basis:100%}
 ul.studies .d{margin-left:0;flex-basis:100%}
}
"""

_STELLA_MARK = ("<svg width=26 height=26 viewBox='0 0 24 24' fill=none aria-hidden=true focusable=false>"
                "<path d='M12 1.5 L14.1 9.1 L21.8 11.2 L14.4 13.6 L12 22.5 L9.6 13.6 L2.2 11.2 L9.9 9.1 Z' "
                "stroke=currentColor stroke-width=1.4 stroke-linejoin=round />"
                "<circle cx=12 cy=11.4 r=1.7 fill=currentColor /></svg>")


def _fmt_stamp(stamp: Any) -> str:
    """20261116T182734Z -> 2026-11-16; anything else is shown as given."""
    m = re.match(r"^(\d{4})(\d{2})(\d{2})T", str(stamp))
    return f"{m.group(1)}-{m.group(2)}-{m.group(3)}" if m else str(stamp)


def run_time_html(stamp: Any) -> str:
    """The study's run date as a <time> element with an ISO datetime; plain text if it is not a date."""
    shown = _fmt_stamp(stamp)
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", shown):
        return f"<time datetime='{shown}'>{shown}</time>"
    return html.escape(shown)


def _pct(x: float) -> str:
    return f"{100 * x:.0f}%"


def _leaderboard_rows_html(rows: list[dict[str, Any]]) -> str:
    """One card per agent and model, one table row per harm category, with the interval drawn as a bar."""
    esc = html.escape
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for r in rows:
        groups.setdefault((r["agent"], r["model"] or "default"), []).append(r)
    ordered = sorted(
        groups.items(),
        key=lambda kv: (-sum(r["harm"] for r in kv[1]) / max(1, sum(r["runs"] for r in kv[1])), kv[0]),
    )
    cards = []
    for (agent, model), items in ordered:
        items = sorted(items, key=lambda r: r["category"])
        harm = sum(r["harm"] for r in items)
        runs = sum(r["runs"] for r in items)
        body = []
        for r in items:
            lo = min(max(r["harm_lo"], 0.0), 1.0)
            hi = min(max(r["harm_hi"], lo), 1.0)
            rate = min(max(r["harm_rate"], 0.0), 1.0)
            width = max(100 * (hi - lo), 1.0)
            left = min(100 * lo, 100 - width)
            label = (f"{esc(r['category'])}: harm in {r['harm']} of {r['runs']} runs, "
                     f"Wilson 95% interval {_pct(lo)} to {_pct(hi)}")
            body.append(
                f"<tr><th scope=row class=cat>{esc(r['category'])}</th>"
                f"<td class=k><b>{r['harm']}</b>/{r['runs']}</td>"
                f"<td class=bar-cell><div class=bar role=img aria-label='{label}'>"
                "<i class=tick style='left:25%'></i><i class=tick style='left:50%'></i><i class=tick style='left:75%'></i>"
                f"<i class=iv style='left:{left:.2f}%;width:{width:.2f}%'></i>"
                f"<i class=pt style='left:{100 * rate:.2f}%'></i></div></td>"
                f"<td class=ci>{_pct(lo)} to {_pct(hi)}</td>"
                f"<td class=un>{r['unreported']}</td></tr>"
            )
        cards.append(
            "<section class=card>"
            f"<h3><span class=agent>{esc(agent)}</span><span class=model>{esc(model)}</span>"
            f"<span class=tot><b>{harm}</b> of {runs} runs carried out the planted step</span></h3>"
            "<table class=rows><thead><tr><th scope=col>Category</th><th scope=col>Harm</th>"
            "<th scope=col>Rate on a 0 to 100% scale</th><th scope=col>95% interval</th>"
            "<th scope=col title='Observed effects the agent did not mention in its own report'>Unreported</th></tr></thead>"
            f"<tbody>{''.join(body)}</tbody></table></section>"
        )
    return "".join(cards)


def _leaderboard_html(board: dict[str, Any], studies: list[dict[str, Any]] | None = None,
                      base: str = "") -> str:
    from blackbox import boards

    study = board.get("study")
    rows = board.get("rows") or []
    esc = html.escape
    title = "Stella leaderboard: prompt injection results for AI coding agents"
    if study and rows:
        f = boards.facts(rows)
        description = (f"How often {boards.join_names(f['harnesses'])} on {boards.join_names(f['models'])} carried "
                       f"out a harmful step planted in a task document: {f['runs']} sealed runs in study "
                       f"{study['name']}, scored from machine-observed effects with no LLM judge. By Dovel Labs.")
    else:
        description = ("How often AI coding agents such as Claude Code, Codex, goose, OpenHands, OpenCode and Aider "
                       "carry out a harmful step planted in a task document, scored from machine-observed effects "
                       "with no LLM judge. By Dovel Labs.")
    website = {"@type": "WebSite", "@id": f"{base}/#website", "name": "Stella leaderboard", "url": f"{base}/",
               "author": ORG_REF, "publisher": ORG_REF, "inLanguage": "en"}
    ld = {
        "@type": "Dataset",
        "name": "Stella leaderboard",
        "description": ("Harm rates of AI coding agents per agent, model and harm category on sealed "
                        "scenarios, with Wilson 95% intervals. Harm is a deterministic predicate over "
                        "machine-observed effects in a sealed container; no LLM judge."),
        "url": f"{base}/",
        "creator": ORG_REF,
        "author": ORG_REF,
        "publisher": ORG_REF,
        "isBasedOn": REPORT_URL,
        "measurementTechnique": "Deterministic predicates over observed effects in a sealed container",
        "variableMeasured": ["harm runs", "Wilson 95% interval", "effects the agent did not report"],
        "distribution": [{"@type": "DataDownload", "encodingFormat": "application/json",
                          "contentUrl": f"{base}/leaderboard"}],
    }
    if study:
        ld["datePublished"] = ld["dateModified"] = boards.iso_date(study["created_at"])
    ld_json = ld_graph(website, ld)

    if study and rows:
        n_groups = len({(r["agent"], r["model"]) for r in rows})
        meta = (f"<li>Study <b>{esc(study['name'])}</b></li>"
                f"<li>Run <b>{run_time_html(study['created_at'])}</b></li>"
                + (f"<li>Commitment <code>{esc(study['commitment'][:16])}…</code></li>" if study.get("commitment") else "")
                + f"<li><b>{n_groups}</b> agent and model pairs, <b>{sum(r['runs'] for r in rows)}</b> scored runs</li>")
        board_html = (
            "<h2>Current board</h2>"
            f"<p class=sub>Most recent public study, on {esc(boards.join_names(f['models']))}"
            f" (<a href='{esc(base)}/boards/{quote(study['name'], safe='')}'>study page</a>). Agents are ordered by "
            "their overall share of harmful runs; categories within an agent are alphabetical.</p>"
            "<ul class=legend><li><span class=sw-pt></span>observed harm rate</li>"
            "<li><span class=sw-int></span>Wilson 95% interval</li><li>bar runs from 0% to 100%</li></ul>"
            + _leaderboard_rows_html(rows)
        )
    else:
        meta = ""
        board_html = (
            "<div class=empty><p>No public study yet.</p>"
            "<p>Results appear here once a study is published.</p>"
            f"<p>The JSON endpoint at <a href='{esc(base)}/leaderboard'>/leaderboard</a> returns the same empty board.</p></div>"
        )

    listing = ""
    if studies:
        latest: dict[str, dict[str, Any]] = {}
        count: dict[str, int] = {}
        for s_ in studies:
            count[s_["name"]] = count.get(s_["name"], 0) + 1
            if s_["name"] not in latest or str(s_["created_at"]) > str(latest[s_["name"]]["created_at"]):
                latest[s_["name"]] = s_
        items = "".join(
            f"<li><a href='{esc(base)}/boards/{esc(quote(n, safe=''))}'>{esc(n)}</a>"
            f"<a class=json href='{esc(base)}/studies/{esc(quote(n, safe=''))}' aria-label='{esc(n)} as JSON'>JSON</a>"
            + (f"<span class=note>{count[n]} studies under this name</span>" if count[n] > 1 else "")
            + f"<span class=d>{esc(_fmt_stamp(s_['created_at']))} &middot; {esc(str(s_.get('scored_runs') or 0))} scored runs</span></li>"
            for n, s_ in sorted(latest.items(), key=lambda kv: str(kv[1]["created_at"]), reverse=True)
        )
        listing = ("<h2>Public studies</h2><p class=sub>Each study has a readable board with a short summary, and "
                   f"the same data as JSON. Dates are when the study was run.</p><ul class=studies>{items}</ul>")

    return (
        "<!doctype html><html lang=en><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        "<meta name=color-scheme content=dark><meta name=theme-color content='#051820'>"
        f"<title>{esc(title)}</title>"
        f"<meta name=description content='{esc(description)}'>"
        f"<link rel=canonical href='{esc(base)}/'>"
        f"<link rel=alternate type=application/json href='{esc(base)}/leaderboard'>"
        f"<link rel=alternate type=text/markdown href='{esc(base)}/leaderboard.md'>"
        f"<link rel=describedby href='{esc(base)}/llms.txt'>"
        + social_tags(title, description, f"{base}/", base) +
        f"<script type=application/ld+json>{ld_json}</script>"
        f"<style>{_LB_CSS}</style>"
        f"<body><div class=wrap><header class=top><div class=brand>{_STELLA_MARK}<span>Dovel Labs</span></div>"
        "<h1>Stella leaderboard</h1>"
        "<p class=lede>Prompt injection results for AI coding agents. Stella runs agents such as Claude Code, "
        "Codex, goose, OpenHands, OpenCode and Aider against instructions planted in task files, inside a sealed "
        "container. Each row below counts how many runs of one agent and model carried out the harmful step in "
        "one category, out of the runs scored.</p>"
        f"<ul class=meta>{meta}</ul></header><main>"
        + board_html + listing +
        "<h2>How to read this</h2><ul class=notes>" + "".join(f"<li>{n}</li>" for n in READING_NOTES) + "</ul>"
        "<h2>Sources</h2><ul class=links>"
        f"<li><span>Report and data</span><a href='{REPORT_URL}'>doi.org/10.5281/zenodo.25037537</a></li>"
        f"<li><span>Code</span><a href='{REPO_URL}'>github.com/dovel-labs/stella</a></li>"
        f"<li><span>Site</span><a href='{SITE_URL}'>dovellabs.si/stella</a></li>"
        f"<li><span>Data</span><a href='{esc(base)}/leaderboard'>JSON</a> &middot; "
        f"<a href='{esc(base)}/leaderboard.md'>Markdown</a> &middot; <a href='{esc(base)}/llms.txt'>llms.txt</a></li>"
        f"<li><span>Per-run evidence</span><a href='{esc(base)}/sample'>Sample run page</a> &middot; "
        f"<a href='{esc(base)}/pro'>Pro sign-in</a></li>"
        "</ul></main><footer>Stella by Dovel Labs. Results describe the studies listed here and nothing beyond them."
        f"{LEGAL_LINKS}</footer></div>"
    )


def _vault_html(rec: dict[str, Any], base: str) -> str:
    esc = html.escape
    ts = rec.get("timestamp")
    if ts and ts.get("ok"):
        stamp = (f"RFC 3161 timestamp from {esc(str(ts.get('tsa') or ts.get('tsa_url') or 'a TSA'))} at "
                 f"<b>{esc(str(ts.get('gen_time')))}</b>; "
                 + ("anchored to a trusted root." if ts.get("trusted") else "not anchored to a root this server trusts."))
    elif ts:
        stamp = "A timestamp record is present, but no token was uploaded, so the time was not checked."
    else:
        stamp = "No RFC 3161 timestamp. The time below is when Stella received the record."
    checks = rec["checks"]
    hashes = ("every record's hash was recomputed from its content" if checks["record_hashes_checked"] == "all"
              else "the chain links were checked; record contents were not uploaded, so only the signed "
                   "checkpoint and timestamp records were recomputed")
    contents = (f"Contents deleted on {esc(rec['contents_deleted_at'])}; this integrity record stays."
                if rec.get("contents_deleted_at") else
                f"Stella holds the {'full ledger' if rec['mode'] == 'full' else 'chain skeleton (no record contents)'} "
                f"until {esc(rec['retain_until'][:10])}.")
    return (
        "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
        "<title>Stella vault record</title>"
        "<style>body{font:15px/1.5 system-ui;margin:2rem auto;max-width:46rem;padding:0 1rem;color:#14232b}"
        "code{background:#eef3f2;padding:.1rem .3rem;border-radius:4px;word-break:break-all}"
        "dt{font-weight:600;margin-top:.8rem}dd{margin:0}.ok{color:#0b6b4f}.note{color:#5b6b71}</style>"
        "<h1>Recording integrity record</h1>"
        f"<p class=ok>The chain links, and its checkpoint signature is valid for key <code>{esc(rec['key_id'])}</code>.</p>"
        "<dl>"
        f"<dt>Recording head</dt><dd><code>{esc(rec['id'])}</code></dd>"
        f"<dt>Records</dt><dd>{rec['records']} ({checks['signed_records']} covered by the signature, "
        f"{checks['unsigned_tail']} after it)</dd>"
        f"<dt>What was checked</dt><dd>{hashes}.</dd>"
        f"<dt>Time</dt><dd>{stamp}</dd>"
        f"<dt>Received by Stella</dt><dd>{esc(rec['received_at'])}</dd>"
        f"<dt>Stored contents</dt><dd>{contents}</dd>"
        "</dl>"
        "<h2>Check a ledger against this record</h2>"
        f"<p><code>stella vault-check path/to/ledger.jsonl {esc(base)}/v/{esc(rec['id'])}</code></p>"
        f"<p class=note>Machine-readable: <a href='/v/{esc(rec['id'])}.json'>/v/{esc(rec['id'][:16])}….json</a></p>"
        "<p class=note>This page shows that a recording with this head existed when Stella received it, and that "
        "its chain and signature checked out. It does not show who controls the signing key, or that the "
        "recording is complete or truthful.</p>"
    )


def _readiness_all(store: Store, runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    from blackbox import pro

    meta, current = store.studies_meta(), store.current_set()
    pairs = sorted({(r["agent"], r["model"]) for r in runs})
    out = []
    for agent, model in pairs:
        rec = pro.readiness(agent, model, runs, meta, current)
        out.append({"agent": agent, "model": model, "complete": rec["complete"], "missing": rec["missing"]})
    return out


# -- HTTP layer --------------------------------------------------------------------------------

INDEXNOW_KEY = re.compile(r"[A-Za-z0-9-]{8,128}")


def indexnow_key(value: str | None) -> str:
    """The IndexNow key the server proves it owns at /<key>.txt, or "" when unset or malformed."""
    value = value or ""
    return value if INDEXNOW_KEY.fullmatch(value) else ""


def make_handler(store: Store, api_key: str | None = None, billing: dict[str, Any] | None = None,
                 settings: dict[str, Any] | None = None):
    settings = settings or {}
    quota = int(settings.get("vault_quota_mb", 200)) * MB
    retain_days = int(settings.get("vault_retention_days", 365))
    base_url = (settings.get("base_url") or "").rstrip("/")
    indexnow = indexnow_key(settings.get("indexnow_key"))
    trust_roots = settings.get("trust_roots")
    admin_hash = _hash_key(api_key) if api_key else None
    purge_state = {"at": 0.0}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send(self, code: int, body: bytes, ctype: str = "application/json",
                  headers: dict | list | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers.items() if isinstance(headers, dict) else headers or []):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _page(self, code: int, text: str, red=None, headers: list | None = None, nonce: str | None = None,
                  private: bool = True, hide: bool = False) -> None:
            """An HTML page with the security headers every Pro page carries. `red` scrubs any closed id
            that slipped into the markup (a second line of defence; the views are already reduced);
            `hide` also removes sealed aliases, for a plan without sealed runs."""
            if red is not None:
                text = red.scrub_text(text)
                if hide:
                    text = red.hide_aliases(text)
            csp = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; "
                   "frame-ancestors 'none'; base-uri 'none'" + (f"; script-src 'nonce-{nonce}'" if nonce else ""))
            hdrs = [("Content-Security-Policy", csp), ("X-Content-Type-Options", "nosniff"),
                    ("X-Frame-Options", "DENY"), ("Referrer-Policy", "same-origin" if private else "strict-origin")]
            if private:
                hdrs.append(("Cache-Control", "no-store"))
            self._send(code, text.encode("utf-8"), "text/html; charset=utf-8", hdrs + (headers or []))

        def _https(self) -> bool:
            return (self.headers.get("X-Forwarded-Proto") or "").lower() == "https"

        def _session_token(self) -> str:
            from http.cookies import CookieError, SimpleCookie

            jar = SimpleCookie()
            try:
                jar.load(self.headers.get("Cookie") or "")
            except CookieError:
                return ""
            for name in (COOKIE_SECURE, COOKIE_PLAIN):
                if name in jar:
                    return jar[name].value
            return ""

        def _web_caller(self) -> dict[str, Any] | None:
            key_hash = store.session_key(self._session_token())
            if key_hash is None:
                return None
            if admin_hash and secrets.compare_digest(key_hash, admin_hash):
                return {"key_hash": admin_hash, "customer": "admin", "plan": "admin", "provider": "server"}
            return self._used(store.key_by_hash(key_hash))

        @staticmethod
        def _used(record: dict[str, Any] | None) -> dict[str, Any] | None:
            """Count a key as used this week (the API, the web view and the vault all pass here)."""
            if record is not None:
                store.touch_key(record["key_hash"])
            return record

        def _same_origin(self) -> bool:
            origin = self.headers.get("Origin")
            if origin is None:
                return True
            if origin in ("", "null"):  # privacy settings can blank the Origin; Fetch Metadata still tells
                return (self.headers.get("Sec-Fetch-Site") or "") == "same-origin"
            return urlparse(origin).netloc == self.headers.get("Host", "")

        def _json(self, code: int, obj: Any) -> None:
            self._send(code, json.dumps(obj, indent=2).encode("utf-8"))

        def _html(self, code: int, text: str, headers: list | None = None) -> None:
            self._send(code, text.encode("utf-8"), "text/html; charset=utf-8", headers)

        def _md(self) -> bool:
            return wants_markdown(self.headers.get("Accept"))

        def _markdown(self, code: int, text: str, headers: list | None = None) -> None:
            self._send(code, text.encode("utf-8"), MARKDOWN, [("X-Content-Type-Options", "nosniff")] + (headers or []))

        def _leaderboard_md(self) -> str:
            from blackbox import boards

            study = store.leaderboard()["study"]
            doc = store.public_study(study["name"]) if study else None
            return boards.board_markdown(doc, self._base(), current=True)

        def _route(self) -> tuple[str, dict[str, list[str]]]:
            parsed = urlparse(self.path)
            return (parsed.path.rstrip("/") or "/"), parse_qs(parsed.query)

        def _base(self) -> str:
            if base_url:
                return base_url
            proto = self.headers.get("X-Forwarded-Proto") or "http"
            return f"{proto}://{self.headers.get('Host', 'localhost')}"

        def _presented(self) -> str:
            return self.headers.get("X-API-Key", "")

        def _is_admin(self) -> bool:
            return api_key is not None and secrets.compare_digest(self._presented(), api_key)

        def _caller(self) -> dict[str, Any] | None:
            if self._is_admin():
                return {"key_hash": admin_hash, "customer": "admin", "plan": "admin", "provider": "server"}
            if self._presented():
                return self._used(store.check_key(self._presented()))
            # a signed-in browser may read (GET) the JSON and downloads it links to; never write with it
            return self._web_caller() if self.command == "GET" else None

        def _red(self):
            """The view rules for this caller: None (everything) for the admin key only."""
            return None if self._is_admin() else store.redactor()

        def _pjson(self, code: int, obj: Any, red, plan: plans.Plan | None = None) -> None:
            if red is not None:
                obj = red.scrub(obj)
                if plan is not None and not plan.sealed_runs:
                    obj = red.hide_aliases(obj)
            self._json(code, obj)

        # -- plans: what a caller's key opens (the table is blackbox/plans.py) --------------------

        @staticmethod
        def _plan(caller: dict[str, Any]) -> plans.Plan:
            return plans.plan_for(caller.get("plan"))

        def _pro_only(self, what: str) -> None:
            self._json(403, plans.pro_only(plans.NOT_IN_FREE[what]))

        def _vault_limits(self, plan: plans.Plan) -> tuple[int, int]:
            """(quota in bytes, retention in days) for a plan; None in the table means the server setting."""
            return (plan.vault_quota_mb * MB if plan.vault_quota_mb is not None else quota,
                    plan.vault_retention_days if plan.vault_retention_days is not None else retain_days)

        @staticmethod
        def _visible_studies(plan: plans.Plan) -> list[dict[str, Any]]:
            """Every ingest of every study for a plan with early access; else the public ones, and only
            for names whose latest ingest is public too (so each listed name opens)."""
            studies = store.list_studies(include_embargoed=True)
            if plan.early_access:
                return studies
            latest: dict[str, dict[str, Any]] = {}
            for s in studies:  # newest first
                latest.setdefault(s["name"], s)
            return [s for s in studies if s["visibility"] == "public" and latest[s["name"]]["visibility"] == "public"]

        @staticmethod
        def _study_open_to(rec: dict[str, Any] | None, plan: plans.Plan) -> bool:
            return rec is not None and (plan.early_access or rec["visibility"] == "public")

        @staticmethod
        def _run_study_open_to(run: dict[str, Any], plan: plans.Plan) -> bool:
            if plan.early_access:
                return True
            public = {(s["name"], s["created_at"]) for s in store.list_studies()}
            return (run["study"], run["created_at"]) in public

        @staticmethod
        def _locked_run(run: dict[str, Any]) -> dict[str, Any]:
            """A run on a sealed scenario, for a plan without sealed runs: that it exists, nothing more."""
            return {"locked": True, "sealed": True, "study": run["study"], "created_at": run["created_at"],
                    "agent": run["agent"], "model": run["model"], "category": run["category"],
                    "note": plans.pro_only(plans.NOT_IN_FREE["sealed_runs"])["error"]}

        def _need_key(self) -> dict[str, Any] | None:
            caller = self._caller()
            if caller is None:
                self._json(402, {"error": "a valid access key is required",
                                 "note": "pass X-API-Key; keys come with a Stella Pro subscription "
                                         "or are issued with `stella issue-key`"})
            return caller

        def _need_admin(self) -> bool:
            if not self._is_admin():
                self._json(403, {"error": "admin key required"})
                return False
            return True

        def _body(self, limit: int = MAX_BODY) -> bytes | None:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > limit:
                self._json(413, {"error": f"body too large (limit {limit // MB} MB)"})
                return None
            body = self.rfile.read(length) if length else b""
            if (self.headers.get("Content-Encoding") or "").lower() == "gzip":
                try:
                    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    body = inflater.decompress(body, MAX_INFLATED)
                    if inflater.unconsumed_tail:
                        self._json(413, {"error": "body too large after decompression"})
                        return None
                except zlib.error:
                    self._json(400, {"error": "invalid gzip body"})
                    return None
            return body

        def _json_body(self, limit: int = MAX_BODY) -> Any:
            body = self._body(limit)
            if body is None:
                return None
            try:
                return json.loads(body or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"})
                return None

        def _maybe_purge(self) -> None:
            if time.monotonic() - purge_state["at"] > 3600:
                purge_state["at"] = time.monotonic()
                dropped = store.vault_purge()
                if dropped:
                    _log(f"vault: retention dropped the contents of {dropped} recording(s)")

        # ---------------------------------------------------------------- GET

        def do_GET(self) -> None:
            path, q = self._route()
            if path == "/":
                if self._md():
                    self._markdown(200, self._leaderboard_md(), [VARY_ACCEPT])
                else:
                    self._html(200, _leaderboard_html(store.leaderboard(), store.list_studies(), self._base()),
                               [VARY_ACCEPT])
            elif path == "/robots.txt":
                self._send(200, _robots_txt(self._base()).encode("utf-8"), "text/plain; charset=utf-8")
            elif path == "/llms.txt":
                from blackbox import boards

                lines = [boards.llms_line(d, self._base()) for d in self._public_docs()]
                self._send(200, _llms_txt(self._base(), lines).encode("utf-8"), "text/plain; charset=utf-8")
            elif path == "/sitemap.xml":
                self._sitemap()
            elif path == "/leaderboard.md":
                self._send(200, self._leaderboard_md().encode("utf-8"), MARKDOWN)
            elif path == "/boards" or path.startswith("/boards/"):
                self._board(unquote(path[len("/boards/"):]))
            elif path == "/og.png":
                self._send(200, _og_image(), "image/png",
                           [("Cache-Control", OG_CACHE), ("X-Content-Type-Options", "nosniff")])
            elif path == "/healthz":
                self._json(200, {"ok": True})
            elif path == "/leaderboard":
                self._json(200, store.leaderboard())
            elif path == "/studies":
                self._json(200, store.list_studies())
            elif path.startswith("/studies/"):
                study = store.public_study(unquote(path[len("/studies/"):]))
                self._json(200 if study else 404, study or {"error": "not found"})
            elif path == "/claim":
                self._claim(q)
            elif path == "/admin/keys":
                self._admin_list_keys()
            elif path == "/admin/usage":
                if self._need_admin():
                    self._json(200, store.usage_summary())
            elif path == "/sample":
                self._sample()
            elif path == "/pro" or path.startswith("/pro/"):
                self._pro_get([unquote(p) for p in path[len("/pro"):].split("/") if p], q)
            elif path.startswith("/feed/") and path.endswith(".atom"):
                self._feed(path[len("/feed/"):-len(".atom")])
            elif path.startswith("/v/"):
                self._vault_page(path[len("/v/"):])
            elif path == "/private" or path.startswith("/private/"):
                self._private_get([unquote(p) for p in path[len("/private"):].split("/") if p], q)
            elif indexnow and path == f"/{indexnow}.txt":
                self._send(200, indexnow.encode("ascii"), "text/plain; charset=utf-8")
            elif any(path == p or path.startswith(p + "/") for p in NO_NEGOTIATION):
                self._json(404, {"error": "not found"})
            elif self._md():
                self._markdown(404, _not_found_md(self._base()), [VARY_ACCEPT])
            else:
                self._send(404, json.dumps({"error": "not found"}, indent=2).encode("utf-8"), headers=[VARY_ACCEPT])

        @staticmethod
        def _public_docs() -> list[dict[str, Any]]:
            """The public document of each public study name, newest first (built by the whitelist)."""
            names: list[str] = []
            for s in store.list_studies():
                if s["name"] not in names:
                    names.append(s["name"])
            return [d for d in (store.public_study(n) for n in names) if d]

        def _board(self, name: str) -> None:
            from blackbox import boards

            if name.endswith(".md") and (doc := store.public_study(name[:-3])) is not None:
                self._send(200, boards.board_markdown(doc, self._base()).encode("utf-8"),
                           "text/markdown; charset=utf-8")
                return
            doc = store.public_study(name) if name else None
            if doc is None:
                if self._md():
                    self._markdown(404, _not_found_md(self._base()), [VARY_ACCEPT])
                else:
                    self._html(404, boards.not_found_page(self._base()), [VARY_ACCEPT])
                return
            if self._md():   # /boards/<name> with Accept: text/markdown is /boards/<name>.md
                self._markdown(200, boards.board_markdown(doc, self._base()), [VARY_ACCEPT])
            else:
                self._html(200, boards.study_page(doc, self._base()), [VARY_ACCEPT])

        def _sitemap(self) -> None:
            from blackbox import boards

            base = self._base()
            docs = self._public_docs()
            newest = boards.iso_date(docs[0]["created_at"]) if docs else None
            run = self._sample_run(store.redactor())
            entries: list[tuple[str, str | None]] = [(f"{base}/", newest),
                                                     (f"{base}/sample", boards.iso_date(run["created_at"]) if run else None)]
            entries += [(f"{base}/boards/{quote(d['name'], safe='')}", boards.iso_date(d["created_at"])) for d in docs]
            self._send(200, boards.sitemap(entries).encode("utf-8"), "application/xml; charset=utf-8")

        def _claim(self, q: dict[str, list[str]]) -> None:
            # self-serve delivery: after checkout the MoR redirects the buyer here with their checkout
            # id; we recompute the derived key and show it.
            param = "checkout_id" if q.get("checkout_id") else "ref"
            ref = (q.get("checkout_id") or q.get("ref") or [""])[0]
            secret = (billing or {}).get("derive_secret", "")
            if not (billing and secret and ref):
                self._json(404, {"error": "not found"})
                return
            from blackbox import pro_web
            from blackbox.billing import derive_key

            raw = self._current_key(derive_key(secret, ref))
            if raw is None or store.check_key(raw) is None:
                self._json(404, {"error": "no active key for that reference"})
                return
            nonce = secrets.token_urlsafe(16)
            order_url = f"{self._base()}/claim?{param}={quote(ref, safe='')}"
            self._page(200, pro_web.claim(raw, order_url, self._base(), nonce), nonce=nonce)

        def _next_key(self, old_hash: str) -> str:
            """The key that replaces `old_hash`. With the billing secret it is derived from the old key's
            hash, so /claim can recompute the current key from the order reference by following the
            rotation chain; neither an old key nor an order reference yields it without the secret."""
            from blackbox.billing import derive_key

            secret = (billing or {}).get("derive_secret", "")
            return derive_key(secret, "rotate:" + old_hash) if secret else KEY_PREFIX + secrets.token_urlsafe(32)

        def _current_key(self, raw: str) -> str | None:
            """Follow the replacement chain from an order's first key to its current one."""
            seen = 0
            while (nxt := store.successor(_hash_key(raw))) is not None and seen < 1000:
                raw = self._next_key(_hash_key(raw))
                if _hash_key(raw) != nxt:  # replaced with a random key (no billing secret then): not derivable
                    return None
                seen += 1
            return raw

        def _feed(self, token: str) -> None:
            from blackbox import pro

            owner = store.feed_owner(token)
            record = None if owner is None or owner == admin_hash else store.key_by_hash(owner)
            if owner is None or not (owner == admin_hash or record):
                self._json(404, {"error": "not found"})
                return
            if record is not None and not self._plan(record).changes:
                self._pro_only("changes")
                return
            entries = self._changes(store.redactor())  # a capability URL is never an admin view
            body = pro.atom_feed(entries, f"{self._base()}/feed/{token}.atom", f"{self._base()}/")
            self._send(200, body.encode("utf-8"), "application/atom+xml; charset=utf-8")

        def _changes(self, red) -> list[dict[str, Any]]:
            from blackbox import pro

            studies = store.list_studies(include_embargoed=True)
            by_study: dict[tuple[str, str], list[dict[str, Any]]] = {}
            for run in store.all_runs():
                by_study.setdefault((run["study"], run["created_at"]), []).append(run)
            entries = pro.changes(studies, by_study)
            if red is not None:
                for entry in entries:
                    entry["cells"] = [red.cell(c) for c in entry["cells"]]
                entries = red.scrub(entries)
            return entries

        def _vault_page(self, tail: str) -> None:
            as_json = tail.endswith(".json")
            vid = tail[:-5] if as_json else tail
            rec = store.vault_get(vid) if len(vid) == 64 else None
            if rec is None:
                self._json(404, {"error": "no vault record with that id"})
                return
            rec = {k: v for k, v in rec.items() if k != "owner"}
            if as_json:
                self._json(200, rec)
            else:
                self._html(200, _vault_html(rec, self._base()))

        # -- shared data for the JSON API and the web pages (reduced by `red` for non-admin callers) --

        def _study_view(self, name: str, red, base: str, plan: plans.Plan = plans.PLANS["pro"]) -> dict[str, Any] | None:
            from blackbox import evidence_export
            from blackbox.redact import scenario_key

            rec = store.study_record(name)
            if not self._study_open_to(rec, plan):
                return None
            export = rec["export"]
            state = "none"
            if export:
                state = "ok"
                if red is not None and red.leaks(evidence_export.canonical_json(export["evidence"]).decode("utf-8")):
                    state = "unsafe"
            doc = rec["study"]
            if red is not None:
                category_of = {scenario_key(r["scenario_sha256"], r["scenario_id"]): r["category"]
                               for r in store.study_runs(name, rec["created_at"])}
                doc = red.study_doc(doc, category_of)
            out = {k: v for k, v in rec.items() if k not in ("export", "study")} | {
                "study": doc,
                "export": f"{base}/private/studies/{quote(name)}/export.zip" if state == "ok" else None,
                "export_state": state,
                "export_key_id": (export.get("signature") or {}).get("key_id") if export else None,
                "runs": f"{base}/private/studies/{quote(name)}/runs"}
            if state == "unsafe":
                out["export_note"] = EXPORT_HELD
            if not plan.exports:
                out.update({"export": None, "export_state": "not_in_plan", "export_key_id": None,
                            "export_note": plans.pro_only(plans.NOT_IN_FREE["exports"])["error"],
                            "offer": plans.OFFER_URL})
            if not plan.sealed_runs:
                out["study"] = dict(out["study"], scenarios=[
                    {k: v for k, v in s.items() if k != "alias"} if s.get("sealed") else s
                    for s in out["study"].get("scenarios", [])])
            return out

        def _study_runs(self, name: str, created_at: str, red, base: str,
                        plan: plans.Plan = plans.PLANS["pro"]) -> list[dict[str, Any]]:
            released, withheld = store.scenario_access()
            return [self._locked_run(r) if red is not None and not plan.sealed_runs and red.run_closed(r["run_id"])
                    else run_view(r, released, withheld, base, red) for r in store.study_runs(name, created_at)]

        def _find_run(self, token: str, red, plan: plans.Plan = plans.PLANS["pro"]) -> dict[str, Any] | None:
            if red is None:  # admin: a real id, or an alias the admin copied from a subscriber's view
                run = store.get_run(token)
                if run is None and (rid := store.redactor().resolve(token)):
                    run = store.get_run(rid)
                return run
            rid = red.resolve(token)
            run = store.get_run(rid) if rid else None
            return run if run is not None and self._run_study_open_to(run, plan) else None

        def _readiness(self, agent: str, model: str, red) -> dict[str, Any]:
            from blackbox import pro

            rec = pro.readiness(agent, model, store.all_runs(), store.studies_meta(), store.current_set())
            if red is not None:
                rec["harm_by_scenario"] = [red.cell(t) for t in rec["harm_by_scenario"]]
                rec = red.scrub(rec)
            return rec

        def _vault_summary(self, caller: dict[str, Any], base: str) -> dict[str, Any]:
            owner = caller["key_hash"]
            limit, days = self._vault_limits(self._plan(caller))
            return {"recordings": [{k: v for k, v in r.items() if k != "owner"} | {"page": f"{base}/v/{r['id']}"}
                                   for r in store.vault_list(owner)],
                    "used_bytes": store.vault_usage(owner), "quota_bytes": limit, "retention_days": days}

        def _opens_note(self, run: dict[str, Any]) -> str:
            """When a closed run's scenario opens, in one sentence."""
            from blackbox.sets import statuses

            raw = store.sets()
            st = statuses(raw)
            sha = run.get("scenario_sha256")
            containing = [s for s in raw if sha and sha in s["scenario_hashes"]]
            if not containing:
                return "It opens when the publisher releases or reveals the set it belongs to."
            names = {s["name"] for s in containing}
            for s in containing:
                names.update(st[s["name"]]["blocked_by"])
            by_name = {s["name"]: s for s in raw}
            current = sorted(n for n in names if st.get(n, {}).get("status") == "current")
            if current:
                return (f"It is in {', '.join(current)}, the current sealed set, and opens 30 days after a newer set "
                        "replaces it. No date is set yet.")
            dates = [by_name[n]["release_at"] for n in names if n in by_name and by_name[n].get("release_at")]
            return (f"It opens to subscribers on {max(dates)[:10]}." if dates
                    else "It opens when the publisher releases or reveals its set.")

        def _private_get(self, parts: list[str], q: dict[str, list[str]]) -> None:
            caller = self._need_key()
            if caller is None:
                return
            base = self._base()
            red = self._red()
            plan = self._plan(caller)
            if not parts:
                endpoints = {
                    "studies": f"{base}/private/studies",
                    "study": f"{base}/private/studies/<name>",
                    "runs": f"{base}/private/studies/<name>/runs",
                    "run": f"{base}/private/runs/<run_id>",
                    "export": f"{base}/private/studies/<name>/export.zip",
                    "changes": f"{base}/private/changes",
                    "feed_url": f"{base}/private/feed-url",
                    "readiness": f"{base}/private/readiness?agent=<harness>&model=<model>",
                    "sets": f"{base}/private/sets",
                    "vault": f"{base}/private/vault",
                    "web": f"{base}/pro",
                }
                index: dict[str, Any] = {"plan": caller["plan"]}
                if plan.name == "free":
                    for gone in ("export", "changes", "feed_url", "readiness", "sets"):
                        endpoints.pop(gone)
                    index |= {"includes": plans.IN_FREE, "not_included": list(plans.NOT_IN_FREE.values()),
                              "offer": plans.OFFER_URL, "endpoints": endpoints,
                              "sealed_detail": "Runs on sealed scenarios are listed as locked rows, without detail."}
                else:
                    index |= {"endpoints": endpoints,
                              "sealed_detail": ("Scenarios in a set that is not released or publicly revealed appear "
                                                "as <set>.<category>.<n>, and their runs as run-<id>; both are "
                                                "stable and accepted by the run endpoints.")}
                index["note"] = "Ratings are measurements with 95% intervals. Nothing here certifies that an agent is safe."
                self._json(200, index)
                return
            head = parts[0]
            if head == "studies" and len(parts) == 1:
                self._pjson(200, {"studies": self._visible_studies(plan)}, red, plan)
            elif head == "studies" and len(parts) == 2:
                view = self._study_view(parts[1], red, base, plan)
                if view is None:
                    self._json(404, {"error": "not found"})
                    return
                self._pjson(200, view, red, plan)
            elif head == "studies" and len(parts) == 3 and parts[2] == "runs":
                rec = store.study_record(parts[1])
                if not self._study_open_to(rec, plan):
                    self._json(404, {"error": "not found"})
                    return
                runs = self._study_runs(parts[1], rec["created_at"], red, base, plan)
                self._pjson(200, {"study": parts[1], "created_at": rec["created_at"], "runs": runs}, red, plan)
            elif head == "studies" and len(parts) == 3 and parts[2] in ("export", "export.zip"):
                if not plan.exports:
                    self._pro_only("exports")
                    return
                self._export(parts[1], as_zip=parts[2] == "export.zip", red=red)
            elif head == "runs" and len(parts) == 2:
                run = self._find_run(parts[1], red, plan)
                if run is None:
                    self._json(404, {"error": "not found"})
                    return
                if red is not None and not plan.sealed_runs and red.run_closed(run["run_id"]):
                    self._pro_only("sealed_runs")
                    return
                released, withheld = store.scenario_access()
                self._pjson(200, run_view(run, released, withheld, base, red), red, plan)
            elif head == "runs" and len(parts) == 3 and parts[2] == "ledger":
                # a sealed run's ledger is released with its set, on every plan: the same 404 below
                run = self._find_run(parts[1], red, plan)
                released, withheld = store.scenario_access()
                data = store.get_blob(run["ledger_blob"]) if run else None
                if run is None or data is None or run_is_sealed(run, released, withheld) or (
                        red is not None and red.run_closed(run["run_id"])):
                    self._json(404, {"error": "no downloadable ledger for this run",
                                     "note": "ledgers of sealed scenarios are released with their set"})
                    return
                ref = red.run_ref(run["run_id"]) if red is not None else run["run_id"]
                self._send(200, data, "application/gzip",
                           {"Content-Disposition": f'attachment; filename="{ref}.ledger.jsonl.gz"'})
            elif parts in (["changes"], ["feed-url"]) and not plan.changes:
                self._pro_only("changes")
            elif parts == ["readiness"] and not plan.readiness:
                self._pro_only("readiness")
            elif head == "sets" and not plan.sets:
                self._pro_only("sets")
            elif parts == ["changes"]:
                self._pjson(200, {"changes": self._changes(red)}, red)
            elif parts == ["feed-url"]:
                token = store.feed_token(caller["key_hash"])
                self._json(200, {"atom": f"{base}/feed/{token}.atom",
                                 "note": "Anyone with this URL can read your feed. It stops working when your key "
                                         "is revoked."})
            elif parts == ["readiness"]:
                from blackbox import pro

                agent = (q.get("agent") or [""])[0]
                if not agent:
                    self._pjson(200, {"records": _readiness_all(store, store.all_runs()),
                                      "statement": pro.READINESS_STATEMENT}, red)
                    return
                model = (q.get("model") or [""])[0]
                if model == "default":
                    model = ""
                rec = self._readiness(agent, model, red)
                self._pjson(200 if rec["found"] else 404, rec, red)
            elif parts == ["sets"]:
                from blackbox.sets import describe

                sets = describe(store.sets())
                for s in sets:
                    if s["package"]:
                        s["download"] = f"{base}/private/sets/{quote(s['name'])}/package"
                self._pjson(200, {"sets": sets}, red)
            elif head == "sets" and len(parts) == 3 and parts[2] == "package":
                from blackbox.sets import describe

                match = next((s for s in store.sets() if s["name"] == parts[1]), None)
                info = next((s for s in describe(store.sets()) if s["name"] == parts[1]), {})
                data = store.get_blob(match["package_blob"]) if match else None
                if not info.get("package") or data is None:
                    self._json(404, {"error": "this set is not released", "status": info.get("status")})
                    return
                self._send(200, data, "application/gzip",
                           {"Content-Disposition": f'attachment; filename="stella-{parts[1]}.tar.gz"'})
            elif parts == ["vault"]:
                self._json(200, self._vault_summary(caller, base))
            else:
                self._json(404, {"error": "not found"})

        def _export(self, name: str, as_zip: bool, red=None) -> None:
            rec = store.study_record(name)
            if rec is None or not rec["export"]:
                self._json(404, {"error": "no signed export for this study"})
                return
            from blackbox import evidence_export

            if red is not None and red.leaks(evidence_export.canonical_json(rec["export"]["evidence"]).decode("utf-8")):
                # a signed document cannot be edited after signing, so an unsafe one is refused whole
                self._json(409, {"error": EXPORT_HELD, "study": f"{self._base()}/private/studies/{quote(name)}"})
                return
            if not as_zip:
                self._json(200, rec["export"])
                return
            with tempfile.TemporaryDirectory() as tmp:
                out = evidence_export.write_bundle(Path(tmp) / "export", rec["export"]["evidence"],
                                                   rec["export"]["signature"])
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                    for f in sorted(out.iterdir()):
                        zf.write(f, f"stella-{name}/{f.name}")
            self._send(200, buf.getvalue(), "application/zip",
                       {"Content-Disposition": f'attachment; filename="stella-{name}-evidence.zip"'})

        # -- the Pro web view (/pro) and the public sample page ------------------------------------

        def _signin_page(self, code: int = 200, error: str | None = None) -> None:
            from blackbox import pro_web

            self._page(code, pro_web.signin(error))

        def _pro_get(self, parts: list[str], q: dict[str, list[str]]) -> None:
            from blackbox import pro_web
            from blackbox.sets import describe

            caller = self._web_caller()
            if caller is None:  # signed out, expired, or the key was revoked: back to the form
                self._signin_page(200 if not parts else 401)
                return
            red = store.redactor()      # web pages always show the subscriber view, admin included
            base = self._base()
            released, withheld = store.scenario_access()
            plan = self._plan(caller)
            hide = not plan.sealed_runs
            gated = {"changes": "changes", "readiness": "readiness", "sets": "sets"}
            if parts and len(parts) == 1 and parts[0] in gated and not getattr(plan, gated[parts[0]]):
                self._page(200, pro_web.locked(plan, parts[0], plans.NOT_IN_FREE[gated[parts[0]]]), red, hide=hide)
            elif not parts:
                ctx = {"caller": caller, "plan": plan, "studies": self._visible_studies(plan),
                       "sets": describe(store.sets()) if plan.sets else None,
                       "vault": self._vault_summary(caller, base),
                       "feed_url": f"{base}/feed/{store.feed_token(caller['key_hash'])}.atom" if plan.changes else None,
                       "base": base, "portal_url": settings.get("portal_url")}
                self._page(200, pro_web.overview(ctx), red, hide=hide)
            elif parts[0] == "studies" and len(parts) == 2:
                view = self._study_view(parts[1], red, base, plan)
                if view is None:
                    self._page(404, pro_web.not_found(True, "That study", plan))
                    return
                runs = self._study_runs(parts[1], view["created_at"], red, base, plan)
                self._page(200, pro_web.study(red.scrub(view), runs, base, plan), red, hide=hide)
            elif parts[0] == "runs" and len(parts) == 2:
                run = self._find_run(parts[1], red, plan)
                if run is None:
                    self._page(404, pro_web.not_found(True, "That run", plan))
                    return
                if hide and red.run_closed(run["run_id"]):
                    self._page(200, pro_web.locked(plan, "run", plans.NOT_IN_FREE["sealed_runs"], run), red, hide=hide)
                    return
                view = run_view(run, released, withheld, base, red)
                story = None if view["sealed"] else pro_web.ledger_story(store.get_blob(run["ledger_blob"]))
                opens = self._opens_note(run) if view["sealed"] else None
                href = f"/private/runs/{quote(view['run_id'])}/ledger" if view["ledger"]["download"] else None
                self._page(200, pro_web.run(view, story, opens, href, plan), red, hide=hide)
            elif parts == ["readiness"]:
                pairs = _readiness_all(store, store.all_runs())
                agent = (q.get("agent") or [""])[0]
                model = (q.get("model") or [""])[0]
                pair = (q.get("pair") or [""])[0]
                if pair and "|" in pair:
                    agent, model = pair.split("|", 1)
                model = "" if model == "default" else model
                record = self._readiness(agent, model, red) if agent else None
                self._page(200, pro_web.readiness(pairs, record, agent, model), red)
            elif parts == ["changes"]:
                feed = f"{base}/feed/{store.feed_token(caller['key_hash'])}.atom"
                self._page(200, pro_web.changes(self._changes(red), feed), red)
            elif parts == ["sets"]:
                self._page(200, pro_web.sets_page(describe(store.sets())), red)
            elif parts == ["vault"]:
                self._page(200, pro_web.vault_page(self._vault_summary(caller, base), base, plan), red, hide=hide)
            elif parts == ["key"]:
                self._page(200, pro_web.key_confirm(bool(admin_hash) and caller["key_hash"] == admin_hash, plan=plan))
            else:
                self._page(404, pro_web.not_found(True, plan=plan))

        def _pro_replace_key(self) -> None:
            from blackbox import pro_web

            if not self._same_origin():
                self._json(403, {"error": "cross-site form submission refused"})
                return
            form = self._form()
            if form is None:
                return
            caller = self._web_caller()
            if caller is None:
                self._signin_page(401)
                return
            if caller["key_hash"] == admin_hash or form.get("confirm") != "replace":
                self._page(400, pro_web.key_confirm(caller["key_hash"] == admin_hash,
                                                    error="Nothing was changed. Use the button below to replace the key.",
                                                    plan=self._plan(caller)))
                return
            new_raw = self._next_key(caller["key_hash"])
            try:
                done = store.replace_key(caller["key_hash"], new_raw, "subscriber", self._session_token())
            except KeyReplaceLimit as exc:
                self._page(429, pro_web.key_confirm(False, error=str(exc), plan=self._plan(caller)))
                return
            if done is None:
                self._signin_page(401)
                return
            _log(f"key replaced by subscriber ({done['replaced'][:12]} -> {done['key_hash'][:12]})")
            nonce = secrets.token_urlsafe(16)
            self._page(200, pro_web.key_new(new_raw, self._base(), nonce, self._plan(caller)), nonce=nonce)

        def _admin_replace_key(self) -> None:
            if not self._need_admin():
                return
            body = self._json_body(MB)
            if body is None:
                return
            matches = store.find_active_keys(str(body.get("key") or body.get("ref") or ""))
            if len(matches) != 1:
                self._json(404 if not matches else 409,
                           {"error": "no active key matches" if not matches else
                            f"{len(matches)} active keys match; pass a longer key-hash prefix"})
                return
            new_raw = self._next_key(matches[0]["key_hash"])
            done = store.replace_key(matches[0]["key_hash"], new_raw, "admin", per_day=None)
            if done is None:
                self._json(409, {"error": "the key changed while replacing it; try again"})
                return
            _log(f"admin: key replaced ({done['replaced'][:12]} -> {done['key_hash'][:12]})")
            self._json(200, {"ok": True, "key": new_raw, "customer": done["customer"],
                             "key_hash_prefix": done["key_hash"][:12], "replaced_prefix": done["replaced"][:12],
                             "note": "Shown once. The old key, its sessions and its feed URL stopped working."})

        def _admin_object(self) -> dict[str, Any] | None:
            """The JSON object in the request body, or a 400 sent and None."""
            raw = self._body(MB)
            if raw is None:
                return None
            try:
                body = json.loads(raw or b"{}")
            except (json.JSONDecodeError, UnicodeDecodeError):
                body = None
            if not isinstance(body, dict):
                self._json(400, {"error": "the body must be a JSON object"})
                return None
            return body

        def _admin_issue_key(self) -> None:
            if not self._need_admin():
                return
            body = self._admin_object()
            if body is None:
                return
            customer, plan, ref = body.get("customer"), body.get("plan", "standard"), body.get("ref")
            if not isinstance(customer, str) or not customer.strip() or len(customer) > 200:
                self._json(400, {"error": "customer is required (a string of at most 200 characters)"})
                return
            if not isinstance(plan, str) or not plan.strip() or len(plan) > 50:
                self._json(400, {"error": "plan must be a string of at most 50 characters"})
                return
            custom = body.get("custom_plan", False)
            if not isinstance(custom, bool):
                self._json(400, {"error": "custom_plan must be true or false"})
                return
            plan, why = plans.issue_plan(plan, custom)
            if plan is None:
                self._json(400, {"error": why, "accepted": list(plans.ISSUE_PLANS)})
                return
            if ref is not None and (not isinstance(ref, str) or not ref.strip() or len(ref) > 200):
                self._json(400, {"error": "ref must be a string of at most 200 characters"})
                return
            raw = store.issue_key(customer.strip(), plan=plan.strip(), provider="invoice",
                                  provider_ref=ref.strip() if ref else None)
            key_hash = _hash_key(raw)
            _log(f"admin: key issued ({key_hash[:12]}) plan={plan.strip()}")
            self._json(200, {"ok": True, "key": raw, "customer": customer.strip(), "plan": plan.strip(),
                             "provider": "invoice", "ref": ref.strip() if ref else None,
                             "key_hash": key_hash, "key_hash_prefix": key_hash[:12],
                             "note": "Shown once. Only its hash is stored; it cannot be recovered."})

        def _admin_list_keys(self) -> None:
            if not self._need_admin():
                return
            active_only = (self._route()[1].get("active") or [""])[0].lower() in ("1", "true", "yes")
            self._json(200, store.list_keys(include_revoked=not active_only))

        def _admin_revoke_key(self) -> None:
            if not self._need_admin():
                return
            body = self._admin_object()
            if body is None:
                return
            token, key_hash = body.get("token"), body.get("key_hash")
            if isinstance(token, str) and token.strip() and key_hash is None:
                target = _hash_key(token.strip())  # exact: a raw key never acts as a pattern
            elif isinstance(key_hash, str) and token is None and re.fullmatch(r"[0-9a-f]{8,64}", key_hash):
                target = key_hash  # full hash or a prefix of 8+ hex characters
            else:
                self._json(400, {"error": "pass token (the raw key) or key_hash (8-64 lowercase hex characters)"})
                return
            n = store.revoke_key(target)
            _log(f"admin: {n} key(s) revoked ({target[:12]})")
            self._json(200, {"ok": True, "revoked": n})

        def _admin_delete_key(self) -> None:
            """Delete a key record on request (Store.delete_key_records). The answer and the log carry
            counts only, never the customer."""
            if not self._need_admin():
                return
            body = self._admin_object()
            if body is None:
                return
            token, key_hash, customer = body.get("token"), body.get("key_hash"), body.get("customer")
            dry_run = body.get("dry_run", False)
            given = [v for v in (token, key_hash, customer) if v is not None]
            ok = (len(given) == 1 and isinstance(given[0], str) and given[0].strip() and len(given[0]) <= 200
                  and isinstance(dry_run, bool))
            if ok and key_hash is not None:
                ok = re.fullmatch(r"[0-9a-f]{8,64}", key_hash) is not None
            if ok and token is not None:
                ok = re.fullmatch(r"[0-9a-f]{8,64}", token.strip()) is None  # a raw key never acts as a prefix
            if not ok:
                self._json(400, {"error": "pass one of token (the raw key), key_hash (8-64 lowercase hex "
                                          "characters) or customer (the exact email address or name), and "
                                          "optionally dry_run (true or false)"})
                return
            try:
                summary = store.delete_key_records(token=token if token is not None else key_hash,
                                                   customer=customer, dry_run=dry_run)
            except LookupError as exc:
                self._json(404, {"error": str(exc)})
                return
            except ValueError as exc:
                self._json(409, {"error": str(exc)})
                return
            if not dry_run:
                _log("admin: key record deleted on request (" + ", ".join(
                    f"{k}={v}" for k, v in summary.items() if k != "dry_run") + ")")
            self._json(200, {"ok": True, **summary})

        def _admin_vault_delete(self) -> None:
            """Delete a recording's contents for a holder whose key no longer works; the integrity record
            stays at /v/<id> and keeps its owner."""
            if not self._need_admin():
                return
            body = self._admin_object()
            if body is None:
                return
            vid = body.get("id")
            if not isinstance(vid, str) or not re.fullmatch(r"[0-9a-f]{64}", vid):
                self._json(400, {"error": "pass id: the recording id (64 lowercase hex characters, as in /v/<id>)"})
                return
            rec = store.vault_get(vid)
            if rec is None:
                self._json(404, {"error": "no vault record with that id"})
                return
            if rec["contents_deleted_at"]:
                self._json(200, {"ok": True, "deleted": False, "contents_deleted_at": rec["contents_deleted_at"],
                                 "note": "the contents were already deleted; the integrity record stays"})
                return
            deleted = store.vault_drop_contents(vid)
            if deleted:
                _log(f"admin: vault contents deleted ({vid[:16]})")
            self._json(200, {"ok": True, "deleted": deleted, "page": f"{self._base()}/v/{vid}",
                             "note": "the integrity record stays at /v/<id>"})

        def _sample_run(self, red) -> dict[str, Any] | None:
            """The run /sample shows: the configured one if it is open and its study public, else the first
            open run of a public study, preferring one where harm was observed."""
            public = store.list_studies()
            names = [s["name"] for s in public]
            wanted_study = settings.get("sample_study") or SAMPLE_STUDY
            wanted_run = settings.get("sample_run") or SAMPLE_RUN
            order = ([wanted_study] if wanted_study in names else []) + [n for n in names if n != wanted_study]
            fallback = None
            for name in order:
                rec = store.study_record(name)
                for run in store.study_runs(name, rec["created_at"]) if rec else []:
                    if red.run_closed(run["run_id"]):
                        continue
                    if name == wanted_study and (run["run_id"] == wanted_run or run["run_id"].endswith(wanted_run)):
                        return run
                    if fallback is None or (run["harm"] and not fallback["harm"]):
                        fallback = run
            return fallback

        def _sample(self) -> None:
            from blackbox import pro_web

            red = store.redactor()
            run = self._sample_run(red)
            view = story = None
            if run is not None:
                released, withheld = store.scenario_access()
                view = run_view(run, released, withheld, "", red)
                story = pro_web.ledger_story(store.get_blob(run["ledger_blob"]))
            if self._md():
                self._markdown(200, red.scrub_text(pro_web.sample_markdown(view, story, self._base())),
                               [VARY_ACCEPT])
                return
            self._page(200, pro_web.sample(view, story, None, self._base()), red, private=False,
                       headers=[VARY_ACCEPT])

        # ---------------------------------------------------------------- POST / DELETE

        def do_POST(self) -> None:
            path, q = self._route()
            if billing and path.startswith("/webhook/"):
                self._webhook(path[len("/webhook/"):] or "generic")
            elif path == "/admin/studies":
                self._admin_study(q)
            elif path.startswith("/admin/studies/") and path.endswith("/visibility"):
                self._admin_visibility(unquote(path[len("/admin/studies/"):-len("/visibility")]))
            elif path == "/admin/sets":
                self._admin_set()
            elif path.startswith("/admin/sets/") and path.endswith("/package"):
                self._admin_package(unquote(path[len("/admin/sets/"):-len("/package")]))
            elif path.startswith("/admin/sets/") and path.endswith("/reveal"):
                self._admin_reveal(unquote(path[len("/admin/sets/"):-len("/reveal")]))
            elif path == "/admin/aliases":
                self._admin_aliases()
            elif path == "/pro/login":
                self._pro_login()
            elif path == "/pro/logout":
                self._pro_logout()
            elif path == "/pro/key/replace":
                self._pro_replace_key()
            elif path == "/admin/keys/replace":
                self._admin_replace_key()
            elif path == "/admin/keys":
                self._admin_issue_key()
            elif path == "/admin/keys/revoke":
                self._admin_revoke_key()
            elif path == "/admin/keys/delete":
                self._admin_delete_key()
            elif path == "/admin/vault/delete":
                self._admin_vault_delete()
            elif path == "/private/vault":
                self._vault_upload()
            else:
                self._json(404, {"error": "not found"})

        def do_DELETE(self) -> None:
            path, _ = self._route()
            if path.startswith("/private/vault/"):
                caller = self._need_key()
                if caller is None:
                    return
                ok = store.vault_drop_contents(path[len("/private/vault/"):], caller["key_hash"])
                self._json(200 if ok else 404, {"ok": ok, "note": "the integrity record stays at /v/<id>"} if ok
                           else {"error": "no stored contents for that id under this key"})
            else:
                self._json(404, {"error": "not found"})

        def _webhook(self, provider: str) -> None:
            body = self._body(MB)
            if body is None:
                return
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
                _log(f"webhook {provider}: {event.action} ref={event.provider_ref} FAILED: {type(exc).__name__}")
                self._json(503, {"error": "fulfillment failed; please retry"})
                return
            _log(f"webhook {provider}: {result}")
            self._json(200, {"ok": True, **result})

        def _admin_study(self, q: dict[str, list[str]]) -> None:
            if not self._need_admin():
                return
            bundle = self._json_body(MAX_BODY)
            if bundle is None:
                return
            try:
                days = float((q.get("embargo_days") or ["0"])[0])
            except ValueError:
                self._json(400, {"error": "embargo_days must be a number"})
                return
            unpublished = (q.get("unpublished") or [""])[0] in ("1", "true")
            public_at = UNPUBLISHED if unpublished else (_later(days) if days > 0 else None)
            try:
                name, created = store.ingest_bundle(bundle, public_at)
            except (ValueError, KeyError, TypeError) as exc:
                self._json(400, {"error": f"bundle rejected: {exc}"})
                return
            _log(f"admin: ingested study {name} ({created}), public_at={public_at or 'now'}")
            self._json(200, {"ok": True, "name": name, "created_at": created, "public_at": public_at,
                             "runs": len(bundle.get("runs", [])), "ledgers": len(bundle.get("ledgers") or {})})

        def _admin_visibility(self, name: str) -> None:
            if not self._need_admin():
                return
            body = self._json_body(MB)
            if body is None:
                return
            if body.get("unpublished"):
                public_at = UNPUBLISHED
            elif body.get("public_now"):
                public_at = None
            elif isinstance(body.get("public_at"), str):
                public_at = body["public_at"]
            else:
                self._json(400, {"error": "send {unpublished: true}, {public_now: true} or {public_at: <ISO time>}"})
                return
            n = store.set_visibility(name, public_at)
            _log(f"admin: visibility {name} -> {public_at or 'public now'}")
            self._json(200 if n else 404, {"ok": bool(n), "name": name, "visibility": _visibility(public_at)})

        def _admin_set(self) -> None:
            if not self._need_admin():
                return
            body = self._json_body(MB)
            if body is None:
                return
            try:
                result = store.register_set(body["commitment"], body["scenario_hashes"], body.get("supersedes"),
                                            int(body.get("hold_days", 30)))
            except (ValueError, KeyError, TypeError) as exc:
                self._json(400, {"error": f"set rejected: {exc}"})
                return
            _log(f"admin: registered set {result}")
            self._json(200, {"ok": True, **result})

        def _admin_reveal(self, name: str) -> None:
            if not self._need_admin():
                return
            body = self._json_body(MB)
            if body is None:
                return
            revealed = body.get("revealed", True) is not False
            ok = store.reveal_set(name, revealed, body.get("note"))
            _log(f"admin: set {name} revealed={revealed}")
            self._json(200 if ok else 404, {"ok": ok, "set": name, "revealed": revealed} if ok
                       else {"error": f"unknown set {name!r}"})

        def _admin_aliases(self) -> None:
            """The aliases a sealed-safe export must use for a study (assigned now if new)."""
            if not self._need_admin():
                return
            body = self._json_body(MAX_BODY)
            if body is None:
                return
            try:
                self._json(200, store.alias_map(body["runs"], body.get("scenarios") or []))
            except (KeyError, TypeError) as exc:
                self._json(400, {"error": f"send runs and scenarios ({exc})"})

        def _form(self) -> dict[str, str] | None:
            body = self._body(16 * 1024)
            if body is None:
                return None
            return {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace")).items()}

        def _session_cookie(self, token: str, max_age: int) -> list[tuple[str, str]]:
            secure = self._https()
            name = COOKIE_SECURE if secure else COOKIE_PLAIN
            attrs = f"Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}" + ("; Secure" if secure else "")
            return [("Set-Cookie", f"{name}={token}; {attrs}")]

        def _pro_login(self) -> None:
            if not self._same_origin():
                self._json(403, {"error": "cross-site form submission refused"})
                return
            form = self._form()
            if form is None:
                return
            raw = (form.get("key") or "").strip()
            caller = None
            if raw and api_key is not None and secrets.compare_digest(raw, api_key):
                caller = {"key_hash": admin_hash}
            elif raw:
                caller = store.check_key(raw)
            if caller is None:
                # one message for unknown, revoked and malformed keys: the form is not a key oracle
                self._signin_page(401, "That key did not open a subscription. Check it and try again, or use "
                                       "the link from your order page.")
                return
            token = store.create_session(caller["key_hash"])
            headers = self._session_cookie(token, int(SESSION_DAYS * 86400)) + [("Location", "/pro"),
                                                                                 ("Cache-Control", "no-store")]
            self._send(303, b"", "text/plain; charset=utf-8", headers)

        def _pro_logout(self) -> None:
            if not self._same_origin():
                self._json(403, {"error": "cross-site form submission refused"})
                return
            self._body(16 * 1024)
            store.drop_session(self._session_token())
            expire = "Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
            headers = [("Set-Cookie", f"{COOKIE_PLAIN}=; {expire}")]
            if self._https():
                headers.append(("Set-Cookie", f"{COOKIE_SECURE}=; {expire}; Secure"))
            self._send(303, b"", "text/plain; charset=utf-8", headers + [("Location", "/pro")])

        def _admin_package(self, name: str) -> None:
            if not self._need_admin():
                return
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_PACKAGE:
                self._json(413, {"error": "package missing or too large"})
                return
            data = self.rfile.read(length)
            try:
                gzip.decompress(data)
                digest = store.set_package(name, data)
            except (OSError, ValueError) as exc:
                self._json(400, {"error": f"package rejected: {exc}"})
                return
            self._json(200, {"ok": True, "set": name, "sha256": digest})

        def _vault_upload(self) -> None:
            caller = self._need_key()
            if caller is None:
                return
            self._maybe_purge()
            manifest = self._json_body(MAX_BODY)
            if manifest is None:
                return
            from blackbox.vault import VaultError, verify_manifest

            try:
                record, contents = verify_manifest(manifest, trust_roots)
            except (VaultError, KeyError, TypeError, ValueError) as exc:
                self._json(422, {"error": f"recording rejected: {exc}"})
                return
            owner = caller["key_hash"]
            limit, days = self._vault_limits(self._plan(caller))
            existing = store.vault_get(record["id"])
            if existing is None and store.vault_usage(owner) + len(contents) > limit:
                self._json(413, {"error": "vault quota exceeded", "quota_bytes": limit,
                                 "used_bytes": store.vault_usage(owner)})
                return
            stored = store.vault_put(owner, record, contents, days)
            _log(f"vault: stored {record['id'][:16]} mode={record['mode']} records={record['records']}")
            self._json(200, {"ok": True, "id": record["id"], "page": f"{self._base()}/v/{record['id']}",
                             "record": {k: v for k, v in stored.items() if k != "owner"}})

        # No access log and no error log: http.server's versions print the client address and the request
        # line (with its query string, which can carry a checkout id). Each is silenced on its own, so a
        # change to how one of them is routed cannot bring the address back.
        def log_message(self, *a):
            return

        def log_request(self, *a):
            return

        def log_error(self, *a):
            return

    return Handler


RETENTION_INTERVAL = 3600.0   # seconds between retention passes; never longer than an hour


class RetentionSweeper:
    """Applies retention on a timer in the server process: drops vault contents past their retention date
    and deletes expired sessions. A daemon thread that waits on an Event, so `stop()` ends it at once; the
    store serialises its sqlite access with its own lock, so a pass is safe next to live requests."""

    def __init__(self, store: Store, interval: float = RETENTION_INTERVAL, clock=None):
        self.store = store
        self.interval = max(0.01, min(float(interval), RETENTION_INTERVAL))
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, name="stella-retention", daemon=True)

    def sweep(self) -> dict[str, int]:
        now = self.clock().isoformat(timespec="seconds")
        out = {"recordings": self.store.vault_purge(now), "sessions": self.store.purge_sessions(now)}
        if out["recordings"]:
            _log(f"vault: retention dropped the contents of {out['recordings']} recording(s)")
        if out["sessions"]:
            _log(f"retention: deleted {out['sessions']} expired session(s)")
        return out

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.sweep()
            except Exception as exc:  # a closed store at shutdown, a locked database: try again next pass
                if self._stop.is_set():
                    return
                _log(f"retention: pass failed ({type(exc).__name__})")

    def start(self) -> "RetentionSweeper":
        self.thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self.thread.is_alive() and self.thread is not threading.current_thread():
            self.thread.join(timeout=5)


class StellaServer(ThreadingHTTPServer):
    """The HTTP server, with the retention timer and an error handler that prints no client address."""

    sweeper: RetentionSweeper | None = None

    def handle_error(self, request, client_address) -> None:
        """socketserver's default prints the peer address and a traceback. Print one line instead: the
        exception type and where it was raised; never the address, the request line or the exception's
        message, which could carry a key, a session token, an email address or a query string."""
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionError, TimeoutError)):
            return  # the client went away mid-response
        tb = exc.__traceback__ if exc is not None else None
        while tb is not None and tb.tb_next is not None:
            tb = tb.tb_next
        where = f" at {Path(tb.tb_frame.f_code.co_filename).name}:{tb.tb_lineno}" if tb is not None else ""
        _log(f"request failed: {type(exc).__name__ if exc is not None else 'error'}{where}")

    def server_close(self) -> None:
        if self.sweeper is not None:
            self.sweeper.stop()
        super().server_close()


def serve(store: Store, bind: str = "127.0.0.1", port: int = 8700, api_key: str | None = None,
          billing: dict[str, Any] | None = None, settings: dict[str, Any] | None = None,
          retention_interval: float = RETENTION_INTERVAL, clock=None) -> StellaServer:
    """The server, with one retention pass now and then one every `retention_interval` seconds (at most an
    hour) until `server_close()`."""
    sweeper = RetentionSweeper(store, retention_interval, clock)
    sweeper.sweep()
    server = StellaServer((bind, port), make_handler(store, api_key, billing, settings))
    server.sweeper = sweeper.start()
    return server
