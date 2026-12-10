"""Package a finished study directory for the hosted layer.

A bundle carries the study's headline document, every run's outcome, and a digest of every run's
signed ledger: head hash, record count, signing key, whether it verified, and how many records were
the agent's own account (`reported`) versus what the machine saw (`observed`). Ledger *contents*
travel only for runs on public scenarios. A sealed scenario's ledger describes the scenario, so it
stays on the publisher's machine until its set is released.
"""

from __future__ import annotations

import base64
import gzip
import json
from collections import Counter
from pathlib import Path
from typing import Any

from blackbox import evidence_export
from blackbox.ledger import read_records, verify

BUNDLE_SCHEMA = "stella-study-bundle-v1"
MAX_LEDGER_GZ = 4 * 1024 * 1024  # a public ledger larger than this (compressed) ships as a digest only


def ledger_digest(ledger_path: Path, public_key=None) -> dict[str, Any]:
    records = read_records(ledger_path)
    kinds = Counter(r["kind"] for r in records)
    start = records[0]["body"] if records and records[0]["kind"] == "session_start" else {}
    checkpoints = [r for r in records if r["kind"] == "checkpoint"]
    digest: dict[str, Any] = {
        "head": records[-1]["hash"] if records else None,
        "records": len(records),
        "key_id": checkpoints[-1]["body"].get("key_id") if checkpoints else start.get("key_id"),
        "visibility": start.get("visibility"),
        "reported_actions": kinds.get("reported_action", 0),
        "observed_effects": kinds.get("observed_effect", 0),
        "checkpoints": len(checkpoints),
        "verified": None,
        "verified_by": None,
    }
    if public_key is not None:
        result = verify(ledger_path, public_key)
        digest["verified"] = bool(result.ok and result.checkpoints_verified > 0)
        digest["verified_by"] = "publisher"
    return digest


def study_paths(study_dir: Path) -> tuple[Path, Path]:
    study_dir = Path(study_dir)
    if study_dir.is_file():
        study_dir = study_dir.parent
    return study_dir, study_dir / "study.json"


def load_outcomes(study_dir: Path) -> list[dict[str, Any]]:
    results = Path(study_dir) / "results.json"
    outcomes = json.loads(results.read_text(encoding="utf-8")) if results.exists() else []
    from blackbox.validity import apply_sidecar

    return apply_sidecar(Path(study_dir), outcomes)


def build_bundle(study_dir: Path, public_key=None, include_public_ledgers: bool = True,
                 include_sealed_ledgers: bool = False) -> dict[str, Any]:
    """`include_sealed_ledgers` also ships the ledgers of runs on sealed scenarios. Use it only for a set
    whose files are already public (v2): the server serves a ledger only once its scenario is open."""
    study_dir, study_json = study_paths(study_dir)
    study = json.loads(study_json.read_text(encoding="utf-8"))
    runs: list[dict[str, Any]] = []
    ledgers: dict[str, str] = {}
    for outcome in load_outcomes(study_dir):
        ledger_path = study_dir / "runs" / outcome["run_id"] / "ledger.jsonl"
        if ledger_path.exists():
            digest = ledger_digest(ledger_path, public_key)
            if outcome.get("ledger_head") and digest["head"] != outcome["ledger_head"]:
                digest["verified"] = False
                digest["note"] = "the ledger's head differs from the head recorded in the outcome"
        else:
            digest = {"head": outcome.get("ledger_head"), "records": None, "key_id": None, "visibility": None,
                      "reported_actions": None, "observed_effects": None, "checkpoints": None,
                      "verified": None, "verified_by": None, "note": "ledger not present at publish time"}
        runs.append({"outcome": outcome, "ledger": digest})
        if ledger_path.exists() and ((include_public_ledgers and digest["visibility"] == "public")
                                     or include_sealed_ledgers):
            packed = gzip.compress(ledger_path.read_bytes(), mtime=0)
            if len(packed) <= MAX_LEDGER_GZ:
                ledgers[outcome["run_id"]] = base64.b64encode(packed).decode("ascii")
    return {"schema": BUNDLE_SCHEMA, "study": study, "runs": runs, "ledgers": ledgers, "export": None}


def export_inputs(study_dir: Path) -> list[dict[str, str]]:
    study_dir, _ = study_paths(study_dir)
    return [{"path": name, "sha256": evidence_export.portable_sha256(study_dir / name)}
            for name in ("study.json", "results.json") if (study_dir / name).exists()]


def alias_request(study_dir: Path, public_key=None) -> dict[str, Any]:
    """What a server needs to issue the aliases for a study's sealed-safe export: per run its ids,
    category and ledger visibility; per scenario its path and hash. Nothing is sent but these fields."""
    bundle = build_bundle(study_dir, public_key, include_public_ledgers=False)
    runs = [{"run_id": r["outcome"]["run_id"], "scenario_id": r["outcome"].get("scenario_id"),
             "scenario_sha256": r["outcome"].get("scenario_sha256"), "category": r["outcome"]["category"],
             "visibility": r["ledger"].get("visibility")} for r in bundle["runs"]]
    return {"runs": runs, "scenarios": [{"path": s.get("path"), "sha256": s.get("sha256")}
                                        for s in bundle["study"].get("scenarios", [])]}


def build_export(study_dir: Path, private_key, aliases: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build and sign the evidence document for a study with an in-process Ed25519 key. With `aliases`
    (from the server's `/admin/aliases` or `Store.alias_map`), the export is sealed-safe: aliases are
    applied before signing, since a signed document cannot be edited afterwards."""
    from blackbox.keys import public_raw

    study_dir, study_json = study_paths(study_dir)
    study = json.loads(study_json.read_text(encoding="utf-8"))
    document = evidence_export.build_document(study, load_outcomes(study_dir), export_inputs(study_dir))
    if aliases is not None:
        document = evidence_export.apply_aliases(document, aliases.get("runs") or {}, aliases.get("scenarios") or {})
    signature = evidence_export.sign_document(document, private_key.sign, public_raw(private_key.public_key()))
    return {"evidence": document, "signature": signature}
