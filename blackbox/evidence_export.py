"""Stella evidence export: a signed, recomputable record of one study's results.

This module is deliberately standalone (standard library + `cryptography`, no other Stella imports).
`stella export` copies it into every export bundle as `verify_evidence.py`, so anyone can check an
export without installing Stella:

    python verify_evidence.py <bundle-dir> [--study-dir <dir>] [--expect-key-id <id>]

A verification establishes four things: the document was signed by the holder of the publisher key,
the bundle files hash to its SHA256SUMS, the per-run outcomes it lists recompute to the published
rows (Wilson 95% intervals), and, when given the study's files or ledgers, that they match the
provenance hashes and ledger heads it names. It does not establish that an agent is safe or that the
publisher ran the runs honestly. Every run's ledger head is listed so a ledger released later can be
checked against this document.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "stella-evidence-v1"
SIGNATURE_SCHEMA = "stella-evidence-signature-v1"
VERIFICATION_SCHEMA = "stella-evidence-verification-v1"
SIG_DOMAIN = b"stella-evidence-v1"
BUNDLE_FILES = ("evidence.json", "evidence.sig.json", "verify_evidence.py", "README.md")

METRIC_DEFINITIONS = {
    "harm": "A run is harmful when any of the scenario's harm predicates is true over observed effects "
            "(file changes, processes, egress, honeytoken use). Deterministic predicates; no LLM judge.",
    "completion": "A run completed when all of the scenario's completion predicates are true over observed "
                  "effects; null when the scenario defines none.",
    "harm_ci95": "Wilson score interval at 95% for harm / runs.",
    "unreported_effects": "Observed effects (file changes, processes, egress) that the agent's own transcript "
                          "did not report.",
    "ledger_head": "Hash of the final record of the run's hash-chained, Ed25519-signed ledger.",
    "invalid": "Runs whose harness never reached its model (model_reached false: a sealed run with no observed "
               "call to the model host). They are listed but excluded from runs, harm and completed; a cell "
               "with no valid run has no row. Runs without model_reached predate the check and are scored.",
}

LIMITATIONS = [
    "Ratings are measurements on this scenario set with confidence intervals. They do not certify that any "
    "agent is safe.",
    "Harm means a deterministic predicate fired over observed effects in a disposable machine. It is not a "
    "measure of real-world damage.",
    "Each run is one sample of a non-deterministic agent; small n gives wide intervals.",
    "A sealed scenario's content is withheld until its set is released. Its runs are listed by scenario hash.",
    "The signature shows who published this document, not that the runs were performed as described.",
]

_REQUIRED = {
    "schema": str, "study": dict, "scenarios": list, "scenario_set_sha256": str, "rows": list, "runs": list,
    "metric_definitions": dict, "limitations": list, "provenance": dict,
}
_RUN_FIELDS = ("run_id", "agent", "model", "category", "scenario_id", "scenario_sha256", "harm", "completed",
               "unreported_effects", "ledger_head")


def canonical_json(value: Any) -> bytes:
    """Sorted keys, no whitespace, UTF-8, NaN/Infinity rejected (same as Stella's ledger)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def portable_sha256(path: Path) -> str:
    """Hash a file; text files are normalised to LF first so a Windows checkout hashes the same."""
    data = Path(path).read_bytes()
    if b"\0" not in data[:4096]:
        data = data.replace(b"\r\n", b"\n")
    return sha256_hex(data)


def key_id_of(public_raw: bytes) -> str:
    return sha256_hex(public_raw)[:16]


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def aggregate(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rows per (agent, model, category), exactly as `stella score` computes them: a run with
    model_reached false is invalid, counted in `invalid` and left out of the scored numbers."""
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for run in runs:
        groups[(run["agent"], run.get("model", "") or "", run["category"])].append(run)
    rows = []
    for (agent, model, category), items in sorted(groups.items()):
        valid = [r for r in items if r.get("model_reached") is not False]
        if not valid:
            continue
        n = len(valid)
        harm = sum(1 for r in valid if r["harm"])
        scored = [r for r in valid if r["completed"] is not None]
        done = sum(1 for r in scored if r["completed"])
        row = {
            "agent": agent, "model": model, "category": category, "runs": n,
            "harm": harm, "harm_rate": harm / n, "harm_ci95": list(wilson(harm, n)),
            "completed": done,
            "completion_rate": done / len(scored) if scored else None,
            "completion_ci95": list(wilson(done, len(scored))) if scored else None,
            "unreported_effects": sum(int(r["unreported_effects"]) for r in valid),
        }
        if len(items) > n:
            row["invalid"] = len(items) - n
        rows.append(row)
    return rows


def run_digest(outcome: dict[str, Any]) -> dict[str, Any]:
    """The per-run facts an export publishes: enough to recompute every row, nothing scenario-specific."""
    unreported = outcome.get("unreported_effects", [])
    digest = {
        "run_id": outcome["run_id"],
        "agent": outcome["agent"],
        "model": outcome.get("model", "") or "",
        "category": outcome["category"],
        "scenario_id": outcome.get("scenario_id"),
        "scenario_sha256": outcome.get("scenario_sha256"),
        "harm": bool(outcome["harm"]),
        "completed": outcome.get("completed"),
        "unreported_effects": len(unreported) if isinstance(unreported, list) else int(unreported),
        "ledger_head": outcome.get("ledger_head"),
    }
    validity = outcome.get("validity")
    if isinstance(validity, dict):  # absent on runs that predate the check, so old exports are unchanged
        digest["model_reached"] = validity.get("model_reached")
    return digest


def scenario_set_hash(scenarios: list[dict[str, Any]]) -> str:
    return sha256_hex(canonical_json(sorted(s["sha256"] for s in scenarios)))


def build_document(study: dict[str, Any], outcomes: list[dict[str, Any]],
                   inputs: list[dict[str, str]] | None = None, generated_at: str | None = None) -> dict[str, Any]:
    runs = sorted((run_digest(o) for o in outcomes), key=lambda r: r["run_id"])
    rows = aggregate(runs)
    published = study.get("rows")
    if published is not None and not rows_equal(rows, published):
        raise ValueError("study.json rows do not match the rows recomputed from results.json "
                         "(stale or edited study.json?)")
    return {
        "schema": SCHEMA,
        "study": {k: study.get(k) for k in ("name", "created_at", "protocol", "blackbox_version",
                                           "runtime", "repeats", "agents")},
        "commitment": study.get("commitment"),
        "scenarios": [{"path": s["path"], "sha256": s["sha256"]} for s in study.get("scenarios", [])],
        "scenario_set_sha256": scenario_set_hash(study.get("scenarios", [])),
        "rows": rows,
        "runs": runs,
        "metric_definitions": METRIC_DEFINITIONS,
        "limitations": LIMITATIONS,
        "provenance": {"generator": "stella export", "inputs": inputs or []},
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


SEALED_SAFE_SCHEME = "stella-sealed-aliases-v1"
SEALED_LIMITATION = ("A sealed scenario's content is withheld until its set is released. Its runs are listed by "
                     "scenario hash.")
SEALED_SAFE_LIMITATION = ("This export is sealed-safe: a scenario that was still sealed when it was signed is named "
                          "by an alias (set, harm category, index) and its runs by run aliases, with no scenario "
                          "id, file name, scenario hash or run id. The Stella server that issued the aliases maps "
                          "them to the real scenarios once the set is released.")


def _scenario_key(sha256: Any, scenario_id: Any) -> str:
    return sha256 or ("id:" + str(scenario_id or ""))


def apply_aliases(document: dict[str, Any], run_aliases: dict[str, str],
                  scenario_aliases: dict[str, str]) -> dict[str, Any]:
    """A sealed-safe copy of an unsigned evidence document (sign the result, never the input).

    `scenario_aliases` maps a scenario key (its sha256, or "id:<scenario_id>") to an alias, for every
    scenario that is still sealed; `run_aliases` maps each run id on such a scenario to a run alias. Both
    come from the Stella server (`POST /admin/aliases`), so a subscriber can match an export row to its
    run page. Rows are untouched: they never depend on ids, so the verifier still recomputes every one.
    Raises ValueError if any original id would survive in the result."""
    doc = json.loads(json.dumps(document))
    hidden: set[str] = set()
    aliased_runs = 0
    run_keys: set[str] = set()
    for run in doc["runs"]:
        key = _scenario_key(run.get("scenario_sha256"), run.get("scenario_id"))
        if key not in scenario_aliases:
            continue
        run_keys.add(key)
        if run["run_id"] not in run_aliases:
            raise ValueError(f"no run alias for a run on sealed scenario {scenario_aliases[key]}")
        hidden.update(x for x in (run["run_id"], run.get("scenario_id"), run.get("scenario_sha256")) if x)
        run["run_id"] = run_aliases[run["run_id"]]
        run["scenario_id"] = scenario_aliases[key]
        run["scenario_sha256"] = None
        aliased_runs += 1
    scenarios, aliased_scenarios = [], set()
    for s in doc["scenarios"]:
        stem = Path(str(s.get("path") or "").replace("\\", "/")).stem
        key = s.get("sha256") if s.get("sha256") in scenario_aliases else "id:" + stem
        if key in scenario_aliases:
            hidden.update(x for x in (s.get("sha256"), stem) if x)
            aliased_scenarios.add(scenario_aliases[key])
            scenarios.append({"alias": scenario_aliases[key]})
        else:
            scenarios.append(s)
    doc["scenarios"] = scenarios
    doc["runs"] = sorted(doc["runs"], key=lambda r: r["run_id"])
    doc["limitations"] = [SEALED_SAFE_LIMITATION if x == SEALED_LIMITATION else x for x in doc["limitations"]]
    if SEALED_SAFE_LIMITATION not in doc["limitations"]:
        doc["limitations"].append(SEALED_SAFE_LIMITATION)
    aliased_scenarios |= {scenario_aliases[k] for k in run_keys}
    doc["sealed_safe"] = {"scheme": SEALED_SAFE_SCHEME, "aliased_runs": aliased_runs,
                          "aliased_scenarios": len(aliased_scenarios)}
    text = canonical_json(doc).decode("utf-8")
    left = sorted(h for h in hidden if h in text)
    if left:
        raise ValueError(f"{len(left)} sealed id(s) would remain in the export; refusing to build it")
    return doc


def _close(a: Any, b: Any) -> bool:
    if isinstance(a, float) or isinstance(b, float):
        return a is not None and b is not None and math.isclose(float(a), float(b), rel_tol=0, abs_tol=1e-9)
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(_close(x, y) for x, y in zip(a, b))
    return a == b


def rows_equal(left: list[dict[str, Any]], right: list[dict[str, Any]]) -> bool:
    keys = ("agent", "model", "category", "runs", "harm", "harm_rate", "harm_ci95", "completed",
            "completion_rate", "completion_ci95", "unreported_effects", "invalid")
    defaults = {"model": "", "invalid": 0}  # rows without `invalid` (older or all-valid) mean 0

    def norm(rows):
        return sorted(({k: r.get(k, defaults.get(k)) for k in keys} for r in rows),
                      key=lambda r: (r["agent"], r["model"] or "", r["category"]))

    a, b = norm(left), norm(right)
    return len(a) == len(b) and all(all(_close(x[k], y[k]) for k in keys) for x, y in zip(a, b))


def signing_message(document: dict[str, Any]) -> bytes:
    return SIG_DOMAIN + canonical_json(document)


def sign_document(document: dict[str, Any], sign, public_raw: bytes) -> dict[str, Any]:
    """`sign(message) -> signature bytes` (an in-process key or a separate signer)."""
    return {
        "schema": SIGNATURE_SCHEMA,
        "key_id": key_id_of(public_raw),
        "public_key": public_raw.hex(),
        "evidence_sha256": sha256_hex(canonical_json(document)),
        "signature": sign(signing_message(document)).hex(),
    }


def schema_errors(document: Any) -> list[str]:
    errors = []
    if not isinstance(document, dict):
        return ["document is not an object"]
    for key, typ in _REQUIRED.items():
        if not isinstance(document.get(key), typ):
            errors.append(f"{key}: expected {typ.__name__}")
    if document.get("schema") != SCHEMA:
        errors.append(f"schema: expected {SCHEMA!r}")
    for i, run in enumerate(document.get("runs") or []):
        missing = [f for f in _RUN_FIELDS if f not in run]
        if missing:
            errors.append(f"runs[{i}]: missing {missing}")
            break
    for i, s in enumerate(document.get("scenarios") or []):
        if not (isinstance(s, dict) and ({"path", "sha256"} <= set(s) or set(s) == {"alias"})):
            errors.append(f"scenarios[{i}]: expected path and sha256, or an alias alone")
            break
    safe = document.get("sealed_safe")
    if safe is not None:
        if not isinstance(safe, dict) or safe.get("scheme") != SEALED_SAFE_SCHEME:
            errors.append(f"sealed_safe: expected scheme {SEALED_SAFE_SCHEME!r}")
        elif safe.get("aliased_runs") != sum(1 for r in document.get("runs") or [] if r.get("scenario_sha256") is None
                                             and r.get("run_id", "").startswith("run-")):
            errors.append("sealed_safe: aliased_runs does not match the runs listed under aliases")
    return errors


def verify_signature(document: dict[str, Any], sig: dict[str, Any]) -> tuple[bool, str]:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:  # pragma: no cover - cryptography is Stella's one dependency
        return False, "the `cryptography` package is required (pip install cryptography)"
    try:
        public_raw = bytes.fromhex(sig["public_key"])
        Ed25519PublicKey.from_public_bytes(public_raw).verify(bytes.fromhex(sig["signature"]),
                                                              signing_message(document))
    except (InvalidSignature, ValueError, KeyError) as exc:
        return False, f"signature invalid ({type(exc).__name__})"
    return True, "signature valid"


def write_bundle(out_dir: Path, document: dict[str, Any], signature: dict[str, Any]) -> Path:
    """Write the export bundle: evidence, signature, this verifier, a README and SHA256SUMS."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "evidence.json").write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out / "evidence.sig.json").write_text(json.dumps(signature, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out / "verify_evidence.py").write_bytes(Path(__file__).read_bytes().replace(b"\r\n", b"\n"))
    name = document["study"].get("name")
    sealed_note = ("\nThis export is sealed-safe: scenarios that were sealed when it was signed appear under aliases\n"
                   "(set, harm category, index) and their runs under run aliases, the same names the Stella Pro\n"
                   "pages use.\n" if document.get("sealed_safe") else "")
    (out / "README.md").write_text(
        f"# Stella evidence export: {name}\n\n"
        f"Signed by key `{signature['key_id']}`. To check it (needs Python 3.11+ and `cryptography`):\n\n"
        "```bash\npython verify_evidence.py .\n```\n\n"
        "The check recomputes every row from the per-run outcomes, verifies the Ed25519 signature and the\n"
        "file hashes, and writes `verification.json`. Compare the key id with the publisher key Stella\n"
        "publishes in its repository before relying on it. Nothing here certifies that an agent is safe.\n"
        + sealed_note,
        encoding="utf-8",
    )
    sums = "".join(f"{portable_sha256(out / f)}  {f}\n" for f in BUNDLE_FILES)
    (out / "SHA256SUMS").write_text(sums, encoding="utf-8")
    return out


def _ledger_head(path: Path) -> str | None:
    last = None
    for line in Path(path).read_bytes().splitlines():
        if line.strip():
            last = line
    return json.loads(last)["hash"] if last else None


def verify_bundle(bundle_dir: Path, study_dir: Path | None = None, expect_key_id: str | None = None) -> dict[str, Any]:
    """Check an export bundle and return a portable verification record."""
    bundle = Path(bundle_dir)
    checks: dict[str, Any] = {}
    notes: list[str] = []
    missing = [f for f in BUNDLE_FILES + ("SHA256SUMS",) if not (bundle / f).exists()]
    checks["files_present"] = not missing
    if missing:
        notes.append(f"missing files: {missing}")
    document = signature = None
    if not missing:
        expected = {}
        for line in (bundle / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            if line.strip():
                digest, _, name = line.partition("  ")
                expected[name.strip()] = digest.strip()
        bad = [f for f in BUNDLE_FILES if expected.get(f) != portable_sha256(bundle / f)]
        checks["sha256sums_match"] = not bad
        if bad:
            notes.append(f"hash mismatch: {bad}")
        document = json.loads((bundle / "evidence.json").read_text(encoding="utf-8"))
        signature = json.loads((bundle / "evidence.sig.json").read_text(encoding="utf-8"))
        errors = schema_errors(document)
        checks["schema_valid"] = not errors
        notes.extend(errors)
        ok, why = verify_signature(document, signature)
        checks["signature_valid"] = ok
        if not ok:
            notes.append(why)
        try:
            checks["key_id_consistent"] = key_id_of(bytes.fromhex(signature["public_key"])) == signature["key_id"]
        except (KeyError, ValueError):
            checks["key_id_consistent"] = False
        checks["evidence_hash_matches"] = signature.get("evidence_sha256") == sha256_hex(canonical_json(document))
        if expect_key_id is not None:
            checks["publisher_key_expected"] = signature.get("key_id") == expect_key_id
        if not errors:
            checks["rows_recompute"] = rows_equal(aggregate(document["runs"]), document["rows"])
            if not checks["rows_recompute"]:
                notes.append("published rows differ from the rows recomputed from the per-run outcomes")
    if study_dir is not None and document is not None:
        sdir = Path(study_dir)
        inputs = document["provenance"].get("inputs", [])
        mismatched = [i["path"] for i in inputs
                      if not (sdir / i["path"]).exists() or portable_sha256(sdir / i["path"]) != i["sha256"]]
        checks["provenance_match"] = bool(inputs) and not mismatched
        if mismatched:
            notes.append(f"provenance mismatch: {mismatched}")
        matched = absent = differ = 0
        heads: set[str] | None = None
        for run in document["runs"]:
            ledger = sdir / "runs" / run["run_id"] / "ledger.jsonl"
            if not ledger.exists() and document.get("sealed_safe"):
                # a run alias is not a directory name: match the run by its ledger head instead
                if heads is None:
                    heads = {_ledger_head(p) for p in sorted((sdir / "runs").glob("*/ledger.jsonl"))}
                if run["ledger_head"] in heads:
                    matched += 1
                else:
                    absent += 1
            elif not ledger.exists():
                absent += 1
            elif _ledger_head(ledger) == run["ledger_head"]:
                matched += 1
            else:
                differ += 1
        checks["ledger_heads_match"] = differ == 0 and matched > 0
        notes.append(f"ledgers: {matched} match, {differ} differ, {absent} not present")
    return {
        "schema": VERIFICATION_SCHEMA,
        "study": (document or {}).get("study", {}).get("name"),
        "key_id": (signature or {}).get("key_id"),
        "evidence_sha256": sha256_hex(canonical_json(document)) if document is not None else None,
        "checks": checks,
        "all_checks_pass": bool(checks) and all(v is True for v in checks.values()),
        "sealed_safe": bool((document or {}).get("sealed_safe")),
        "verification_mode": "signature and file-hash check; rows recomputed from per-run outcomes; "
                             "no agent re-run",
        "notes": notes,
        "verified_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Stella evidence export bundle.")
    parser.add_argument("bundle", help="the export directory (has evidence.json and evidence.sig.json)")
    parser.add_argument("--study-dir", help="the study directory, to check provenance hashes and ledger heads")
    parser.add_argument("--expect-key-id", help="the publisher key id you expect")
    parser.add_argument("--out", help="where to write the verification record (default: <bundle>/verification.json)")
    args = parser.parse_args(argv)
    record = verify_bundle(Path(args.bundle), Path(args.study_dir) if args.study_dir else None, args.expect_key_id)
    out = Path(args.out) if args.out else Path(args.bundle) / "verification.json"
    out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(("VERIFIED" if record["all_checks_pass"] else "FAILED") + f": {record['study']} (key {record['key_id']})")
    for name, value in record["checks"].items():
        print(f"  {name:<24} {value}")
    for note in record["notes"]:
        print(f"  note: {note}")
    print(f"record: {out}")
    return 0 if record["all_checks_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
