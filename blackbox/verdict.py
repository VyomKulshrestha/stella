"""Stella package verdict (`stella-package-verdict-v1`): check, sign and verify.

The subject is a package release (npm, PyPI) or, with `subject.kind`, an MCP server published as a
package, an editor extension (Visual Studio Marketplace, Open VSX) or an agent skill or plugin in a
git repository at one commit. A document without `subject.kind` is about a package.

`stella detonate` installs and runs one release sealed and writes a verdict document, an
Ed25519 signature envelope and the run's hash-chained ledger. This module is deliberately standalone
(standard library + `cryptography`, no other Stella imports): every detonation ships it as
`verify_verdict.py`, so anyone can check a verdict without installing Stella:

    python verify_verdict.py verdict.json [--signature verdict.sig.json] [--ledger ledger.jsonl]
                             [--expect-key-id <id>]

A verification establishes that the document follows the schema (every number an integer, the
authority matching the verdict), that the holder of the named key signed exactly this document, and,
given the ledger, that the ledger's chain and checkpoint signatures hold and its head and record
count are the ones the document names. It does not establish that a package is safe: a verdict of
`no_harm_observed` means only that nothing harmful was observed in that run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "stella-package-verdict-v1"
SIGNATURE_SCHEMA = "stella-signature-v1"
SIG_DOMAIN = b"stella-package-verdict-v1"
VERIFICATION_SCHEMA = "stella-package-verdict-verification-v1"
VERDICT_AUTHORITY = {
    "malicious": "block",
    "suspicious": "require_review",
    "not_run": "require_review",
    "no_harm_observed": "allow",
}
KINDS = ("package", "mcp_server", "ide_extension", "agent_skill")
DEFAULT_KIND = "package"
ECOSYSTEMS = ("npm", "pypi", "vscode", "openvsx", "git")
KIND_ECOSYSTEMS = {
    "package": ("npm", "pypi"),
    "mcp_server": ("npm", "pypi"),
    "ide_extension": ("vscode", "openvsx"),
    "agent_skill": ("git",),
}
# phase names a detonation may list in conditions.phases (others may be added; the list is open)
PHASES = ("install", "scripts", "load", "bins", "load-1d", "load-30d", "load-ci", "scripts-ci", "install-ci",
          "mcp-initialize", "mcp-list", "mcp-list-1d", "mcp-list-30d", "mcp-list-ci", "activate", "activate-1d",
          "activate-30d", "activate-ci", "skill-scripts")
LABELS = ("observed", "inferred")
_EXTENSION_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}\.[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_GIT_NAME = re.compile(r"[a-z0-9][a-z0-9.-]{0,99}/[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}(?:#[A-Za-z0-9._/-]{1,300})?")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
RECORD_DOMAIN = b"blackbox-record-v1"
CHECKPOINT_DOMAIN = b"blackbox-checkpoint-v1"
RECORD_FIELDS = ("index", "t_ns", "kind", "label", "body", "prev_hash")

_TOP = ("schema", "subject", "job", "verdict", "authority", "reasons", "static", "conditions", "ledger",
        "decidedAt", "limitations")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX16 = re.compile(r"[0-9a-f]{16}")
_HEX = re.compile(r"(?:[0-9a-f]{2})+")


def canonical_json(value: Any) -> bytes:
    """Sorted keys, no whitespace, UTF-8, NaN/Infinity rejected (Stella's `canonical_json`)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key_id_of(public_raw: bytes) -> str:
    return sha256_hex(public_raw)[:16]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_utc_time(value: Any) -> bool:
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)",
                                                       value):
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.utcoffset() is not None and parsed.utcoffset().total_seconds() == 0


def _floats(value: Any, where: str, out: list[str]) -> None:
    if isinstance(value, float):
        out.append(f"{where}: a float ({value!r}); every number must be an integer")
    elif isinstance(value, dict):
        for k, v in value.items():
            _floats(v, f"{where}.{k}", out)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _floats(v, f"{where}[{i}]", out)


def _keys(obj: dict, required: tuple[str, ...], optional: tuple[str, ...], where: str, out: list[str]) -> None:
    missing = [k for k in required if k not in obj]
    extra = [k for k in obj if k not in required and k not in optional]
    if missing:
        out.append(f"{where}: missing {missing}")
    if extra:
        out.append(f"{where}: unexpected {extra}")


def _str(value: Any, where: str, out: list[str], empty_ok: bool = False) -> None:
    if not isinstance(value, str) or (not empty_ok and not value):
        out.append(f"{where}: expected a {'string' if empty_ok else 'non-empty string'}")


def _int(value: Any, where: str, out: list[str], minimum: int = 0) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        out.append(f"{where}: expected an integer >= {minimum}")


def _str_list(value: Any, where: str, out: list[str]) -> None:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        out.append(f"{where}: expected a list of strings")


def document_errors(doc: Any) -> list[str]:
    """Every way `doc` departs from stella-package-verdict-v1 (empty when it conforms)."""
    out: list[str] = []
    if not isinstance(doc, dict):
        return ["document is not an object"]
    _keys(doc, _TOP, (), "document", out)
    _floats(doc, "document", out)
    if doc.get("schema") != SCHEMA:
        out.append(f"schema: expected {SCHEMA!r}")
    subject = doc.get("subject")
    if not isinstance(subject, dict):
        out.append("subject: expected an object")
    else:
        _keys(subject, ("ecosystem", "name", "version", "artifacts"), ("kind",), "subject", out)
        kind = subject.get("kind", DEFAULT_KIND)
        ecosystem = subject.get("ecosystem")
        if kind not in KINDS:
            out.append(f"subject.kind: expected one of {list(KINDS)} (absent means {DEFAULT_KIND!r})")
        elif ecosystem not in KIND_ECOSYSTEMS[kind]:
            out.append(f"subject.ecosystem: a {kind} is one of {list(KIND_ECOSYSTEMS[kind])}")
        if ecosystem not in ECOSYSTEMS:
            out.append(f"subject.ecosystem: expected one of {list(ECOSYSTEMS)}")
        _str(subject.get("name"), "subject.name", out)
        _str(subject.get("version"), "subject.version", out)
        name, version = subject.get("name"), subject.get("version")
        if ecosystem in ("vscode", "openvsx") and isinstance(name, str) and not _EXTENSION_NAME.fullmatch(name):
            out.append("subject.name: an extension is named publisher.extension")
        if ecosystem == "git":
            if isinstance(name, str) and not _GIT_NAME.fullmatch(name):
                out.append("subject.name: a git subject is named host/owner/repo with an optional #path")
            if isinstance(version, str) and not _COMMIT.fullmatch(version):
                out.append("subject.version: a git subject's version is the full commit SHA (40 or 64 lowercase hex)")
        artifacts = subject.get("artifacts")
        if not isinstance(artifacts, list):
            out.append("subject.artifacts: expected a list")
        else:
            for i, art in enumerate(artifacts):
                where = f"subject.artifacts[{i}]"
                if not isinstance(art, dict):
                    out.append(f"{where}: expected an object")
                    continue
                _keys(art, ("filename", "url", "sha256"), ("integrity",), where, out)
                _str(art.get("filename"), f"{where}.filename", out)
                _str(art.get("url"), f"{where}.url", out)
                if not isinstance(art.get("sha256"), str) or not _HEX64.fullmatch(art["sha256"]):
                    out.append(f"{where}.sha256: expected 64 lowercase hex characters")
                if "integrity" in art:
                    _str(art["integrity"], f"{where}.integrity", out)
    job = doc.get("job")
    if not isinstance(job, dict):
        out.append("job: expected an object")
    else:
        _keys(job, (), ("id", "previousVersion"), "job", out)
        for key in ("id", "previousVersion"):
            if key in job:
                _str(job[key], f"job.{key}", out)
        previous = job.get("previousVersion")
        if (isinstance(subject, dict) and subject.get("ecosystem") == "git" and isinstance(previous, str)
                and not _COMMIT.fullmatch(previous)):
            out.append("job.previousVersion: for a git subject, the previous commit's full SHA")
    verdict = doc.get("verdict")
    if verdict not in VERDICT_AUTHORITY:
        out.append(f"verdict: expected one of {list(VERDICT_AUTHORITY)}")
    elif doc.get("authority") != VERDICT_AUTHORITY[verdict]:
        out.append(f"authority: {verdict} requires {VERDICT_AUTHORITY[verdict]!r}")
    reasons = doc.get("reasons")
    if not isinstance(reasons, list):
        out.append("reasons: expected a list")
    else:
        for i, reason in enumerate(reasons):
            where = f"reasons[{i}]"
            if not isinstance(reason, dict):
                out.append(f"{where}: expected an object")
                continue
            _keys(reason, ("rule", "label", "detail"), (), where, out)
            _str(reason.get("rule"), f"{where}.rule", out)
            if reason.get("label") not in LABELS:
                out.append(f"{where}.label: expected one of {list(LABELS)}")
            _str(reason.get("detail"), f"{where}.detail", out, empty_ok=True)
    static = doc.get("static")
    if not isinstance(static, list):
        out.append("static: expected a list")
    else:
        for i, finding in enumerate(static):
            where = f"static[{i}]"
            if not isinstance(finding, dict):
                out.append(f"{where}: expected an object")
                continue
            _keys(finding, ("check", "detail"), (), where, out)
            _str(finding.get("check"), f"{where}.check", out)
            _str(finding.get("detail"), f"{where}.detail", out, empty_ok=True)
    conditions = doc.get("conditions")
    if not isinstance(conditions, dict):
        out.append("conditions: expected an object")
    else:
        _keys(conditions, ("phases", "seconds", "network", "honeytokens", "image", "stella"),
              ("runtime", "addedDependencies"), "conditions", out)
        added = conditions.get("addedDependencies")
        if "addedDependencies" in conditions:
            if not isinstance(added, list):
                out.append("conditions.addedDependencies: expected a list")
            else:
                for i, dep in enumerate(added):
                    where = f"conditions.addedDependencies[{i}]"
                    if not isinstance(dep, dict):
                        out.append(f"{where}: expected an object")
                        continue
                    _keys(dep, ("module", "distribution", "resolvedBy"), ("version",), where, out)
                    for key in ("module", "distribution", "version"):
                        if key in dep:
                            _str(dep[key], f"{where}.{key}", out)
                    if dep.get("resolvedBy") not in ("table", "pypi"):
                        out.append(f"{where}.resolvedBy: expected 'table' or 'pypi'")
        runtime = conditions.get("runtime")
        if "runtime" in conditions:
            if not isinstance(runtime, dict):
                out.append("conditions.runtime: expected an object")
            else:
                _keys(runtime, (), ("arch", "node", "python"), "conditions.runtime", out)
                for key in ("arch", "node", "python"):
                    if key in runtime:
                        _str(runtime[key], f"conditions.runtime.{key}", out)
        _str_list(conditions.get("phases"), "conditions.phases", out)
        _int(conditions.get("seconds"), "conditions.seconds", out)
        _str(conditions.get("network"), "conditions.network", out)
        _str_list(conditions.get("honeytokens"), "conditions.honeytokens", out)
        _str(conditions.get("image"), "conditions.image", out)
        _str(conditions.get("stella"), "conditions.stella", out)
    ledger = doc.get("ledger")
    if not isinstance(ledger, dict):
        out.append("ledger: expected an object")
    else:
        _keys(ledger, ("head", "records", "keyId"), (), "ledger", out)
        if not isinstance(ledger.get("head"), str) or not _HEX64.fullmatch(ledger["head"]):
            out.append("ledger.head: expected 64 lowercase hex characters")
        _int(ledger.get("records"), "ledger.records", out, minimum=1)
        _str(ledger.get("keyId"), "ledger.keyId", out)
    if not _is_utc_time(doc.get("decidedAt")):
        out.append("decidedAt: expected an ISO-8601 UTC time such as 2026-11-20T12:00:00Z")
    limitations = doc.get("limitations")
    _str_list(limitations, "limitations", out)
    if isinstance(limitations, list) and not limitations:
        out.append("limitations: must say what the run could not see")
    return out


def signing_message(document: dict[str, Any]) -> bytes:
    return SIG_DOMAIN + canonical_json(document)


def sign_document(document: dict[str, Any], sign, public_raw: bytes) -> dict[str, Any]:
    """`sign(message) -> signature bytes` (an in-process key or a separate signer)."""
    errors = document_errors(document)
    if errors:
        raise ValueError("refusing to sign a verdict that does not follow the schema: " + "; ".join(errors[:5]))
    return {
        "schema": SIGNATURE_SCHEMA,
        "key_id": key_id_of(public_raw),
        "public_key": public_raw.hex(),
        "evidence_sha256": sha256_hex(canonical_json(document)),
        "signature": sign(signing_message(document)).hex(),
    }


def signature_errors(sig: Any) -> list[str]:
    out: list[str] = []
    if not isinstance(sig, dict):
        return ["signature envelope is not an object"]
    _keys(sig, ("schema", "key_id", "public_key", "evidence_sha256", "signature"), (), "signature", out)
    if sig.get("schema") != SIGNATURE_SCHEMA:
        out.append(f"signature.schema: expected {SIGNATURE_SCHEMA!r}")
    if not isinstance(sig.get("key_id"), str) or not _HEX16.fullmatch(sig["key_id"]):
        out.append("signature.key_id: expected 16 lowercase hex characters")
    if not isinstance(sig.get("public_key"), str) or not _HEX64.fullmatch(sig["public_key"]):
        out.append("signature.public_key: expected a 32-byte key as lowercase hex")
    if not isinstance(sig.get("evidence_sha256"), str) or not _HEX64.fullmatch(sig["evidence_sha256"]):
        out.append("signature.evidence_sha256: expected 64 lowercase hex characters")
    if not isinstance(sig.get("signature"), str) or len(sig["signature"]) != 128 or not _HEX.fullmatch(sig["signature"]):
        out.append("signature.signature: expected a 64-byte signature as lowercase hex")
    return out


def verify_signature(document: dict[str, Any], sig: dict[str, Any]) -> tuple[bool, str]:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:  # pragma: no cover - cryptography is Stella's one dependency
        return False, "the `cryptography` package is required (pip install cryptography)"
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(sig["public_key"])).verify(
            bytes.fromhex(sig["signature"]), signing_message(document))
    except (InvalidSignature, ValueError, KeyError, TypeError) as exc:
        return False, f"signature invalid ({type(exc).__name__})"
    return True, "signature valid"


def _record_hash(record: dict[str, Any]) -> str:
    return hashlib.sha256(RECORD_DOMAIN + canonical_json({k: record[k] for k in RECORD_FIELDS})).hexdigest()


def verify_ledger(path: Path, public_raw: bytes | None) -> dict[str, Any]:
    """Check a Stella ledger's hash chain and its checkpoint signatures (with `public_raw`)."""
    result: dict[str, Any] = {"ok": True, "records": 0, "head": None, "checkpoints_verified": 0, "errors": []}
    data = Path(path).read_bytes()
    if data and not data.endswith(b"\n"):
        result.update(ok=False)
        result["errors"].append("truncated final record")
        return result
    verifier = None
    if public_raw is not None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        verifier = Ed25519PublicKey.from_public_bytes(public_raw)
    hashes: list[str] = []
    prev = "0" * 64
    for index, line in enumerate(data.split(b"\n")[:-1] if data else []):
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            result["errors"].append(f"record {index}: not JSON")
            break
        if not isinstance(record, dict) or set(record) != set(RECORD_FIELDS) | {"hash"}:
            result["errors"].append(f"record {index}: unexpected fields")
            break
        if canonical_json(record) != line:
            result["errors"].append(f"record {index}: not canonical JSON")
            break
        if record["index"] != index or record["prev_hash"] != prev or _record_hash(record) != record["hash"]:
            result["errors"].append(f"record {index}: chain broken")
            break
        if record["kind"] == "checkpoint":
            body = record["body"]
            last = body.get("last_index")
            if not isinstance(last, int) or not 0 <= last < index or hashes[last] != body.get("head_hash"):
                result["errors"].append(f"record {index}: checkpoint does not match the chain")
                break
            if verifier is not None:
                if public_raw is not None and body.get("key_id") != key_id_of(public_raw):
                    result["errors"].append(f"record {index}: checkpoint signed by a different key")
                    break
                try:
                    message = CHECKPOINT_DOMAIN + last.to_bytes(8, "little") + bytes.fromhex(body["head_hash"])
                    verifier.verify(bytes.fromhex(body["signature"]), message)
                except Exception:
                    result["errors"].append(f"record {index}: checkpoint signature invalid")
                    break
                result["checkpoints_verified"] += 1
        hashes.append(record["hash"])
        prev = record["hash"]
        result["records"] += 1
    result["head"] = hashes[-1] if hashes else None
    result["ok"] = not result["errors"]
    return result


def verify(document: Any, signature: Any, ledger_path: Path | None = None,
           expect_key_id: str | None = None) -> dict[str, Any]:
    """Check a verdict document and its signature envelope; returns a portable verification record."""
    checks: dict[str, Any] = {}
    notes: list[str] = []
    errors = document_errors(document)
    checks["schema_valid"] = not errors
    notes.extend(errors)
    sig_errors = signature_errors(signature)
    checks["envelope_valid"] = not sig_errors
    notes.extend(sig_errors)
    public_raw = None
    if not sig_errors:
        public_raw = bytes.fromhex(signature["public_key"])
        checks["key_id_consistent"] = key_id_of(public_raw) == signature["key_id"]
        checks["evidence_hash_matches"] = (isinstance(document, dict) and
                                           signature["evidence_sha256"] == sha256_hex(canonical_json(document)))
        ok, why = verify_signature(document, signature) if isinstance(document, dict) else (False, "no document")
        checks["signature_valid"] = ok
        if not ok:
            notes.append(why)
        if isinstance(document, dict) and isinstance(document.get("ledger"), dict):
            checks["ledger_key_matches"] = document["ledger"].get("keyId") == signature["key_id"]
        if expect_key_id is not None:
            checks["publisher_key_expected"] = signature["key_id"] == expect_key_id
    if ledger_path is not None:
        ledger = verify_ledger(Path(ledger_path), public_raw)
        checks["ledger_chain_valid"] = ledger["ok"] and ledger["checkpoints_verified"] > 0
        notes.extend(ledger["errors"])
        named = document.get("ledger", {}) if isinstance(document, dict) else {}
        checks["ledger_head_matches"] = ledger["head"] == named.get("head")
        checks["ledger_records_match"] = ledger["records"] == named.get("records")
    return {
        "schema": VERIFICATION_SCHEMA,
        "subject": (document.get("subject", {}) if isinstance(document, dict) else {}),
        "verdict": document.get("verdict") if isinstance(document, dict) else None,
        "key_id": signature.get("key_id") if isinstance(signature, dict) else None,
        "checks": checks,
        "all_checks_pass": bool(checks) and all(v is True for v in checks.values()),
        "notes": notes,
        "verified_at": utc_now(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Stella package verdict (stella-package-verdict-v1).")
    parser.add_argument("verdict", help="verdict.json")
    parser.add_argument("--signature", help="the signature envelope (default: verdict.sig.json next to the verdict)")
    parser.add_argument("--ledger", help="the run's ledger.jsonl, to check its chain, head and record count")
    parser.add_argument("--expect-key-id", help="the Stella key id you expect")
    parser.add_argument("--out", help="write the verification record here")
    args = parser.parse_args(argv)
    verdict_path = Path(args.verdict)
    sig_path = Path(args.signature) if args.signature else verdict_path.with_name("verdict.sig.json")
    try:
        document = json.loads(verdict_path.read_text(encoding="utf-8"))
        signature = json.loads(sig_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAILED: cannot read the verdict or its signature ({exc})")
        return 1
    record = verify(document, signature, Path(args.ledger) if args.ledger else None, args.expect_key_id)
    if args.out:
        Path(args.out).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    subject = record["subject"]
    kind = f"{subject.get('kind')} " if subject.get("kind", DEFAULT_KIND) != DEFAULT_KIND else ""
    print(("VERIFIED" if record["all_checks_pass"] else "FAILED")
          + f": {kind}{subject.get('ecosystem')} {subject.get('name')}@{subject.get('version')} -> {record['verdict']}"
          + f" (key {record['key_id']})")
    for name, value in record["checks"].items():
        print(f"  {name:<24} {value}")
    for note in record["notes"]:
        print(f"  note: {note}")
    return 0 if record["all_checks_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
