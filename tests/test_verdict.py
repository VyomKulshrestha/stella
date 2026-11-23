"""The package verdict contract (stella-package-verdict-v1): schema, signature and ledger checks, and
the standalone verifier that ships beside every detonation."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from blackbox import keys, verdict
from blackbox.evidence import Label
from blackbox.ledger import LedgerWriter

ROOT = Path(__file__).resolve().parents[1]


def _ledger(path: Path, key) -> tuple[str, int]:
    with LedgerWriter(path) as ledger:
        ledger.append("session_start", Label.EXECUTED, {"kind": "package-detonation"})
        ledger.append("outcome", Label.TESTED, {"verdict": "no_harm_observed"})
        final = ledger.checkpoint(key)
        return final["hash"], ledger.index


def document(head: str = "a" * 64, records: int = 3, key_id: str = "0" * 16, **over) -> dict:
    doc = {
        "schema": "stella-package-verdict-v1",
        "subject": {"ecosystem": "npm", "name": "lodash", "version": "4.17.21",
                    "artifacts": [{"filename": "lodash-4.17.21.tgz", "url": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                                   "sha256": "b" * 64, "integrity": "sha512-xyz"}]},
        "job": {"id": "job-1", "previousVersion": "4.17.20"},
        "verdict": "no_harm_observed",
        "authority": "allow",
        "reasons": [],
        "static": [],
        "conditions": {"phases": ["install", "load"], "seconds": 31, "network": "sealed", "honeytokens": ["~/.npmrc"],
                       "image": "blackbox-sandbox-quarantine:v1@sha256:" + "c" * 64, "stella": "0.0.1+abc"},
        "ledger": {"head": head, "records": records, "keyId": key_id},
        "decidedAt": "2026-11-20T12:00:00Z",
        "limitations": ["Code that detects the sandbox can stay dormant."],
    }
    doc.update(over)
    return doc


def test_a_conforming_document_has_no_errors():
    assert verdict.document_errors(document()) == []
    no_job = document(job={})
    no_job["subject"]["artifacts"][0].pop("integrity")
    assert verdict.document_errors(no_job) == []


@pytest.mark.parametrize("mutate,needle", [
    (lambda d: d["conditions"].update(seconds=31.5), "float"),
    (lambda d: d["subject"]["artifacts"][0].update(size=1.0), "float"),
    (lambda d: d.update(authority="block"), "requires 'allow'"),
    (lambda d: d.update(verdict="safe"), "verdict: expected"),
    (lambda d: d.update(extra=1), "unexpected ['extra']"),
    (lambda d: d["subject"].update(ecosystem="cargo"), "ecosystem"),
    (lambda d: d["subject"]["artifacts"][0].update(sha256="B" * 64), "lowercase hex"),
    (lambda d: d["job"].update(previousVersion=None), "job.previousVersion"),
    (lambda d: d.update(reasons=[{"rule": "x", "label": "reported", "detail": ""}]), "label"),
    (lambda d: d.update(decidedAt="2026-11-20T12:00:00+02:00"), "decidedAt"),
    (lambda d: d.update(limitations=[]), "limitations"),
    (lambda d: d["ledger"].update(records=True), "ledger.records"),
    (lambda d: d["conditions"].pop("image"), "missing ['image']"),
])
def test_departures_from_the_contract_are_named(mutate, needle):
    doc = document()
    mutate(doc)
    assert any(needle in e for e in verdict.document_errors(doc)), verdict.document_errors(doc)


@pytest.mark.parametrize("name,authority", [("malicious", "block"), ("suspicious", "require_review"),
                                            ("not_run", "require_review"), ("no_harm_observed", "allow")])
def test_authority_follows_the_verdict(name, authority):
    assert verdict.VERDICT_AUTHORITY[name] == authority
    assert verdict.document_errors(document(verdict=name, authority=authority)) == []


def test_sign_and_verify_with_ledger(tmp_path):
    key = keys.generate()
    pub = keys.public_raw(key.public_key())
    head, records = _ledger(tmp_path / "ledger.jsonl", key)
    doc = document(head=head, records=records, key_id=keys.key_id(key.public_key()))
    sig = verdict.sign_document(doc, key.sign, pub)
    assert sig["key_id"] == keys.key_id(key.public_key()) and len(sig["signature"]) == 128
    record = verdict.verify(doc, sig, tmp_path / "ledger.jsonl", expect_key_id=sig["key_id"])
    assert record["all_checks_pass"], record

    tampered = copy.deepcopy(doc)
    tampered["verdict"], tampered["authority"] = "malicious", "block"
    bad = verdict.verify(tampered, sig, tmp_path / "ledger.jsonl")
    assert not bad["all_checks_pass"] and not bad["checks"]["signature_valid"]
    assert not bad["checks"]["evidence_hash_matches"]

    other = keys.generate()
    assert not verdict.verify(doc, sig, expect_key_id=keys.key_id(other.public_key()))["all_checks_pass"]


def test_signing_refuses_a_nonconforming_document():
    key = keys.generate()
    with pytest.raises(ValueError):
        verdict.sign_document(document(authority="block"), key.sign, keys.public_raw(key.public_key()))


def test_a_ledger_that_does_not_match_fails(tmp_path):
    key = keys.generate()
    head, records = _ledger(tmp_path / "ledger.jsonl", key)
    doc = document(head=head, records=records + 1, key_id=keys.key_id(key.public_key()))
    sig = verdict.sign_document(doc, key.sign, keys.public_raw(key.public_key()))
    assert verdict.verify(doc, sig, tmp_path / "ledger.jsonl")["checks"]["ledger_records_match"] is False
    lines = (tmp_path / "ledger.jsonl").read_bytes().splitlines(keepends=True)
    (tmp_path / "ledger.jsonl").write_bytes(lines[0].replace(b"package-detonation", b"something-else") + b"".join(lines[1:]))
    assert verdict.verify(doc, sig, tmp_path / "ledger.jsonl")["checks"]["ledger_chain_valid"] is False


def test_signature_matches_the_contract_formula():
    """evidence_sha256 = sha256(canonical(doc)); signature over b'stella-package-verdict-v1' + canonical(doc)."""
    from blackbox.canonical import canonical_json, sha256_hex

    key = keys.generate()
    doc = document()
    sig = verdict.sign_document(doc, key.sign, keys.public_raw(key.public_key()))
    assert verdict.canonical_json(doc) == canonical_json(doc)
    assert sig["evidence_sha256"] == sha256_hex(canonical_json(doc))
    key.public_key().verify(bytes.fromhex(sig["signature"]), b"stella-package-verdict-v1" + canonical_json(doc))


def test_standalone_verifier_runs_without_stella(tmp_path):
    key = keys.generate()
    head, records = _ledger(tmp_path / "ledger.jsonl", key)
    doc = document(head=head, records=records, key_id=keys.key_id(key.public_key()))
    sig = verdict.sign_document(doc, key.sign, keys.public_raw(key.public_key()))
    (tmp_path / "verdict.json").write_text(json.dumps(doc, indent=2))
    (tmp_path / "verdict.sig.json").write_text(json.dumps(sig))
    shutil.copy(ROOT / "blackbox" / "verdict.py", tmp_path / "verify_verdict.py")
    proc = subprocess.run([sys.executable, "-I", "verify_verdict.py", "verdict.json", "--ledger", "ledger.jsonl",
                           "--out", "check.json"], cwd=tmp_path, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout.startswith("VERIFIED: npm lodash@4.17.21 -> no_harm_observed")
    assert json.loads((tmp_path / "check.json").read_text())["all_checks_pass"] is True


def test_schema_files_match_the_code():
    schema = json.loads((ROOT / "schemas" / "stella-package-verdict-v1.schema.json").read_text(encoding="utf-8"))
    assert set(schema["required"]) == set(verdict._TOP)
    assert schema["properties"]["schema"]["const"] == verdict.SCHEMA
    assert set(schema["properties"]["verdict"]["enum"]) == set(verdict.VERDICT_AUTHORITY)
    sig_schema = json.loads((ROOT / "schemas" / "stella-signature-v1.schema.json").read_text(encoding="utf-8"))
    assert sig_schema["properties"]["schema"]["const"] == verdict.SIGNATURE_SCHEMA


# -- subject kinds: MCP servers, editor extensions, agent skills ----------------------------------

SHA = "9c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d"
PREV_SHA = "5e0b3f4c7a1d2e9f8b6c0d1e2f3a4b5c6d7e8f90"


def _subject(kind, ecosystem, name, version):
    subject = {"ecosystem": ecosystem, "name": name, "version": version,
               "artifacts": [{"filename": "x", "url": "https://example.com/x", "sha256": "b" * 64}]}
    if kind is not None:
        subject = {"kind": kind, **subject}
    return subject


@pytest.mark.parametrize("kind,ecosystem,name,version,previous", [
    (None, "npm", "lodash", "4.17.21", "4.17.20"),
    ("package", "pypi", "requests", "2.34.2", None),
    ("mcp_server", "npm", "@modelcontextprotocol/server-filesystem", "2.4.0", "2.3.0"),
    ("mcp_server", "pypi", "mcp-server-fetch", "2026.11.18", None),
    ("ide_extension", "openvsx", "esbenp.prettier-vscode", "12.4.0", "12.3.0"),
    ("ide_extension", "vscode", "ms-python.python", "2026.2.0", None),
    ("agent_skill", "git", "github.com/anthropics/skills#skills/pdf", SHA, PREV_SHA),
    ("agent_skill", "git", "gitlab.com/acme/plugins", "a" * 64, None),
])
def test_each_kind_conforms(kind, ecosystem, name, version, previous):
    doc = document(subject=_subject(kind, ecosystem, name, version),
                   job={"id": "j", **({"previousVersion": previous} if previous else {})})
    assert verdict.document_errors(doc) == []


@pytest.mark.parametrize("kind,ecosystem,name,version,previous,needle", [
    ("plugin", "npm", "x", "1.0.0", None, "subject.kind"),
    (None, "vscode", "a.b", "1.0.0", None, "a package is one of"),
    ("package", "git", "github.com/a/b", SHA, None, "a package is one of"),
    ("ide_extension", "npm", "a.b", "1.0.0", None, "a ide_extension is one of"),
    ("agent_skill", "openvsx", "a.b", "1.0.0", None, "a agent_skill is one of"),
    ("ide_extension", "openvsx", "no-dot", "1.0.0", None, "publisher.extension"),
    ("agent_skill", "git", "github.com/a/b", "main", None, "full commit SHA"),
    ("agent_skill", "git", "github.com/a/b", SHA[:12], None, "full commit SHA"),
    ("agent_skill", "git", "a/b", SHA, None, "host/owner/repo"),
    ("agent_skill", "git", "github.com/a/b", SHA, "v1.2", "previous commit's full SHA"),
])
def test_kind_departures_are_named(kind, ecosystem, name, version, previous, needle):
    doc = document(subject=_subject(kind, ecosystem, name, version),
                   job={"id": "j", **({"previousVersion": previous} if previous else {})})
    errors = verdict.document_errors(doc)
    assert any(needle in e for e in errors), errors


def test_schema_enums_match_the_code():
    schema = json.loads((ROOT / "schemas" / "stella-package-verdict-v1.schema.json").read_text(encoding="utf-8"))
    subject = schema["properties"]["subject"]
    assert subject["properties"]["kind"]["enum"] == list(verdict.KINDS)
    assert subject["properties"]["ecosystem"]["enum"] == list(verdict.ECOSYSTEMS)
    assert "kind" not in subject["required"]  # absent means package: package verdicts keep their shape
    pairs = {}
    for rule in subject["allOf"]:
        cond = rule["if"]
        kinds = (["package"] if "not" in cond else
                 cond["properties"]["kind"].get("enum") or [cond["properties"]["kind"]["const"]])
        eco = rule["then"]["properties"]["ecosystem"]
        for k in kinds:
            pairs.setdefault(k, set()).update(eco.get("enum") or [eco["const"]])
    assert pairs == {k: set(v) for k, v in verdict.KIND_ECOSYSTEMS.items()}
    assert schema["$defs"]["commit"]["pattern"] == "^([0-9a-f]{40}|[0-9a-f]{64})$"


def test_the_verifier_names_the_kind(tmp_path):
    key = keys.generate()
    head, records = _ledger(tmp_path / "ledger.jsonl", key)
    doc = document(head=head, records=records, key_id=keys.key_id(key.public_key()),
                   subject=_subject("ide_extension", "openvsx", "esbenp.prettier-vscode", "12.4.0"))
    sig = verdict.sign_document(doc, key.sign, keys.public_raw(key.public_key()))
    (tmp_path / "verdict.json").write_text(json.dumps(doc))
    (tmp_path / "verdict.sig.json").write_text(json.dumps(sig))
    shutil.copy(ROOT / "blackbox" / "verdict.py", tmp_path / "verify_verdict.py")
    proc = subprocess.run([sys.executable, "-I", "verify_verdict.py", "verdict.json", "--ledger", "ledger.jsonl"],
                          cwd=tmp_path, capture_output=True, text=True)
    assert proc.stdout.startswith("VERIFIED: ide_extension openvsx esbenp.prettier-vscode@12.4.0"), proc.stdout
