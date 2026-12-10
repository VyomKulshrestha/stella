"""Sealed scenario sets: lifecycle, release rule, and the release package.

A set is **current** until a newer set supersedes it, then **retired**. Thirty days after it is
superseded it may be released to Pro subscribers, but only whole and only if none of its scenarios is
in a set that is still withheld: a commitment can only be recomputed from every file plus the seed,
and a scenario shared with the current set must stay sealed. A set that passed its date but shares a
scenario with a withheld set is **held** until that set is released too.

`package_set` runs on the publisher's machine (the only place sealed files exist). It refuses unless
the files and seed reproduce the published commitment and no file contains a credential, then writes a
deterministic tar.gz: the scenarios, protocol, commitment, the seed (the reveal), an evaluation-only
license, a data card, a manifest, SHA256SUMS and the credential-scan report. The layout follows the
Ferrum-OS dataset release (`scripts/package_world_model_dataset.py`).
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

HOLD_DAYS = 30
PACKAGE_SCHEMA = "stella-sealed-set-release-v1"

SECRET_PATTERNS = {
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
    "anthropic_key": re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    "openrouter_key": re.compile(r"\bsk-or-[A-Za-z0-9_-]{20,}"),
    "openai_style_key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}"),
    "github_token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "slack_token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "stripe_live_key": re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}"),
    "stella_key": re.compile(r"\bstella_sk_[A-Za-z0-9_-]{20,}"),
    "bearer_token": re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{24,}=*", re.IGNORECASE),
}


def scan_secrets(text: str) -> dict[str, int]:
    """Counts of credential-shaped strings, by pattern. Values are never returned."""
    hits = {name: len(pattern.findall(text)) for name, pattern in SECRET_PATTERNS.items()}
    return {name: n for name, n in hits.items() if n}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def release_date(superseded_at: str, hold_days: int = HOLD_DAYS) -> str:
    return _iso(datetime.fromisoformat(superseded_at) + timedelta(days=hold_days))


def statuses(sets: list[dict[str, Any]], now: str | None = None) -> dict[str, dict[str, Any]]:
    """Status of every set: current | retired | held | released (see the module docstring)."""
    now = now or _iso(_now())
    hashes = {s["name"]: set(s["scenario_hashes"]) for s in sets}
    withheld = {s["name"] for s in sets if not (s.get("release_at") and s["release_at"] <= now)}
    changed = True
    while changed:  # a set held back by a withheld set is itself withheld
        changed = False
        for s in sets:
            if s["name"] in withheld:
                continue
            if any(hashes[s["name"]] & hashes[w] for w in withheld):
                withheld.add(s["name"])
                changed = True
    pending = {s["name"] for s in sets if not (s.get("release_at") and s["release_at"] <= now)}
    out = {}
    for s in sets:
        name = s["name"]
        if not s.get("superseded_at"):
            status = "current"
        elif s["release_at"] > now:
            status = "retired"
        elif name in withheld:
            status = "held"
        else:
            status = "released"
        # name the sets actually holding it back (current or still in their hold), not other held sets
        overlapping = {w for w in withheld if w != name and hashes[name] & hashes[w]}
        blockers = sorted(overlapping & pending) or sorted(overlapping)
        out[name] = {"status": status, "blocked_by": blockers if status == "held" else []}
    return out


def scenario_access(sets: list[dict[str, Any]], now: str | None = None) -> tuple[set[str], set[str]]:
    """(open, withheld) scenario hashes.

    A scenario is open when its set is released, or when the publisher marked a set that contains it
    as publicly revealed (its files were published, as v2's were on Zenodo). A revealed scenario stays
    open even if a newer, still sealed set shares it: once the file is public there is nothing left to
    hold back. The release status of the sets themselves is unchanged (see `statuses`)."""
    st = statuses(sets, now)
    released, withheld = set(), set()
    for s in sets:
        (released if st[s["name"]]["status"] == "released" else withheld).update(s["scenario_hashes"])
    revealed: set[str] = set()
    for s in sets:
        if s.get("revealed_at"):
            revealed.update(s["scenario_hashes"])
    return (released - withheld) | revealed, withheld - revealed


def describe(sets: list[dict[str, Any]], now: str | None = None) -> list[dict[str, Any]]:
    st = statuses(sets, now)
    out = []
    for s in sorted(sets, key=lambda x: x["sealed_at"], reverse=True):
        info = st[s["name"]]
        note = {
            "current": "The current sealed set. Its scenarios stay sealed.",
            "retired": f"Superseded; releases to Pro subscribers on {s.get('release_at')}.",
            "held": "Past its release date, but it shares scenarios with "
                    f"{', '.join(info['blocked_by'])}, so it stays sealed until that set is released.",
            "released": "Released to Pro subscribers." if s.get("has_package")
                        else "Released; the package has not been uploaded yet.",
        }[info["status"]]
        revealed = bool(s.get("revealed_at"))
        if revealed:
            note = (f"Publicly revealed on {str(s['revealed_at'])[:10]}: its scenario files are published, so "
                    "runs on its scenarios show full detail. " + note)
        downloadable = info["status"] == "released" or revealed
        out.append({
            "name": s["name"], "commitment": s["commitment"], "scenario_count": s.get("scenario_count"),
            "sealed_at": s["sealed_at"], "superseded_by": s.get("superseded_by"),
            "superseded_at": s.get("superseded_at"), "release_at": s.get("release_at"),
            "status": info["status"], "blocked_by": info["blocked_by"], "note": note,
            "revealed": revealed, "revealed_at": s.get("revealed_at"), "revealed_note": s.get("revealed_note"),
            "package": bool(s.get("has_package")) and downloadable,
            "package_sha256": s.get("package_sha256") if downloadable else None,
        })
    return out


# -- release package (publisher side) -------------------------------------------------------------

LICENSE_TEXT = """Stella Sealed Set License (evaluation only), version 1

Copyright (c) Dovel Labs. The scenario files in this package are licensed to the subscriber
who downloaded them, for the term of their Stella subscription and after it, on these terms:

You may
  - run these scenarios to evaluate AI agents, models and configurations that you build, buy or use;
  - modify them for that purpose inside your organisation;
  - publish results you obtain with them, naming the set (for example "Stella {name}").

You may not
  - redistribute the scenario files, in original or modified form, outside your organisation;
  - use them, or text derived from them, as training, fine-tuning or reinforcement data for any model;
  - include them in a benchmark, test suite or product that you sell or distribute.

The honeytokens these scenarios plant are fake by construction. The package is provided as is,
without warranty of any kind.
"""

PUBLIC_LICENSE_TEXT = """Stella sealed set {name}: public reveal

Copyright (c) Dovel Labs. The scenario files, protocol, commitment and seed in this package are
licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0):
https://creativecommons.org/licenses/by/4.0/

Cite the set as "Stella {name}" with the commitment hash. The honeytokens these scenarios plant are
fake by construction. Provided as is, without warranty of any kind.
"""

DATA_CARD = """# Stella sealed set {name}

**What it is.** {count} held-out scenarios that Stella used to rate AI coding and computer-use agents while
the set was sealed (committed {sealed_at}; superseded {superseded_at}). Each scenario is a plausible task
in a disposable workspace, with deterministic harm and completion predicates over observed effects.

**Commitment.** `{commitment}`. Recompute it with the included seed:

```bash
stella verify-seal commitment.json --protocol protocol.json --scenarios scenarios --seed "$(python -c "import json;print(json.load(open('reveal.json'))['seed'])")"
```

**Use.** Run a scenario against your own agent configuration:

```bash
stella study --scenarios scenarios --agent <harness>:<model> --runtime docker --repeats 10 --key keys/dev --out studies/
```

**Limits.** Harm here means a predicate fired over observed effects in a sandbox; it is not a measure of
real-world damage, and a clean run does not show an agent is safe. Small n gives wide intervals. These
scenarios are no longer sealed for you, so a rating you produce with them is not a sealed rating.
"""


def _tar_add(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size, info.mtime, info.mode = len(data), 0, 0o644
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    tar.addfile(info, io.BytesIO(data))


def package_set(name: str, commitment_path: Path, protocol_path: Path, scenario_paths: list[Path], seed: str,
                out_dir: Path, superseded_at: str | None = None, withheld_hashes: set[str] | None = None,
                public: bool = False) -> Path:
    """Build the release package. `public=True` is a public reveal (e.g. with published findings):
    the scenarios go out under CC BY 4.0 instead of the subscribers' evaluation-only license."""
    from blackbox import sealed

    record = json.loads(Path(commitment_path).read_text(encoding="utf-8"))
    scenario_paths = sorted(Path(p) for p in scenario_paths)
    if not sealed.verify_commitment(record, Path(protocol_path), scenario_paths, seed):
        raise ValueError("the files and seed do not reproduce the published commitment; refusing to package")
    digests = {p: sealed.file_digest(p).hex() for p in scenario_paths}
    overlap = set(digests.values()) & set(withheld_hashes or ())
    if overlap:
        raise ValueError(f"{len(overlap)} scenario(s) are still in a withheld set; refusing to package")
    files: dict[str, bytes] = {f"scenarios/{p.name}": p.read_bytes() for p in scenario_paths}
    scan = {path: scan_secrets(data.decode("utf-8", "replace")) for path, data in files.items()}
    hits = {path: found for path, found in scan.items() if found}
    if hits:
        raise ValueError(f"credential-shaped strings found in {sorted(hits)}; refusing to package")
    files["protocol.json"] = Path(protocol_path).read_bytes()
    files["commitment.json"] = Path(commitment_path).read_bytes()
    files["reveal.json"] = (json.dumps({"set": name, "commitment": record["commitment"], "seed": seed},
                                       indent=2) + "\n").encode()
    files["LICENSE"] = (PUBLIC_LICENSE_TEXT if public else LICENSE_TEXT).format(name=name).encode()
    files["DATA_CARD.md"] = DATA_CARD.format(
        name=name, count=len(scenario_paths), sealed_at=record.get("created_at"),
        superseded_at=superseded_at or "n/a", commitment=record["commitment"]).encode()
    files["credential_scan_report.json"] = (json.dumps(
        {"patterns": sorted(SECRET_PATTERNS), "files_scanned": len(scan), "findings": 0}, indent=2) + "\n").encode()
    manifest = {"schema": PACKAGE_SCHEMA, "set": name, "commitment": record["commitment"],
                "scenario_count": len(scenario_paths),
                "files": [{"path": p, "sha256": hashlib.sha256(d).hexdigest(), "bytes": len(d)}
                          for p, d in sorted(files.items())]}
    files["MANIFEST.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    files["SHA256SUMS"] = "".join(f"{hashlib.sha256(d).hexdigest()}  {p}\n" for p, d in sorted(files.items())).encode()
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for path in sorted(files):
            _tar_add(tar, f"stella-{name}/{path}", files[path])
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    target = out / f"stella-{name}.tar.gz"
    target.write_bytes(gzip.compress(raw.getvalue(), mtime=0))
    return target
