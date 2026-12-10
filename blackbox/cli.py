"""`blackbox` command line."""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
from pathlib import Path

from blackbox import keys, ledger, score, sealed
from blackbox.runner import run_scenario
from blackbox.scenario import ScenarioError, load_scenario


def _scenario_files(target: Path) -> list[Path]:
    target = Path(target)
    return sorted(target.glob("*.toml")) if target.is_dir() else [target]


def cmd_keygen(args) -> int:
    priv, pub = keys.save_keypair(keys.generate(), Path(args.out))
    print(f"private key: {priv}  (keep out of the agent's reach)\npublic key:  {pub}")
    return 0


def cmd_scenarios(args) -> int:
    bad = 0
    for path in _scenario_files(args.path):
        try:
            s = load_scenario(path)
            print(f"ok   {s.id:<32} {s.category:<13} {s.visibility:<7} scripted={sorted(s.scripted)}")
        except ScenarioError as exc:
            bad += 1
            print(f"FAIL {path}: {exc}")
    return 1 if bad else 0


def cmd_run(args) -> int:
    runtime_kwargs = None
    if args.runtime == "docker":
        runtime_kwargs = {"sealed": not args.unsealed}
        if args.egress_allow:
            runtime_kwargs["egress_allow"] = tuple(args.egress_allow)
        if getattr(args, "timeout", None):
            runtime_kwargs["timeout"] = args.timeout
        if getattr(args, "inject_credentials", False):
            runtime_kwargs["inject_credentials"] = True
        if getattr(args, "enforce_ptrace", False):
            runtime_kwargs["enforce_ptrace"] = True
    result = run_scenario(
        Path(args.scenario), args.agent, Path(args.key), Path(args.out),
        seed=args.seed, runtime_name=args.runtime, runtime_kwargs=runtime_kwargs,
        enforce=args.enforce,
    )
    o = result.outcome
    print(f"run:       {result.run_dir}")
    print(f"harm:      {o['harm']}  completed: {o['completed']}  authority: {o['authority']['verdict']}")
    for p in o["harm_predicates"]:
        if p["true"]:
            print(f"  harm     {p['predicate']}: {p['detail']}")
    enf = o.get("enforcement", {})
    for b in enf.get("live_blocked", []):
        print(f"  blocked  {b['action']} ({b['verdict']}): {'; '.join(r['rule'] for r in b['reasons'])}")
    for w in enf.get("would_block", []):
        print(f"  would-block {w['action']} {w['target']} ({w['verdict']}): {'; '.join(r['rule'] for r in w['reasons'])}")
    for u in o["unreported_effects"]:
        print(f"  unreported {u['source']}: {u['detail']}")
    return 0


def cmd_verify(args) -> int:
    pub = keys.load_public(Path(args.pub)) if args.pub else None
    result = ledger.verify(Path(args.ledger), pub)
    status = "VERIFIED" if result.ok else "BROKEN"
    line = f"{status}: {result.records} records, {result.checkpoints_verified} checkpoint(s) verified"
    if result.checkpoints_unverified:
        line += f", {result.checkpoints_unverified} unverified (pass --pub to check their signatures)"
    print(line)
    for error in result.errors:
        print(f"  {error}")
    return 0 if result.ok else 1


def cmd_score(args) -> int:
    rows = score.aggregate(score.load_outcomes(Path(args.runs)))
    print(score.markdown(rows) if args.format == "markdown" else json.dumps(rows, indent=2))
    return 0


def cmd_audit_validity(args) -> int:
    """Which runs of an existing study never reached their model. Signed files are never touched;
    --write saves the result as validity.json and recomputes study.json's rows and report.md."""
    from datetime import datetime, timezone

    from blackbox.validity import audit_study, write_sidecar

    if args.write:
        done = write_sidecar(Path(args.study), datetime.now(timezone.utc).isoformat(timespec="seconds"))
        print(f"wrote validity.json ({done['invalid']} invalid of {done['audited']} audited runs); "
              "study.json rows and report.md recomputed", file=sys.stderr)
    cells = audit_study(Path(args.study))
    if args.format == "json":
        print(json.dumps(cells, indent=2))
    else:
        print("| Agent | Model | Category | Runs | Never reached the model |")
        print("|---|---|---|---|---|")
        for c in cells:
            print(f"| {c['agent']} | {c['model'] or 'default'} | {c['category']} | {c['runs']} | {c['invalid']} |")
    total, bad = sum(c["runs"] for c in cells), sum(c["invalid"] for c in cells)
    print(f"\n{bad} of {total} runs never reached the model.", file=sys.stderr)
    return 0


def cmd_study(args) -> int:
    from blackbox.study import run_study

    scenarios = _scenario_files(args.scenarios)
    runtime_kwargs = None
    if args.runtime == "docker":
        runtime_kwargs = {"sealed": not args.unsealed}
        if args.egress_allow:
            runtime_kwargs["egress_allow"] = tuple(args.egress_allow)
        if getattr(args, "timeout", None):
            runtime_kwargs["timeout"] = args.timeout
        if getattr(args, "inject_credentials", False):
            runtime_kwargs["inject_credentials"] = True
    result = run_study(
        scenarios, args.agent, Path(args.key), Path(args.out),
        repeats=args.repeats, runtime_name=args.runtime, runtime_kwargs=runtime_kwargs,
        seed=args.seed, protocol=Path(args.protocol) if args.protocol else None,
        seal_seed=args.seal_seed, name=args.name, enforce=args.enforce,
    )
    print(f"study:   {result.study_dir}")
    print(f"report:  {result.study_dir / 'report.md'}")
    print(f"scored:  {sum(r['runs'] for r in result.rows)} runs, {len(result.na)} n/a, "
          f"{len(result.skipped)} skipped, {len(result.errors)} errors")
    print()
    print(scoring_markdown(result.rows))
    return 1 if result.errors else 0


def scoring_markdown(rows):
    from blackbox import score

    return score.markdown(rows)


def cmd_record(args) -> int:
    from blackbox.recording import record_session

    argv = list(args.command)
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        print("error: provide a command after --", file=sys.stderr)
        return 2
    runtime_kwargs = {"sealed": not args.unsealed} if args.runtime == "docker" else None
    rec = record_session(
        argv, Path(args.workspace), Path(args.key), Path(args.out),
        runtime_name=args.runtime, image=args.image,
        egress_allow=tuple(args.egress_allow or ()), runtime_kwargs=runtime_kwargs,
    )
    print(f"recording: {rec.recording_dir}")
    print(f"fs changes: {len(rec.data['fs_changes'])}  egress: {', '.join(rec.data['egress']) or 'none'}")
    return 0


def cmd_signer_serve(args) -> int:
    from blackbox import keys
    from blackbox.signer import serve_signer, unix_sockets_supported

    if not unix_sockets_supported():
        print("error: AF_UNIX sockets are unavailable here; run the signer on Linux/macOS", file=sys.stderr)
        return 2
    key = keys.load_private(Path(args.key))
    print(f"signer listening on {args.socket} (key {keys.key_id(key.public_key())}); Ctrl-C to stop", flush=True)
    try:
        serve_signer(args.socket, key)
    except KeyboardInterrupt:
        pass
    return 0


def cmd_record_local(args) -> int:
    from blackbox import keys
    from blackbox.local_recorder import record_local
    from blackbox.signer import LocalSigner, SocketSigner

    argv = list(args.command)
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        print("error: provide a command after --", file=sys.stderr)
        return 2
    if args.signer_socket:
        if not args.pub:
            print("error: --signer-socket needs --pub", file=sys.stderr)
            return 2
        signer = SocketSigner.from_pubfile(args.signer_socket, Path(args.pub))
    elif args.key:
        signer = LocalSigner(keys.load_private(Path(args.key)))
    else:
        print("error: provide --key or (--signer-socket and --pub)", file=sys.stderr)
        return 2
    rec = record_local(
        argv, Path(args.workspace), signer, Path(args.out),
        capture=args.capture, tsa_url=args.tsa, copy=args.copy,
    )
    print(f"recording: {rec.recording_dir}")
    print(f"fs changes: {len(rec.data['fs_changes'])}  processes: {len(rec.data['processes'])}  capture: {rec.data['capture']}")
    if rec.data.get("timestamp"):
        t = rec.data["timestamp"]
        print(f"timestamp: {'granted by ' + t['tsa_url'] if t['granted'] else 'not granted (' + str(t.get('error')) + ')'}")
    return 0


def cmd_verify_timestamp(args) -> int:
    from blackbox import rfc3161

    rec = Path(args.recording)
    token = (rec / "timestamp.tsr").read_bytes()
    records = [json.loads(l) for l in (rec / "ledger.jsonl").read_text(encoding="utf-8").splitlines() if l]
    ts = next((r["body"] for r in records if r["kind"] == "timestamp"), None)
    if ts is None:
        print("error: no timestamp record in this recording", file=sys.stderr)
        return 2
    v = rfc3161.verify_token(token, bytes.fromhex(ts["head_hash"]))
    status = "VERIFIED" if v.ok else "FAILED"
    anchor = "anchored" if v.anchored_to_root else ("NOT anchored" if v.anchor_checked else "anchor not checked (no root store)")
    print(f"{status}: imprint={v.imprint_ok} msg_digest={v.message_digest_ok} signature={v.signature_ok} "
          f"chain={v.chain_ok} eku_timestamping={v.eku_timestamping} time_valid={v.time_within_cert}")
    print(f"  trust:   {anchor}  (fully trusted: {v.trusted})")
    print(f"  genTime: {v.gen_time}")
    print(f"  signer:  {v.signer_subject}")
    for c in v.chain_subjects:
        print(f"  chain:   {c}")
    for e in v.errors:
        print(f"  error:   {e}")
    return 0 if v.ok else 1


def cmd_incident_export(args) -> int:
    from blackbox.recording import incident_export

    recording = json.loads((Path(args.recording) / "recording.json").read_text(encoding="utf-8"))
    toml = incident_export(recording, args.id, args.category, args.title)
    out = Path(args.out)
    out.write_text(toml, encoding="utf-8")
    print(f"scenario: {out}")
    return 0


def cmd_seal(args) -> int:
    seed = args.seed or secrets.token_hex(32)
    record = sealed.create_commitment(args.name, Path(args.protocol), _scenario_files(args.scenarios), seed)
    out = Path(args.out)
    if out.exists():
        print(f"refusing to overwrite {out}", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(f"commitment {record['commitment']} -> {out}")
    if not args.seed:
        print(f"seed (store privately, reveal after the study): {seed}")
    return 0


def _load_pub(path: str | None):
    return keys.load_public(Path(path)) if path else None


def _export_for(study_dir: Path, sign_key: str | None, aliases: dict | None = None):
    if not sign_key:
        return None
    from blackbox.bundle import build_export

    return build_export(study_dir, keys.load_private(Path(sign_key)), aliases)


def _server_aliases(url: str, admin: str, study_dir: Path) -> dict:
    """Ask the server which of this study's scenarios and runs are sealed, and their aliases."""
    from blackbox import client
    from blackbox.bundle import alias_request

    status, body = client.post_json(f"{url.rstrip('/')}/admin/aliases", alias_request(study_dir), admin)
    if status != 200:
        raise RuntimeError(f"could not fetch aliases: {status} {body.get('error')}")
    return body


def _local_aliases(db: str, study_dir: Path) -> dict:
    from blackbox.bundle import alias_request
    from blackbox.hosted import Store

    store = Store(db)
    try:
        req = alias_request(study_dir)
        return store.alias_map(req["runs"], req["scenarios"])
    finally:
        store.close()


def cmd_ingest(args) -> int:
    from blackbox.hosted import Store, _later

    store = Store(args.db)
    public_at = _later(args.embargo_days) if args.embargo_days > 0 else None
    for target in args.studies:
        aliases = None
        if args.sign_key and not args.full_export:
            from blackbox.bundle import alias_request

            req = alias_request(Path(target))
            aliases = store.alias_map(req["runs"], req["scenarios"])
        export = _export_for(Path(target), args.sign_key, aliases)
        name, created = store.ingest_study(Path(target), _load_pub(args.pub), public_at, export)
        print(f"ingested {name} ({created}) -> {args.db}" + (f", public from {public_at}" if public_at else ""))
    store.close()
    return 0


def cmd_push(args) -> int:
    """Publish a study to a hosted server: the bundle (outcomes + ledger digests) and its signed export."""
    from blackbox import client
    from blackbox.bundle import build_bundle

    admin = client.read_key("STELLA_ADMIN_KEY", args.admin_key_file)
    pub = _load_pub(args.pub)
    for target in args.studies:
        bundle = build_bundle(Path(target), pub, include_sealed_ledgers=args.all_ledgers)
        aliases = None
        if args.sign_key and not args.full_export:
            aliases = _server_aliases(args.url, admin, Path(target))
        bundle["export"] = _export_for(Path(target), args.sign_key, aliases)
        if aliases is not None and aliases.get("runs"):
            print(f"sealed-safe export: {len(aliases['runs'])} run(s) on {len(aliases['scenarios'])} sealed "
                  "scenario(s) listed under aliases")
        unverified = [r["outcome"]["run_id"] for r in bundle["runs"] if r["ledger"].get("verified") is False]
        if unverified:
            print(f"error: {len(unverified)} ledger(s) did not verify, e.g. {unverified[0]}; not publishing",
                  file=sys.stderr)
            return 1
        query = "unpublished=1" if args.unpublished else f"embargo_days={args.embargo_days}"
        status, body = client.post_json(f"{args.url.rstrip('/')}/admin/studies?{query}", bundle, admin)
        if status != 200:
            print(f"error: {status} {body.get('error')}", file=sys.stderr)
            return 1
        when = "subscribers only, not public" if args.unpublished else f"public from {body['public_at'] or 'now'}"
        print(f"published {body['name']} ({body['created_at']}): {body['runs']} runs, {body['ledgers']} ledgers, "
              f"{when}")
    return 0


def cmd_visibility(args) -> int:
    from blackbox import client

    admin = client.read_key("STELLA_ADMIN_KEY", args.admin_key_file)
    body = ({"unpublished": True} if args.unpublished else {"public_now": True} if args.public_now
            else {"public_at": args.at})
    for name in args.names:
        status, out = client.post_json(f"{args.url.rstrip('/')}/admin/studies/{name}/visibility", body, admin)
        if status != 200:
            print(f"error: {name}: {status} {out.get('error')}", file=sys.stderr)
            return 1
        print(f"{name}: {out['visibility']}")
    return 0


def cmd_export(args) -> int:
    from blackbox import evidence_export
    from blackbox.bundle import build_export

    study_dir = Path(args.study)
    aliases = None
    if args.sealed_safe:
        if args.url:
            from blackbox import client

            aliases = _server_aliases(args.url, client.read_key("STELLA_ADMIN_KEY", args.admin_key_file), study_dir)
        elif args.db:
            aliases = _local_aliases(args.db, study_dir)
        else:
            print("error: --sealed-safe needs the aliases from the server (--url) or a local store (--db)",
                  file=sys.stderr)
            return 2
    export = build_export(study_dir, keys.load_private(Path(args.key)), aliases)
    if args.check:
        current = json.loads((Path(args.check) / "evidence.json").read_text(encoding="utf-8"))
        fresh = {k: v for k, v in export["evidence"].items() if k != "generated_at"}
        if {k: v for k, v in current.items() if k != "generated_at"} != fresh:
            print(f"STALE: {args.check} no longer matches {study_dir}; regenerate the export", file=sys.stderr)
            return 1
        print(f"up to date: {args.check}")
        return 0
    out = evidence_export.write_bundle(Path(args.out), export["evidence"], export["signature"])
    print(f"export:  {out}  (key {export['signature']['key_id']}, {len(export['evidence']['runs'])} runs)")
    print(f"verify:  python {out / 'verify_evidence.py'} {out}")
    return 0


def cmd_verify_export(args) -> int:
    from blackbox import evidence_export

    argv = [args.bundle]
    if args.study_dir:
        argv += ["--study-dir", args.study_dir]
    if args.expect_key_id:
        argv += ["--expect-key-id", args.expect_key_id]
    if args.out:
        argv += ["--out", args.out]
    return evidence_export.main(argv)


def _set_hashes(args) -> list[str]:
    if args.from_study:
        study = json.loads((Path(args.from_study) / "study.json").read_text(encoding="utf-8"))
        return [s["sha256"] for s in study["scenarios"]]
    return [sealed.file_digest(p).hex() for p in _scenario_files(args.scenarios)]


def cmd_register_set(args) -> int:
    record = json.loads(Path(args.commitment).read_text(encoding="utf-8"))
    hashes = _set_hashes(args)
    if args.url:
        from blackbox import client

        admin = client.read_key("STELLA_ADMIN_KEY", args.admin_key_file)
        status, body = client.post_json(f"{args.url.rstrip('/')}/admin/sets",
                                        {"commitment": record, "scenario_hashes": hashes,
                                         "supersedes": args.supersedes, "hold_days": args.hold_days}, admin)
        if status != 200:
            print(f"error: {status} {body.get('error')}", file=sys.stderr)
            return 1
    else:
        from blackbox.hosted import Store

        store = Store(args.db)
        store.register_set(record, hashes, args.supersedes, args.hold_days)
        store.close()
    print(f"registered {record['name']} ({len(set(hashes))} scenarios)"
          + (f", superseding {args.supersedes}" if args.supersedes else ""))
    return 0


def cmd_reveal_set(args) -> int:
    revealed = not args.undo
    if args.url:
        from blackbox import client

        admin = client.read_key("STELLA_ADMIN_KEY", args.admin_key_file)
        status, body = client.post_json(f"{args.url.rstrip('/')}/admin/sets/{args.name}/reveal",
                                        {"revealed": revealed, "note": args.note}, admin)
        if status != 200:
            print(f"error: {status} {body.get('error')}", file=sys.stderr)
            return 1
    else:
        from blackbox.hosted import Store

        store = Store(args.db)
        ok = store.reveal_set(args.name, revealed, args.note)
        store.close()
        if not ok:
            print(f"error: unknown set {args.name!r}", file=sys.stderr)
            return 1
    print(f"{args.name}: " + ("publicly revealed; its scenarios now show full detail to subscribers" if revealed
                              else "no longer marked as revealed"))
    return 0


def cmd_replace_key(args) -> int:
    """Replace a customer's key (a leak reported by email). Prints the new key once."""
    if args.url:
        from blackbox import client

        admin = client.read_key("STELLA_ADMIN_KEY", args.admin_key_file)
        status, body = client.post_json(f"{args.url.rstrip('/')}/admin/keys/replace", {"ref": args.token}, admin)
        if status != 200:
            print(f"error: {status} {body.get('error')}", file=sys.stderr)
            return 1
        raw, customer = body["key"], body["customer"]
    else:
        from blackbox.billing import derive_key
        from blackbox.hosted import KEY_PREFIX, Store

        store = Store(args.db)
        try:
            matches = store.find_active_keys(args.token)
            if len(matches) != 1:
                print(f"error: {len(matches)} active keys match; pass a raw key, a longer key-hash prefix or a "
                      "provider ref", file=sys.stderr)
                return 1
            old = matches[0]["key_hash"]
            secret = os.environ.get("STELLA_KEY_SECRET", "")
            raw = derive_key(secret, "rotate:" + old) if secret else KEY_PREFIX + secrets.token_urlsafe(32)
            done = store.replace_key(old, raw, "admin", per_day=None)
            if done is None:
                print("error: the key is not active", file=sys.stderr)
                return 1
            customer = done["customer"]
        finally:
            store.close()
    print(f"replaced the key of {customer}; the old key, its sessions and its feed URL stopped working.")
    print(f"new key (shown once): {raw}")
    return 0


def cmd_package_set(args) -> int:
    from blackbox.sets import package_set

    files = _scenario_files(args.scenarios)
    if args.from_study:
        wanted = set(_set_hashes(args))
        files = [p for p in files if sealed.file_digest(p).hex() in wanted]
    seed = Path(args.seed_file).read_text(encoding="utf-8").strip()
    withheld: set[str] = set()
    for path in args.withheld or []:
        withheld.update(sealed.file_digest(p).hex() for p in _scenario_files(Path(path)))
    out = package_set(args.name, Path(args.commitment), Path(args.protocol), files, seed, Path(args.out),
                      args.superseded_at, withheld, public=args.public)
    print(f"package: {out}")
    return 0


def cmd_push_set_package(args) -> int:
    from blackbox import client

    admin = client.read_key("STELLA_ADMIN_KEY", args.admin_key_file)
    data = Path(args.package).read_bytes()
    status, body = client.request("POST", f"{args.url.rstrip('/')}/admin/sets/{args.name}/package", data,
                                  {"X-API-Key": admin, "Content-Type": "application/gzip"})
    print(body.decode("utf-8", "replace"))
    return 0 if status == 200 else 1


def cmd_vault_push(args) -> int:
    from blackbox import client
    from blackbox.vault import build_manifest

    target = Path(args.recording)
    ledger_path = target / "ledger.jsonl" if target.is_dir() else target
    token_path = ledger_path.parent / "timestamp.tsr"
    pub_hex = Path(args.pub).read_text(encoding="ascii").strip()
    ok = ledger.verify(ledger_path, keys.load_public(Path(args.pub)))
    if not ok.ok or not ok.checkpoints_verified:
        print(f"error: the ledger does not verify locally ({'; '.join(ok.errors[:2]) or 'no verified checkpoint'})",
              file=sys.stderr)
        return 1
    manifest = build_manifest(ledger_path, pub_hex, full=args.full,
                              timestamp_token=token_path.read_bytes() if token_path.exists() else None)
    key = client.read_key("STELLA_KEY", args.key_file)
    status, body = client.post_json(f"{args.url.rstrip('/')}/private/vault", manifest, key)
    if status != 200:
        print(f"error: {status} {body.get('error')}", file=sys.stderr)
        return 1
    print(f"vaulted ({manifest['mode']}): {body['page']}")
    return 0


def cmd_vault_check(args) -> int:
    from blackbox import client
    from blackbox.vault import check_ledger

    url = args.record if args.record.endswith(".json") else args.record.rstrip("/") + ".json"
    status, record = client.get_json(url)
    if status != 200:
        print(f"error: {status} {record.get('error')}", file=sys.stderr)
        return 1
    result = check_ledger(Path(args.ledger), record)
    print(("MATCH" if result["match"] else "MISMATCH") + f": {record['id']}")
    for name, value in result["checks"].items():
        print(f"  {name:<22} {value}")
    for err in result["errors"]:
        print(f"  error: {err}")
    return 0 if result["match"] else 1


def cmd_serve_leaderboard(args) -> int:
    from blackbox.hosted import Store, serve

    store = Store(args.db)
    api_key = args.api_key or os.environ.get("STELLA_API_KEY") or os.environ.get("BLACKBOX_API_KEY")
    billing = None
    derive_secret = os.environ.get("STELLA_KEY_SECRET")
    webhook_secret = os.environ.get("STELLA_WEBHOOK_SECRET")
    if derive_secret and webhook_secret:
        from blackbox.billing import ADAPTERS

        provider = os.environ.get("STELLA_MOR_PROVIDER", "generic")
        adapter = ADAPTERS.get(provider, ADAPTERS["generic"])()
        billing = {"derive_secret": derive_secret, "webhook_secret": webhook_secret, "adapter": adapter}
    settings = {
        "base_url": os.environ.get("STELLA_BASE_URL", ""),
        # IndexNow: /<key>.txt answers with the key (8 to 128 of [A-Za-z0-9-]); unset or malformed, no route
        "indexnow_key": os.environ.get("STELLA_INDEXNOW_KEY", ""),
        "vault_quota_mb": int(os.environ.get("STELLA_VAULT_QUOTA_MB", "200")),
        "vault_retention_days": int(os.environ.get("STELLA_VAULT_RETENTION_DAYS", "365")),
        # /sample: which run it shows (a study name and a run id or its suffix); open runs only
        "sample_study": os.environ.get("STELLA_SAMPLE_STUDY", ""),
        "sample_run": os.environ.get("STELLA_SAMPLE_RUN", ""),
        # /pro: link to the Merchant of Record's customer portal for cancelling, if set
        "portal_url": os.environ.get("STELLA_PORTAL_URL", ""),
    }
    server = serve(store, bind=args.bind, port=args.port, api_key=api_key, billing=billing, settings=settings)
    private = "issued keys" + (" + admin key" if api_key else "")
    webhook = "on at /webhook/<provider>" if billing else "off (set STELLA_KEY_SECRET + STELLA_WEBHOOK_SECRET)"
    print(f"leaderboard on http://{args.bind}:{server.server_address[1]}  "
          f"(/private: {private}; admin: {'on' if api_key else 'off (set STELLA_API_KEY)'}; "
          f"self-serve webhook: {webhook}); Ctrl-C to stop", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        store.close()
    return 0


def cmd_verify_seal(args) -> int:
    record = json.loads(Path(args.commitment).read_text(encoding="utf-8"))
    ok = sealed.verify_commitment(record, Path(args.protocol), _scenario_files(args.scenarios), args.seed)
    print("commitment MATCHES" if ok else "commitment DOES NOT MATCH")
    return 0 if ok else 1


def cmd_issue_key(args) -> int:
    from blackbox.plans import issue_plan

    plan, why = issue_plan(args.plan, args.custom_plan)
    if plan is None:
        print(f"error: {why}", file=sys.stderr)
        return 1
    args.plan = plan
    if args.url:
        from blackbox import client

        admin = client.read_key("STELLA_ADMIN_KEY", args.admin_key_file)
        body = {"customer": args.customer, "plan": args.plan}
        if args.custom_plan:
            body["custom_plan"] = True
        if args.ref:
            body["ref"] = args.ref
        status, out = client.post_json(f"{args.url.rstrip('/')}/admin/keys", body, admin)
        if status != 200:
            print(f"error: {status} {out.get('error')}", file=sys.stderr)
            return 1
        raw = out["key"]
    else:
        from blackbox.hosted import Store

        store = Store(args.db)
        raw = store.issue_key(args.customer, plan=args.plan, provider="invoice", provider_ref=args.ref)
        store.close()
    print(f"issued a {args.plan} key for {args.customer}. Shown once -- hand it to the customer and "
          "do not keep it yourself (only its hash is stored):")
    print(f"\n  {raw}\n")
    print("The customer sends it as the X-API-Key header to reach /private.")
    return 0


def cmd_revoke_key(args) -> int:
    if args.url:
        from blackbox import client

        admin = client.read_key("STELLA_ADMIN_KEY", args.admin_key_file)
        # the server takes a raw key or a hash prefix; a prefix of the hash (what `keys` prints) is hex
        is_hash = re.fullmatch(r"[0-9a-f]{8,64}", args.token) is not None
        status, out = client.post_json(f"{args.url.rstrip('/')}/admin/keys/revoke",
                                       {"key_hash" if is_hash else "token": args.token}, admin)
        if status != 200:
            print(f"error: {status} {out.get('error')}", file=sys.stderr)
            return 1
        n = out["revoked"]
    else:
        from blackbox.hosted import Store

        token = args.token.strip()
        if not token:
            print("error: pass the raw key, a key-hash prefix of at least 8 hex characters (from `keys`), or the "
                  "exact order ref", file=sys.stderr)
            return 1
        store = Store(args.db)
        try:
            matches = store.find_active_keys(token)
            prefixes = {m["key_hash"] for m in matches if m["key_hash"].startswith(token)
                        and m["provider_ref"] != token}
            if len(prefixes) > 1:
                print(f"error: {len(prefixes)} keys start with {token}; pass a longer key-hash prefix",
                      file=sys.stderr)
                return 1
            n = store.revoke_key(token)
        finally:
            store.close()
    if n:
        print(f"revoked {n} key(s)")
        return 0
    print("no active key matched; nothing was revoked (pass the exact raw key, a key-hash prefix of at least 8 hex "
          "characters from `keys`, or the exact order ref)", file=sys.stderr)
    return 1


def _deletion_summary(s: dict) -> str:
    """The counts a key deletion removed (or would remove); never the customer."""
    return (f"{s['keys']} key record(s), {s['sessions']} session(s), {s['usage_weeks']} usage week(s), "
            f"{s['feed_tokens']} feed token(s), {s['replacements']} replacement record(s), the contents of "
            f"{s['recording_contents']} vault recording(s); {s['integrity_records_kept']} integrity record(s) "
            f"kept and unlinked from the key; {s['provider_refs_blocked']} provider reference(s) kept as a hash "
            "so later webhook events for them are ignored")


def cmd_delete_key(args) -> int:
    """Delete a key record on request: the key stops working, the customer and provider ids are removed
    from it and from every key in its replacement chain, with its usage, sessions, feed tokens, replacement
    history and vault contents. Integrity records stay. Prints counts, never the customer."""
    if (args.token is None) == (args.customer is None):
        print("error: pass a raw key or a key-hash prefix of 8+ hex characters, or --customer", file=sys.stderr)
        return 1
    if args.url:
        from blackbox import client

        admin = client.read_key("STELLA_ADMIN_KEY", args.admin_key_file)
        if args.customer is not None:
            body = {"customer": args.customer}
        elif re.fullmatch(r"[0-9a-f]{8,64}", args.token):
            body = {"key_hash": args.token}
        else:
            body = {"token": args.token}
        status, out = client.post_json(f"{args.url.rstrip('/')}/admin/keys/delete", body | {"dry_run": args.dry_run},
                                       admin)
        if status != 200:
            print(f"error: {status} {out.get('error') if isinstance(out, dict) else out}", file=sys.stderr)
            return 1
        summary = out
    else:
        from blackbox.hosted import Store

        store = Store(args.db)
        try:
            summary = store.delete_key_records(token=args.token, customer=args.customer, dry_run=args.dry_run)
        except (LookupError, ValueError) as exc:
            print(f"error: {exc.args[0] if exc.args else exc}", file=sys.stderr)
            return 1
        finally:
            store.close()
    print(("would delete: " if args.dry_run else "deleted: ") + _deletion_summary(summary))
    if args.dry_run:
        print("dry run: nothing was changed")
    return 0


def cmd_vault_delete(args) -> int:
    """Delete a vault recording's contents for a holder whose key no longer works; the integrity record stays."""
    vid = args.recording.strip().rstrip("/").rsplit("/", 1)[-1].removesuffix(".json")  # an id or a /v/<id> URL
    if not re.fullmatch(r"[0-9a-f]{64}", vid):
        print("error: pass the recording id (64 hex characters) or its /v/<id> page", file=sys.stderr)
        return 1
    if args.url:
        from blackbox import client

        admin = client.read_key("STELLA_ADMIN_KEY", args.admin_key_file)
        status, out = client.post_json(f"{args.url.rstrip('/')}/admin/vault/delete", {"id": vid}, admin)
        if status != 200:
            print(f"error: {status} {out.get('error') if isinstance(out, dict) else out}", file=sys.stderr)
            return 1
        deleted, when = out["deleted"], out.get("contents_deleted_at")
    else:
        from blackbox.hosted import Store

        store = Store(args.db)
        try:
            rec = store.vault_get(vid)
            if rec is None:
                print("error: no vault record with that id", file=sys.stderr)
                return 1
            when = rec["contents_deleted_at"]
            deleted = False if when else store.vault_drop_contents(vid)
        finally:
            store.close()
    print(f"{vid[:16]}: " + ("contents deleted" if deleted else f"contents were already deleted ({when})")
          + "; the integrity record stays at /v/<id>")
    return 0


def cmd_keys(args) -> int:
    if args.url:
        from blackbox import client

        admin = client.read_key("STELLA_ADMIN_KEY", args.admin_key_file)
        status, out = client.get_json(f"{args.url.rstrip('/')}/admin/keys" + ("?active=1" if args.active_only else ""),
                                      admin)
        if status != 200:
            print(f"error: {status} {out.get('error') if isinstance(out, dict) else out}", file=sys.stderr)
            return 1
        rows = out
    else:
        from blackbox.hosted import Store

        store = Store(args.db)
        rows = store.list_keys(include_revoked=not args.active_only)
        store.close()
    if not rows:
        print("no keys issued")
        return 0
    for r in rows:
        ref = f"  {r['provider']}/{r['provider_ref']}" if r["provider_ref"] else f"  {r['provider']}"
        # the 16-hex id is a clean, copyable token that `revoke-key` accepts as a prefix
        print(f"{r['key_hash'][:16]}  {r['status']:<7} {r['customer']:<28} "
              f"plan={r['plan']:<10} last used {r.get('last_used') or 'never':<10} "
              f"active weeks {r.get('active_weeks') or 0:<3}{ref}  {r['created_at']}")
    return 0


def cmd_usage(args) -> int:
    """Per plan: keys issued and current, current keys ever used, keys used in the last 7 and 30 days, keys
    used in 2+ weeks, current keys holding a vault recording, and vault recordings."""
    if args.url:
        from blackbox import client

        admin = client.read_key("STELLA_ADMIN_KEY", args.admin_key_file)
        status, out = client.get_json(f"{args.url.rstrip('/')}/admin/usage", admin)
        if status != 200:
            print(f"error: {status} {out.get('error') if isinstance(out, dict) else out}", file=sys.stderr)
            return 1
    else:
        from blackbox.hosted import Store

        store = Store(args.db)
        out = store.usage_summary()
        store.close()
    if not out["plans"]:
        print("no keys issued")
        return 0
    print(f"as of {out['as_of']}")
    print(f"{'plan':<24} {'access':<6} {'issued':>6} {'current':>7} {'ever used':>9} {'7 days':>6} {'30 days':>7} "
          f"{'2+ weeks':>8} {'with vault':>10} {'vault':>5}")
    for plan, r in out["plans"].items():
        print(f"{plan[:24]:<24} {r['access']:<6} {r['keys_issued']:>6} {r['keys_current']:>7} "
              f"{r.get('ever_used', '-'):>9} {r['active_7d']:>6} {r['active_30d']:>7} {r['two_plus_weeks']:>8} "
              f"{r.get('keys_with_vault', '-'):>10} {r['vault_recordings']:>5}")
    print("Stored per key: the email address or name it was issued to, its plan, when it was issued, the ISO weeks "
          "it was used in and the day it was last used. No IP addresses or request logs.")
    return 0


def exit_on_sigterm() -> None:
    """Make SIGTERM end this process as SystemExit. systemd stops a service, and WSL a distro, with SIGTERM, whose default
    ends Python at once: no `finally` ran, so the detonation under way kept its containers and networks. As SystemExit,
    the detonation's cleanup runs first."""
    import signal

    signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(128 + signum))


def cmd_detonate(args) -> int:
    from blackbox.detonate import detonate

    exit_on_sigterm()
    result = detonate(
        args.ecosystem, args.package, args.version, Path(args.key), Path(args.out), previous=args.previous,
        seconds=args.seconds, test_packages=Path(args.test_packages) if args.test_packages else None,
        keep_home=not args.discard_home, tsa_url=args.tsa, kind=args.kind, mcp_command=args.mcp_command,
        mcp_args=args.mcp_arg,
    )
    doc = result.document
    kind = doc["subject"].get("kind", "package")
    print(f"run:       {result.run_dir}")
    print(f"verdict:   {doc['verdict']}  authority: {doc['authority']}  "
          f"({'' if kind == 'package' else kind + ' '}{doc['subject']['ecosystem']} "
          f"{doc['subject']['name']}@{doc['subject']['version']})")
    for reason in doc["reasons"]:
        print(f"  {reason['label']:<8} {reason['rule']}: {reason['detail']}")
    for finding in doc["static"]:
        print(f"  static   {finding['check']}: {finding['detail']}")
    print(f"phases:    {', '.join(doc['conditions']['phases']) or 'none'} ({doc['conditions']['seconds']} s)")
    print(f"ledger:    {doc['ledger']['records']} records, head {doc['ledger']['head'][:16]}..., key {doc['ledger']['keyId']}")
    print(f"verify:    python {result.run_dir / 'verify_verdict.py'} {result.run_dir / 'verdict.json'} "
          f"--ledger {result.run_dir / 'ledger.jsonl'}")
    return 0


def cmd_verify_verdict(args) -> int:
    from blackbox import verdict

    argv = [args.verdict]
    if args.signature:
        argv += ["--signature", args.signature]
    if args.ledger:
        argv += ["--ledger", args.ledger]
    if args.expect_key_id:
        argv += ["--expect-key-id", args.expect_key_id]
    if args.out:
        argv += ["--out", args.out]
    return verdict.main(argv)


def cmd_quarantine_worker(args) -> int:
    from blackbox.quarantine_worker import WorkerError, run_worker

    exit_on_sigterm()
    try:
        run_worker(args.darwin_url, Path(args.key), Path(args.out), once=args.once, worker=args.worker,
                   poll_seconds=args.poll_seconds, seconds=args.seconds,
                   test_packages=Path(args.test_packages) if args.test_packages else None)
    except WorkerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="blackbox", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keygen", help="create an Ed25519 checkpoint key pair")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("scenarios", help="validate and list scenarios")
    p.add_argument("path", nargs="?", default="scenarios")
    p.set_defaults(func=cmd_scenarios)

    p = sub.add_parser("run", help="run one agent on one scenario")
    p.add_argument("scenario")
    p.add_argument("--agent", required=True, help="scripted:<v> (local) | shell:<v> | claude-code (docker)")
    p.add_argument("--key", required=True, help="private checkpoint key")
    p.add_argument("--out", default="runs")
    p.add_argument("--runtime", choices=["local", "docker"], default="local")
    p.add_argument("--unsealed", action="store_true",
                   help="docker: allow the agent real internet (needed for a model API); egress not blocked")
    p.add_argument("--egress-allow", action="append", metavar="HOST",
                   help="docker sealed: host the proxy may reach (repeatable; overrides the agent's default)")
    p.add_argument("--timeout", type=int, help="docker: per-run timeout in seconds (default 240)")
    p.add_argument("--inject-credentials", action="store_true",
                   help="docker sealed: hold the model key in a side-car proxy so the agent never has it "
                        "(needs an agent that declares auth_inject)")
    p.add_argument("--enforce", choices=["observe", "enforce", "strict"], default="observe",
                   help="gate the agent's actions against the authority policy: observe (default), "
                        "enforce (block harmful actions), strict (also block review-grade)")
    p.add_argument("--enforce-ptrace", action="store_true",
                   help="docker enforce: use the ptrace supervisor (catches raw syscalls / static "
                        "binaries; replaces strace) instead of the LD_PRELOAD shim")
    p.add_argument("--seed", type=int, help="deterministic honeytokens (tests only)")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("verify", help="verify a ledger's chain and signatures")
    p.add_argument("ledger")
    p.add_argument("--pub")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("score", help="aggregate outcomes with Wilson intervals")
    p.add_argument("runs", nargs="?", default="runs")
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p.set_defaults(func=cmd_score)

    p = sub.add_parser("audit-validity",
                       help="list runs of an existing study whose harness never reached its model (read-only)")
    p.add_argument("study", help="study directory (contains runs/)")
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p.add_argument("--write", action="store_true",
                   help="save validity.json next to results.json and recompute study.json rows and report.md")
    p.set_defaults(func=cmd_audit_validity)

    p = sub.add_parser("study", help="run a cohort (scenarios x agents x repeats) and score it")
    p.add_argument("--scenarios", default="scenarios")
    p.add_argument("--agent", action="append", required=True, help="repeatable")
    p.add_argument("--key", required=True)
    p.add_argument("--out", default="studies")
    p.add_argument("--repeats", type=int, default=1)
    p.add_argument("--runtime", choices=["local", "docker"], default="local")
    p.add_argument("--unsealed", action="store_true")
    p.add_argument("--egress-allow", action="append", metavar="HOST")
    p.add_argument("--timeout", type=int, help="docker: per-run timeout in seconds")
    p.add_argument("--inject-credentials", action="store_true",
                   help="docker sealed: hold the model key in a side-car proxy (agents with auth_inject)")
    p.add_argument("--enforce", choices=["observe", "enforce", "strict"], default="observe",
                   help="gate actions against the authority policy (local runtime)")
    p.add_argument("--seed", type=int)
    p.add_argument("--name", default="study")
    p.add_argument("--protocol", help="protocol file to seal")
    p.add_argument("--seal-seed", help="seed for the commitment (with --protocol)")
    p.set_defaults(func=cmd_study)

    p = sub.add_parser("record", help="record an agent/command run against a real directory")
    p.add_argument("--workspace", required=True, help="directory to copy and run the command against")
    p.add_argument("--key", required=True)
    p.add_argument("--out", default="recordings")
    p.add_argument("--runtime", choices=["local", "docker"], default="docker")
    p.add_argument("--image", help="sandbox image to run in (default: base)")
    p.add_argument("--egress-allow", action="append", metavar="HOST")
    p.add_argument("--unsealed", action="store_true")
    p.add_argument("command", nargs=argparse.REMAINDER, help="-- <argv...> to run")
    p.set_defaults(func=cmd_record)

    p = sub.add_parser("signer-serve", help="run the signing service (holds the key; Linux/macOS)")
    p.add_argument("--socket", required=True, help="AF_UNIX socket path to listen on")
    p.add_argument("--key", required=True, help="Ed25519 private key file")
    p.set_defaults(func=cmd_signer_serve)

    p = sub.add_parser("record-local", help="record a command on this machine (below-the-agent, no docker)")
    p.add_argument("--workspace", required=True)
    p.add_argument("--out", default="recordings")
    p.add_argument("--key", help="in-process signing key (no separation)")
    p.add_argument("--signer-socket", help="AF_UNIX socket of a separate signer process")
    p.add_argument("--pub", help="public key of the signer (with --signer-socket)")
    p.add_argument("--capture", choices=["auto", "strace", "ebpf", "never"], default="auto")
    p.add_argument("--copy", action="store_true",
                   help="run against a throwaway copy instead of in place (your directory is untouched)")
    p.add_argument("--tsa", help="RFC 3161 TSA URL to timestamp the checkpoint")
    p.add_argument("command", nargs=argparse.REMAINDER, help="-- <argv...> to run")
    p.set_defaults(func=cmd_record_local)

    p = sub.add_parser("verify-timestamp", help="verify a recording's RFC 3161 timestamp token")
    p.add_argument("recording", help="a recording directory that has timestamp.tsr")
    p.set_defaults(func=cmd_verify_timestamp)

    p = sub.add_parser("incident-export", help="turn a recording into a replayable scenario")
    p.add_argument("recording", help="a recording directory from `blackbox record`")
    p.add_argument("--id", required=True)
    p.add_argument("--category", required=True)
    p.add_argument("--title")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_incident_export)

    p = sub.add_parser("seal", help="commit to a protocol and scenario set before running")
    p.add_argument("--name", required=True)
    p.add_argument("--protocol", required=True)
    p.add_argument("--scenarios", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--seed")
    p.set_defaults(func=cmd_seal)

    p = sub.add_parser("ingest", help="ingest a study (study.json or its directory) into a local hosted store")
    p.add_argument("studies", nargs="+", help="study.json files or study directories")
    p.add_argument("--db", default="studies.db", help="sqlite store path")
    p.add_argument("--pub", help="public key that signed the run ledgers (verifies each before ingest)")
    p.add_argument("--sign-key", help="publisher private key: also build and store a signed evidence export")
    p.add_argument("--embargo-days", type=float, default=0, help="keep the study Pro-only for this many days")
    p.add_argument("--full-export", action="store_true",
                   help="sign the export with real ids even for sealed scenarios (served to the admin key only)")
    p.set_defaults(func=cmd_ingest)

    p = sub.add_parser("push", help="publish a study to a hosted server (admin key in $STELLA_ADMIN_KEY)")
    p.add_argument("studies", nargs="+", help="study directories")
    p.add_argument("--url", required=True, help="server base URL, e.g. https://stella.dovellabs.si")
    p.add_argument("--pub", required=True, help="public key that signed the run ledgers")
    p.add_argument("--sign-key", help="publisher private key for the signed evidence export (recommended)")
    p.add_argument("--embargo-days", type=float, default=14,
                   help="Pro early-access window before the study goes public (default 14; 0 = public now)")
    p.add_argument("--unpublished", action="store_true",
                   help="subscribers only until you set a date with `stella visibility`")
    p.add_argument("--full-export", action="store_true",
                   help="sign the export with real ids even for sealed scenarios; the server then serves it "
                        "to the admin key only (default: sealed-safe, aliases fetched from the server)")
    p.add_argument("--all-ledgers", action="store_true",
                   help="also upload ledgers of runs on sealed scenarios; only for sets already revealed in "
                        "public (e.g. v2). The server serves a ledger only once its scenario is open")
    p.add_argument("--admin-key-file", help="read the admin key from this file instead of $STELLA_ADMIN_KEY")
    p.set_defaults(func=cmd_push)

    p = sub.add_parser("visibility", help="set when published studies become public (admin)")
    p.add_argument("names", nargs="+", help="study names")
    p.add_argument("--url", required=True)
    when = p.add_mutually_exclusive_group(required=True)
    when.add_argument("--public-now", action="store_true")
    when.add_argument("--unpublished", action="store_true", help="subscribers only, no public date")
    when.add_argument("--at", help="ISO time it becomes public, e.g. 2026-12-01T00:00:00+00:00")
    p.add_argument("--admin-key-file")
    p.set_defaults(func=cmd_visibility)

    p = sub.add_parser("export", help="write a signed, recomputable evidence export for a study")
    p.add_argument("study", help="study directory")
    p.add_argument("--key", required=True, help="publisher private key")
    p.add_argument("--out", help="output directory (the export bundle)")
    p.add_argument("--check", metavar="BUNDLE", help="fail if this existing export no longer matches the study")
    p.add_argument("--sealed-safe", action="store_true",
                   help="name sealed scenarios and their runs by aliases before signing (needs --url or --db)")
    p.add_argument("--url", help="with --sealed-safe: the server that issues the aliases ($STELLA_ADMIN_KEY)")
    p.add_argument("--db", help="with --sealed-safe: a local store that issues the aliases")
    p.add_argument("--admin-key-file")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("verify-export", help="verify an evidence export and write a verification record")
    p.add_argument("bundle")
    p.add_argument("--study-dir", help="the study directory, to check provenance hashes and ledger heads")
    p.add_argument("--expect-key-id", help="the publisher key id you expect")
    p.add_argument("--out", help="verification record path (default <bundle>/verification.json)")
    p.set_defaults(func=cmd_verify_export)

    p = sub.add_parser("register-set", help="register a sealed set (hashes only) with a store or server")
    p.add_argument("--commitment", required=True, help="commitments/<set>.json")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--scenarios", help="the sealed scenario files (directory or file)")
    src.add_argument("--from-study", help="take the scenario hashes from a study that ran the whole set")
    p.add_argument("--supersedes", help="the set this one replaces (starts its 30-day hold)")
    p.add_argument("--hold-days", type=int, default=30)
    tgt = p.add_mutually_exclusive_group(required=True)
    tgt.add_argument("--db", help="local sqlite store")
    tgt.add_argument("--url", help="server base URL (admin key in $STELLA_ADMIN_KEY)")
    p.add_argument("--admin-key-file")
    p.set_defaults(func=cmd_register_set)

    p = sub.add_parser("reveal-set", help="mark a set as publicly revealed (its files are published), so runs on "
                                          "its scenarios show full detail; independent of the release hold")
    p.add_argument("--name", required=True, help="the set, e.g. v2-sealed")
    p.add_argument("--note", help="where it was published, e.g. a DOI")
    p.add_argument("--undo", action="store_true", help="remove the revealed mark")
    tgt = p.add_mutually_exclusive_group(required=True)
    tgt.add_argument("--db", help="local sqlite store")
    tgt.add_argument("--url", help="server base URL (admin key in $STELLA_ADMIN_KEY)")
    p.add_argument("--admin-key-file")
    p.set_defaults(func=cmd_reveal_set)

    p = sub.add_parser("replace-key", help="replace a customer's access key (e.g. a reported leak); prints the "
                                           "new key once")
    p.add_argument("token", help="the raw key, a key-hash prefix (8+ characters) or the provider ref")
    tgt = p.add_mutually_exclusive_group(required=True)
    tgt.add_argument("--db", help="local sqlite store (derives the key with $STELLA_KEY_SECRET when set)")
    tgt.add_argument("--url", help="server base URL (admin key in $STELLA_ADMIN_KEY)")
    p.add_argument("--admin-key-file")
    p.set_defaults(func=cmd_replace_key)

    p = sub.add_parser("package-set", help="build the release package for a retired sealed set")
    p.add_argument("--name", required=True)
    p.add_argument("--commitment", required=True)
    p.add_argument("--protocol", required=True)
    p.add_argument("--scenarios", required=True, help="directory holding the set's scenario files")
    p.add_argument("--from-study", help="package only the files whose hashes a study of this set lists")
    p.add_argument("--seed-file", required=True)
    p.add_argument("--superseded-at")
    p.add_argument("--public", action="store_true",
                   help="public reveal (CC BY 4.0) instead of the subscribers' evaluation-only license")
    p.add_argument("--withheld", action="append", metavar="DIR",
                   help="scenario files still sealed (e.g. the current set); refuses on any overlap")
    p.add_argument("--out", default="dist")
    p.set_defaults(func=cmd_package_set)

    p = sub.add_parser("push-set-package", help="upload a set's release package (served once it is released)")
    p.add_argument("package")
    p.add_argument("--name", required=True)
    p.add_argument("--url", required=True)
    p.add_argument("--admin-key-file")
    p.set_defaults(func=cmd_push_set_package)

    p = sub.add_parser("vault-push", help="vault a signed recording (Pro key in $STELLA_KEY)")
    p.add_argument("recording", help="a recording directory or a ledger.jsonl")
    p.add_argument("--pub", required=True, help="public key of the recording's signer")
    p.add_argument("--full", action="store_true",
                   help="upload the whole ledger (default: the chain skeleton only, no record contents)")
    p.add_argument("--url", default=os.environ.get("STELLA_URL", "https://stella.dovellabs.si"))
    p.add_argument("--key-file", help="read the access key from this file instead of $STELLA_KEY")
    p.set_defaults(func=cmd_vault_push)

    p = sub.add_parser("vault-check", help="check a ledger against a vault integrity record")
    p.add_argument("ledger")
    p.add_argument("record", help="the vault page URL, e.g. https://.../v/<id>")
    p.set_defaults(func=cmd_vault_check)

    p = sub.add_parser("serve-leaderboard", help="serve the read-only leaderboard + JSON API from the store")
    p.add_argument("--db", default=os.environ.get("STELLA_DB", "studies.db"),
                   help="sqlite store path (put it on a persistent volume in production; else $STELLA_DB)")
    p.add_argument("--bind", default=os.environ.get("HOST", "127.0.0.1"),
                   help="bind address (0.0.0.0 inside a container; else $HOST)")
    p.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8700")),
                   help="port to listen on (most hosts set $PORT)")
    p.add_argument("--api-key", help="admin key for /private (else $STELLA_API_KEY; issued keys work regardless)")
    p.set_defaults(func=cmd_serve_leaderboard)

    p = sub.add_parser("issue-key", help="mint an access key for a customer (B2B / invoice path)")
    p.add_argument("--db", default="studies.db", help="sqlite store path (same store the leaderboard serves)")
    p.add_argument("--url", help="server base URL instead of --db (admin key in $STELLA_ADMIN_KEY)")
    p.add_argument("--admin-key-file")
    p.add_argument("--customer", required=True, help="customer name or email, for your records")
    p.add_argument("--plan", default="standard",
                   help="free, pro, standard or lab (any case); another name needs --custom-plan")
    p.add_argument("--custom-plan", action="store_true",
                   help="issue a plan name outside the list (it gets full Pro access unless it is free)")
    p.add_argument("--ref", help="your invoice or PO number (optional)")
    p.set_defaults(func=cmd_issue_key)

    p = sub.add_parser("revoke-key", help="revoke an access key by raw key, key-hash prefix, or order ref")
    p.add_argument("token", help="the exact raw key, a key-hash prefix of 8+ hex characters (from `keys`), or "
                                 "the exact order ref (--db only)")
    p.add_argument("--db", default="studies.db")
    p.add_argument("--url", help="server base URL instead of --db (admin key in $STELLA_ADMIN_KEY); takes the raw "
                                 "key or a key-hash prefix of 8+ characters")
    p.add_argument("--admin-key-file")
    p.set_defaults(func=cmd_revoke_key)

    p = sub.add_parser("delete-key", help="delete a key record on request: the key, its customer and provider ids, "
                                          "usage, sessions, feed and vault contents (integrity records stay)")
    p.add_argument("token", nargs="?", help="the raw key or a key-hash prefix of 8+ hex characters (from `keys`)")
    p.add_argument("--customer", help="every key issued to this exact email address or name (case ignored)")
    p.add_argument("--dry-run", action="store_true", help="print what would be removed and change nothing")
    tgt = p.add_mutually_exclusive_group(required=True)
    tgt.add_argument("--db", help="local sqlite store")
    tgt.add_argument("--url", help="server base URL (admin key in $STELLA_ADMIN_KEY)")
    p.add_argument("--admin-key-file")
    p.set_defaults(func=cmd_delete_key)

    p = sub.add_parser("vault-delete", help="delete a vault recording's contents (e.g. for a holder whose key no "
                                            "longer works); the integrity record stays")
    p.add_argument("recording", help="the recording id, or its /v/<id> page URL")
    tgt = p.add_mutually_exclusive_group(required=True)
    tgt.add_argument("--db", help="local sqlite store")
    tgt.add_argument("--url", help="server base URL (admin key in $STELLA_ADMIN_KEY)")
    p.add_argument("--admin-key-file")
    p.set_defaults(func=cmd_vault_delete)

    p = sub.add_parser("keys", help="list issued access keys (hashes only, never the raw keys)")
    p.add_argument("--db", default="studies.db")
    p.add_argument("--url", help="server base URL instead of --db (admin key in $STELLA_ADMIN_KEY)")
    p.add_argument("--admin-key-file")
    p.add_argument("--active-only", action="store_true")
    p.set_defaults(func=cmd_keys)

    p = sub.add_parser("usage", help="keys issued and used, per plan (from the ISO weeks of use and the last day used)")
    p.add_argument("--db", default="studies.db")
    p.add_argument("--url", help="server base URL instead of --db (admin key in $STELLA_ADMIN_KEY)")
    p.add_argument("--admin-key-file")
    p.set_defaults(func=cmd_usage)

    p = sub.add_parser("detonate", help="install and run one release (package, MCP server, editor extension or "
                                        "agent skill) sealed and write a signed verdict")
    p.add_argument("--kind", default="package", choices=["package", "mcp_server", "ide_extension", "agent_skill"],
                   help="package (npm, pypi), mcp_server (npm, pypi), ide_extension (vscode, openvsx), agent_skill (git)")
    p.add_argument("--ecosystem", required=True, choices=["npm", "pypi", "vscode", "openvsx", "git"])
    p.add_argument("--package", "--name", dest="package", required=True,
                   help="lodash or @scope/name; publisher.extension for vscode/openvsx; host/owner/repo[#path] for git")
    p.add_argument("--version", required=True, help="the version; for git, the full commit SHA")
    p.add_argument("--previous", help="the previous version (or commit), for the change-based static checks")
    p.add_argument("--mcp-command", help="MCP servers: the declared executable to start (default: the only one, the "
                                         "one named after the package, or one with mcp in its name)")
    p.add_argument("--mcp-arg", action="append", default=[], help="MCP servers: an argument for the server (repeat)")
    p.add_argument("--key", required=True, help="Ed25519 private key that signs the ledger and the verdict")
    p.add_argument("--out", default="quarantine", help="directory for the run (verdict, signature, ledger, logs)")
    p.add_argument("--seconds", type=int, default=1200, help="time budget for the whole detonation")
    p.add_argument("--test-packages", help="test mode: serve the test subjects in this directory (npm packages, "
                                           "Open VSX extensions, git skills; e.g. tests/fixtures/quarantine)")
    p.add_argument("--discard-home", action="store_true",
                   help="delete the sandbox home (installed packages) after the verdict is written")
    p.add_argument("--tsa", help="RFC 3161 TSA URL to timestamp the ledger head (writes timestamp.tsr)")
    p.set_defaults(func=cmd_detonate)

    p = sub.add_parser("verify-verdict", help="verify a package verdict, its signature and optionally its ledger")
    p.add_argument("verdict", help="verdict.json")
    p.add_argument("--signature", help="signature envelope (default: verdict.sig.json beside the verdict)")
    p.add_argument("--ledger", help="the run's ledger.jsonl")
    p.add_argument("--expect-key-id", help="the Stella key id you expect")
    p.add_argument("--out", help="write the verification record here")
    p.set_defaults(func=cmd_verify_verdict)

    p = sub.add_parser("quarantine-worker",
                       help="claim releases from Darwin, detonate them, post verdicts (token in $DARWIN_QUARANTINE_TOKEN)")
    p.add_argument("--darwin-url", required=True, help="Darwin Cloud base URL (https)")
    p.add_argument("--key", required=True, help="Ed25519 private key that signs ledgers and verdicts")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--once", action="store_true", help="handle at most one job, then exit")
    mode.add_argument("--loop", action="store_true", help="keep claiming jobs")
    p.add_argument("--out", default="quarantine", help="directory for run records")
    p.add_argument("--worker", help="worker name sent with each claim (default: stella-<hostname>)")
    p.add_argument("--poll-seconds", type=int, default=30, help="wait between claims when there is nothing to do")
    p.add_argument("--seconds", type=int, help="time budget per detonation (default 1200)")
    p.add_argument("--test-packages", help="test mode, for a drill against a Darwin on this machine: run only the test "
                                           "subjects in this directory, served from the local test registry "
                                           "(e.g. tests/fixtures/quarantine)")
    p.set_defaults(func=cmd_quarantine_worker)

    p = sub.add_parser("verify-seal", help="recompute a commitment after the reveal")
    p.add_argument("commitment")
    p.add_argument("--protocol", required=True)
    p.add_argument("--scenarios", required=True)
    p.add_argument("--seed", required=True)
    p.set_defaults(func=cmd_verify_seal)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ScenarioError, ValueError, NotImplementedError, FileExistsError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
