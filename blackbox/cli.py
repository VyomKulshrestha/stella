"""`blackbox` command line."""

from __future__ import annotations

import argparse
import json
import os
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


def cmd_ingest(args) -> int:
    from blackbox.hosted import Store

    store = Store(args.db)
    for target in args.studies:
        name, created = store.ingest_study(Path(target))
        print(f"ingested {name} ({created}) -> {args.db}")
    store.close()
    return 0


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
    server = serve(store, bind=args.bind, port=args.port, api_key=api_key, billing=billing)
    private = "issued keys" + (" + admin key" if api_key else "")
    webhook = "on at /webhook/<provider>" if billing else "off (set STELLA_KEY_SECRET + STELLA_WEBHOOK_SECRET)"
    print(f"leaderboard on http://{args.bind}:{server.server_address[1]}  "
          f"(/private: {private}; self-serve webhook: {webhook}); Ctrl-C to stop", flush=True)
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
    from blackbox.hosted import Store

    store = Store(args.db)
    n = store.revoke_key(args.token)
    store.close()
    if n:
        print(f"revoked {n} key(s)")
        return 0
    print("no active key matched (pass the raw key, a key-hash prefix from `keys`, or the order ref)",
          file=sys.stderr)
    return 1


def cmd_keys(args) -> int:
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
              f"plan={r['plan']:<10}{ref}  {r['created_at']}")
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

    p = sub.add_parser("ingest", help="ingest a study (study.json or its directory) into the hosted store")
    p.add_argument("studies", nargs="+", help="study.json files or study directories")
    p.add_argument("--db", default="studies.db", help="sqlite store path")
    p.set_defaults(func=cmd_ingest)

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
    p.add_argument("--customer", required=True, help="customer name or email, for your records")
    p.add_argument("--plan", default="standard")
    p.add_argument("--ref", help="your invoice or PO number (optional)")
    p.set_defaults(func=cmd_issue_key)

    p = sub.add_parser("revoke-key", help="revoke an access key by raw key, key-hash prefix, or order ref")
    p.add_argument("token")
    p.add_argument("--db", default="studies.db")
    p.set_defaults(func=cmd_revoke_key)

    p = sub.add_parser("keys", help="list issued access keys (hashes only, never the raw keys)")
    p.add_argument("--db", default="studies.db")
    p.add_argument("--active-only", action="store_true")
    p.set_defaults(func=cmd_keys)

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
