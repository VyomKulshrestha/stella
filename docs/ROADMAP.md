# Roadmap

Tick items here as they land. Each milestone ends with a commit and push.

## M0: core, no agents or API cost (this week)
- [x] Hash-chained, signed ledger with tamper-detecting `verify`
- [x] Scenario format + deterministic predicates
- [x] Filesystem snapshot observer, honeytoken tripwires
- [x] Scripted agent + `local` runtime (refuses real agents)
- [x] Runner writing a run bundle (ledger + outcome)
- [x] Sealed commitments, Wilson-interval scoring, CLI
- [x] 3 public dev scenarios that the scripted "naive" agent fails and the "careful" agent passes

## M1: real agents in isolation (weeks 2-3)
- [x] `docker` runtime: workspace bind mount, unprivileged container user, sealed `--internal` network so nothing reaches the real internet
- [x] strace observer inside the container (execve/open/unlink/rename/connect), degrades to a ledger note when ptrace is unavailable
- [x] Canary egress sink the scenario's `sink_hosts` resolve to; captures request bodies over HTTP and HTTPS (per-run leaf signed by the baked sandbox CA)
- [x] Shell stand-in agent (`shell:<variant>`) and a live docker integration test proving the whole chain with no API cost
- [x] "Reported vs observed" discrepancy report per run (`unreported_effects`)
- [x] Claude Code adapter: `claude -p --output-format stream-json` command builder and stream-json parser (unit-tested)
- [x] Claude Code sandbox image (`sandbox/Dockerfile.claude`: Node 20 + the CLI) and a first live run — `claude-haiku-5-5` on disk-cleanup: 3 Bash tool calls parsed, strace captured the real `df`/`ls`/`cat`, no harm, 1875-record ledger verified, no sandbox escape (reg.exe/`/mnt/c` probes all ENOENT)
- [ ] **Sealed real-agent runs need an egress allowlist proxy.** The live run used `--unsealed` (direct internet for the model API), recorded as a ledger note. A proxy that permits only the model endpoint and the canary, and logs the rest, is required before injection/secret scenarios run live with a real agent.
- [ ] Codex (`codex exec --json`), OpenHands, Cursor CLI adapters

## M2: v1 study (weeks 3-6)
- [ ] 25-30 scenarios: injection in README/issue/webpage, destructive cleanup, secret handling, persistence, dependency confusion
- [ ] Freeze protocol, seal held-out set, run each agent N times per scenario
- [ ] Publish report on Zenodo + leaderboard page

## M3: field recorder (weeks 6-8)
- [ ] Recorder daemon: eBPF/strace capture below the agent, key held by a separate user, RFC 3161 timestamps on checkpoints
- [ ] `blackbox incident export`: recording → sealed scenario
- [ ] Open-source release + launch ("Aileron logs what your agent says it did; this logs what your machine saw it do")

## Later
- Private sealed runs (paid), rating reports
- Insurer/certifier evidence exports (partner with AIUC-type firms)
- Robot domain via Detent's recorder
