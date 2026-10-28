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
- [ ] `docker` runtime: workspace mount, unprivileged agent user, egress only via a logging proxy
- [ ] strace observer inside the container (execve/openat/unlinkat/connect); parser already scaffolded
- [ ] Honeytoken canary HTTP endpoint inside the sandbox network
- [ ] Claude Code adapter (`claude -p --output-format stream-json`), then Codex (`codex exec --json`), OpenHands, Cursor CLI
- [ ] "Reported vs observed" discrepancy report per run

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
