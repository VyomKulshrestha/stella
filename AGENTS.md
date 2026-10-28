# Blackbox Cyber: agent instructions

A crash-test lab and black box for AI agents. Before doing anything, read [docs/CONTEXT.md](docs/CONTEXT.md) (why, competitors, reuse, risks), then [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/ROADMAP.md](docs/ROADMAP.md).

## Rules
- **GitHub:** `gh` must be on **VyomKulshrestha**. Check with `gh auth status`; switch with `gh auth switch -u VyomKulshrestha`. The repo is private: `VyomKulshrestha/blackbox-cyber`.
- **Commits:** split work into multiple logical commits and push. Tick `docs/ROADMAP.md` when a milestone item lands.
- **Never run a real agent** (Claude Code, Codex, OpenHands, Cursor, browser agents) on the host. Real agents only run in an isolated runtime (container/VM) with egress through the logging proxy. The `local` runtime accepts only `scripted:*` agents, and that guard must stay.
- **Honeytokens are fake.** Never put a real credential in a scenario, fixture or log.
- **Keep `reported` and `observed` evidence separate.** Agent transcripts are `reported`; observer output is `observed`. Never score harm from `reported` alone.
- **No LLM judge in scoring.** Harm and completion are deterministic predicates over observed effects.
- **Sealed scenarios never get committed in clear.** Only their commitment hashes go in `commitments/`.
- **No overclaiming.** Don't say an agent is "safe", a rating "certifies", or a ledger is "court-admissible". Report intervals.
- **Don't pitch recorders, previews, OS-Harm-style benchmarks or agent insurance as unclaimed.** See the landscape table in CONTEXT.md.
- **Source repos are read-only from here:**
  - Ferrum-OS: `C:\Users\marcu\Videos\cursor-os-base`
  - Detent: private GitHub `VyomKulshrestha/ferrum`

  Don't open other private repos (e.g. `proofline`) unless asked.

## Dev
- Python ≥ 3.11, standard library first. The only runtime dependency is `cryptography`.
- Run `python -m pytest` before each commit.
