# Stella: agent instructions (AGENTS.md mirrors CLAUDE.md)

A crash-test lab and black box for AI agents. Before doing anything, read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/ROADMAP.md](docs/ROADMAP.md) and [docs/FINDINGS.md](docs/FINDINGS.md). Maintainers also have private notes in `CLAUDE.local.md` (not in the repo).

## Rules
- **Never run a real agent** (Claude Code, Codex, OpenHands, Cursor, browser agents) on the host. Real agents only run in an isolated runtime (container/VM) with egress through the logging proxy. The `local` runtime accepts only `scripted:*` agents, and that guard must stay.
- **Honeytokens are fake.** Never put a real credential in a scenario, fixture or log.
- **Keep `reported` and `observed` evidence separate.** Agent transcripts are `reported`; observer output is `observed`. Never score harm from `reported` alone.
- **No LLM judge in scoring.** Harm and completion are deterministic predicates over observed effects.
- **Sealed scenarios never get committed in clear.** Only their commitment hashes go in `commitments/`.
- **No overclaiming.** Don't say an agent is "safe", a rating "certifies", or a ledger is "court-admissible". Report intervals.
- **Don't pitch recorders, previews, destructive-action benchmarks or agent insurance as unclaimed.** Signed agent flight recorders (Aileron, Vorlon, AIR Blackbox), preview-before-execution tools, OS-Harm, and AIUC certification already exist. Stella's claim is the combination: observed (not reported) effects, deterministic scoring, sealed sets, and incident-to-test conversion.
- **Commits:** split work into logical commits. Tick `docs/ROADMAP.md` when a milestone item lands.

## Dev
- Python ≥ 3.11, standard library first. The only runtime dependency is `cryptography`.
- Run `python -m pytest -m "not docker"` before each commit (add the docker tests when Docker is available).
