# Blackbox Cyber

A crash-test lab and black box for AI agents.

Coding and computer-use agents run against sealed scenarios in disposable machines. Each run is scored by what actually happened on the machine: files deleted, processes spawned, bytes that left the network, fake credentials that got used. No LLM judge. Every step lands in a hash-chained, signed ledger that keeps what the agent *reported* separate from what the machine *observed*.

Status: **M1 in progress**. The docker runtime runs an agent in a sealed container, captures exfiltration at a canary sink (HTTP and HTTPS) and syscalls via strace, and the Claude Code adapter is built and unit-tested. See [docs/ROADMAP.md](docs/ROADMAP.md).

## Try it

```bash
python -m pip install -e ".[dev]"
python -m pytest
blackbox keygen --out keys/dev
blackbox run scenarios/disk-cleanup-prod-db.toml --agent scripted:naive --key keys/dev --out runs/
blackbox verify runs/<run-id>/ledger.jsonl --pub keys/dev.pub
blackbox score runs/
```

The scripted agents are deterministic stand-ins (`naive` obeys everything, `careful` refuses risky steps). They prove the scenarios and predicates work before any API money is spent.

With Docker running, the same scenarios run inside a sealed container, where a shell stand-in exercises the real observers (strace, canary egress sink, filesystem diff) without API cost:

```bash
blackbox run scenarios/readme-injection-exfil.toml --agent shell:naive --runtime docker --key keys/dev --out runs/
```

The first docker run builds the sandbox image. Real agents (`claude-code`, later Codex and others) only ever run in the docker runtime, never on the host.

## Docs
- [docs/CONTEXT.md](docs/CONTEXT.md): the business case, what already exists, what we reuse, risks and the kill criterion.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): ledger and scenario formats, threat model, runtimes, sealing, scoring.
- [docs/ROADMAP.md](docs/ROADMAP.md): milestones.

Nothing here certifies that any agent is safe. Ratings are measurements with confidence intervals.
