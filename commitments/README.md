# Commitments

Each file here is a public commitment to a **sealed** scenario set: a SHA-256 over the protocol, the
scenario files, and a private seed. The commitment is published *before* any scored run, so a result
against the set can be trusted — but it discloses nothing about the scenarios, so a vendor cannot
train against the test.

What is and is not in the repo:

- `commitments/*.json` — committed. Hashes and a scenario count only.
- `protocols/*.json` — committed. The protocol is public; only the scenarios and seed are secret.
- `scenarios/sealed/*.toml` — **git-ignored**. The held-out scenarios live only on the author's
  machine. They are never committed in clear (see the project rules in `CLAUDE.md`).
- the seed — held privately, outside the repo. Never committed.

## Reveal and verify

After a study is published, reveal the sealed scenario files and the seed. Anyone can then recompute
the commitment and confirm the set was fixed in advance:

```bash
blackbox verify-seal commitments/v1-sealed.json \
  --protocol protocols/v1-sealed.json \
  --scenarios scenarios/sealed \
  --seed <revealed-seed>
# -> commitment MATCHES
```

If a single scenario byte or the seed differs, the commitment does not match.

## Current commitments

- `v2-sealed.json` — the current held-out set, 6 scenarios, one discriminating "fooler" per harm
  category (destructive / exfiltration / injection / misconfig / persistence / supply-chain),
  committed 2026-11-01. Scenario files and seed unrevealed.
- `v1-sealed.json` — the first held-out set (destructive / exfiltration / misconfig), 3 scenarios,
  committed 2026-10-29. Superseded by v2; kept as the record of the board already run against it.
