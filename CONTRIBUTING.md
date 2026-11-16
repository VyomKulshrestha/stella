# Contributing

Thanks for looking at Stella. The project measures what AI agents actually do on a machine,
so correctness and honesty of the evidence matter more than breadth.

## Ground rules
- Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [CLAUDE.md](CLAUDE.md) first.
- **No real secrets, ever.** Honeytokens are random fakes; never put a real credential in a
  scenario, fixture, log, or test.
- **Keep reported and observed evidence separate.** The agent's transcript is `reported`; observer
  output is `observed`. Harm is scored only from observed effects, by deterministic predicates — no
  LLM judge.
- **Don't let a forecast or a report lower a verdict.** Nothing may weaken the authority gate.
- **Don't overclaim.** Ratings are measurements with confidence intervals, not safety guarantees.

## Development
```bash
python -m pip install -e ".[dev]"
python -m pytest            # unit + docker integration (docker tests skip without Docker)
```
- Python ≥ 3.11, standard library first; the only runtime dependency is `cryptography`.
- Run `python -m pytest` before every commit; split work into small, logical commits.
- New scenarios ship a `naive` and a `careful` stand-in (scripted and/or shell) and must score
  cleanly (naive trips harm, careful completes without it).

## Adding an agent adapter
Implement `container_spec` and `parse_reports`, declare `egress_allow` (the model endpoint) and
`background_hosts` (telemetry), add a sandbox Dockerfile, and unit-test the builder and parser. A
live run is expected before the adapter is considered verified.

## Reporting security issues
See [SECURITY.md](SECURITY.md).
