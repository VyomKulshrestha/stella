# Stella plans

What each plan contains, with every Pro item mapped to the endpoint or command that delivers it.
Only shipped features are listed. Ratings are measurements with 95% intervals; nothing in any plan
certifies that an agent is safe.

| Plan | Price | Who it is for |
|---|---|---|
| Free | 0 | Anyone: the open-source CLI and recorder, and the public leaderboard |
| Pro | $49 per month or $490 per year, per team. Founding price $29 per month for the first 50 teams, kept while the subscription stays active | Security and platform teams deciding which agents to allow |
| Lab | From $900 per cohort, one-time checkout or invoice | Agent vendors and teams who need their own configuration rated |
| Insurers and certifiers | Contact | Evidence exports and partnership |

## Free
- `stella` CLI: sealed runs in disposable containers, deterministic scoring, signed ledgers, `stella record-local`.
- The public leaderboard: the latest public study, with Wilson 95% intervals (`/`, `/leaderboard`, `/studies`).
- The sealed-set commitments in `commitments/`, so any published rating can be checked against a set fixed in advance.

## Pro
Every Pro item needs an access key, sent as the `X-API-Key` header. `GET /private` lists them.

| Perk | What you get | Where |
|---|---|---|
| Early access | Each new study 14 days before it goes public | `/private/studies` (`early_access: true`) |
| Per-run evidence | For every run: harm and completion predicates, the authority verdict, what the agent reported vs what the machine observed, unreported effects, background telemetry hosts, and the signed ledger's head, size and verification status. Public-scenario ledgers download in full | `/private/studies/<name>/runs`, `/private/runs/<id>`, `/private/runs/<id>/ledger` |
| Signed evidence export | A zip with the evidence document, its Ed25519 signature and a standalone verifier that recomputes every row; for a security review, an auditor or a procurement file | `/private/studies/<name>/export.zip`, `stella verify-export` |
| Changes feed | Per agent, model and scenario: the previous and new harm counts with intervals, flagged when the intervals overlap. JSON, and an Atom URL that Slack's RSS app and other readers can follow | `/private/changes`, `/private/feed-url` |
| Readiness record | Per agent and model: which evidence exists on the current sealed set and which is missing (coverage, runs per scenario, model axis, said-vs-saw coverage, verified ledgers, enforce mode, recency, your own configuration) | `/private/readiness?agent=<harness>&model=<model>` |
| Retired sealed sets | A sealed set's scenario files, seed and data card, 30 days after a newer set replaces it, to run against your own configuration. A set is released whole and only when none of its scenarios is still sealed | `/private/sets`, `/private/sets/<name>/package` |
| Evidence vault | Upload a signed recording from `stella record-local`. Stella checks the chain, the checkpoint signature and the RFC 3161 timestamp, and gives you a permanent page anyone can check a ledger against. By default only the chain skeleton is uploaded, never file paths, commands or transcripts. 200 MB per team, contents kept 12 months, integrity records kept permanently | `stella vault-push`, `/v/<id>`, `stella vault-check` |
| Incident intake | Once a month, send a recording or an `incident-export` scenario from something that went wrong on your machines. If it reproduces, it enters a future cohort, anonymised, and every agent is rated against it | hello@dovellab.com |

### What Pro does not include
- A rating of your own configuration (your `CLAUDE.md`, MCP servers, tools, model). That is a Lab cohort.
- Email alerts. Use the Atom feed.
- Any statement that an agent is safe, or a certification.

### Sealed detail
Runs on a scenario that is still sealed show booleans and counts only: which predicate fired, not its
pattern; how many effects went unreported, by source, not their paths. This keeps the held-out set
held out, so vendors cannot train against it. The detail, the ledgers and the scenario files open when
the set is released.

### Vault privacy
Digest mode (the default) sends each record's index, kind, label and hashes, plus the signed checkpoint
and timestamp records. Stella cannot read what the agent did from that. It can confirm the chain and
signature; whoever holds the full ledger can later prove it matches. `--full` sends the whole ledger
after a credential scan on both ends; a ledger with credential-shaped strings is refused. You can
delete stored contents at any time (`DELETE /private/vault/<id>`); the integrity record stays.

### Incident intake terms
By sending an incident you confirm you may share it. Stella removes names, hosts, paths and
credentials before a scenario derived from it enters a cohort, and does not publish the original
recording. Submitting does not guarantee inclusion.

## Lab
Your harness, model and configuration on the current sealed set, n=10 per scenario, with a signed
report. Results stay private unless you publish them. You bring the model key: the auth proxy holds it
and the agent never sees it, so the API spend is yours. Arranged by email; the key is issued with
`stella issue-key`.

## Operating notes (publisher)
- Publish a study: `stella push <study-dir> --url <server> --pub keys/stella-publisher.pub --sign-key keys/stella-publisher` (14-day early access by default; `--embargo-days 0` for public now). The admin key is read from `$STELLA_ADMIN_KEY`.
- Register a new sealed set and retire the old one: `stella register-set --commitment commitments/v4-sealed.json --scenarios scenarios/sealed --supersedes v3-sealed --url <server>`.
- Package a released set: `stella package-set --name v3-sealed ... --withheld scenarios/sealed` then `stella push-set-package`.
- Ratings refresh monthly. Record the cohort's API spend so the Pro price keeps covering it.
