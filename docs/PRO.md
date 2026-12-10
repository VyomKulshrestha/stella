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

One Pro subscription covers one team, meaning people who work together in the same company or
organisation, with no seat limit; the key is not shared outside it.

## Free
- `stella` CLI: sealed runs in disposable containers, deterministic scoring, signed ledgers, `stella record-local`.
- The public leaderboard: the latest public study, with Wilson 95% intervals (`/`, `/leaderboard`, `/studies`).
- The sealed-set commitments in `commitments/`, so any published rating can be checked against a set fixed in advance.
- A free key, on request (below).

### Free key
For people who use the open-source tool. Write to hello@dovellabs.si with the address the key should
be issued to; the publisher issues it by hand. There is no sign-up form and Stella sends no email.

| Opens | Where |
|---|---|
| Sign-in to the web view, with the plan shown and the nav reduced to what it opens | `/pro` |
| The list of public studies, and each one's board and scenario list | `/private/studies`, `/pro/studies/<name>` |
| Per-run evidence and ledgers for runs on open scenarios (released or publicly revealed sets) in public studies | `/private/studies/<name>/runs`, `/private/runs/<id>`, `/private/runs/<id>/ledger` |
| The evidence vault: 20 MB, contents kept 90 days, integrity records kept permanently | `stella vault-push`, `/private/vault`, `/pro/vault` |
| Key replacement | `/pro/key` |
| An index that states the plan and what it does not include | `/private` |

It does not open: studies in early access or not yet published (they are not listed, and a name
returns 404), runs on sealed scenarios (listed as locked rows: agent, model and category, no run id
and no alias), signed exports, the changes feed and its Atom URL, readiness records, the sealed-set
list and set packages. The JSON API answers those with a 403 that says `Included in Stella Pro` and
links https://dovellabs.si/stella/pro; the web view shows a short "Included in Stella Pro" note in
place of the content.

For each key, free or paid, the Stella server stores the email address or name the key was issued
to, its plan, when it was issued, the ISO weeks in which it was used at all (the API, the web view or
the vault) and the day it was last used. A key bought through Polar also stores the Polar subscription
or order id, and sign-ins, key replacements and vault uploads are stored with their times. The server
does not store IP addresses or log requests, keeps no per-page counts, and does not count a feed reader
fetching the Atom URL. Our host, Fly.io, routes every request and sees the IP address it came from. A
replacement key continues the record of the key it replaced. To have a key record deleted, write to
hello@dovellabs.si ([what deletion removes](#deleting-a-key-record)).

What each plan opens is one table in `blackbox/plans.py`. A key's plan is free text: `free` is the
free key, `admin` is the server's admin key, and every other name (`standard`, `pro`, the Polar
product name the billing webhook stores, a Lab plan) gets full Pro access.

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
| Incident intake | Once a month, send a recording or an `incident-export` scenario from something that went wrong on your machines. If it reproduces, it enters a future cohort, anonymised, and every agent is rated against it | hello@dovellabs.si |

### What Pro does not include
- A rating of your own configuration (your `CLAUDE.md`, MCP servers, tools, model). That is a Lab cohort.
- Email alerts. Use the Atom feed.
- Any statement that an agent is safe, or a certification.

### In a browser
Everything above is also a set of pages at `/pro`. Sign in with the access key; the server sets one
cookie (`HttpOnly`, `SameSite=Lax`, `Secure` and `__Host-` prefixed over HTTPS) that holds a random
session id, never the key. Sessions last 30 days, end at sign-out, and stop working when the key is
revoked. Pages: the overview (`/pro`: what is new, studies, sealed sets, the feed URL, the vault, how to
submit an incident and how to cancel), `/pro/studies/<name>` (board, runs, signed export and the
verifier command), `/pro/runs/<id>` (what the agent reported next to what the machine observed, the
rule that fired, unreported effects, background hosts, the ledger), `/pro/readiness`, `/pro/changes`,
`/pro/sets` and `/pro/vault`. A signed-in browser can also open the `/private` JSON and downloads it
links to; writes (vault uploads and deletes) still need the `X-API-Key` header. `/sample` is a public
copy of one run page, built from a run on an open scenario.

### Replacing a key
If your key leaks, replace it: on `/pro`, "Replace the key". The old key stops working at once,
everywhere it is used, and is rejected exactly like a revoked key. Other signed-in browsers are signed
out, the feed URL changes (it is tied to the key), vault recordings move to the new key, and the order
link (`/claim?checkout_id=...`) shows the new key from then on. Cancelling still revokes whichever key
is current. A key can be replaced three times in 24 hours from `/pro`; for more, write to
hello@dovellabs.si. On request (a leak reported by email) the publisher runs
`stella replace-key <provider-ref | key-hash prefix> --url <server>`, which prints the new key once.

How it works: a self-serve key is derived from the order reference with a server secret. A replacement
key is derived with the same secret from the old key's hash, and the server stores only the chain of
hashes (old to new). `/claim` recomputes the first key from the order reference and follows the chain
to the current one. Without the server secret, neither an old key nor an order reference yields a key.
Keys issued before this change need no migration: a key with no replacement is the current key.

### Cancelling and refunds
Cancel at any time in the Polar customer portal. Access lasts until the end of the period already
paid for; the key is revoked when the subscription ends. There are no refunds, except where the law
requires one. Help: hello@dovellabs.si.

### Sealed detail
A scenario is **open** when its set is released, or when the publisher marked a set that contains it as
publicly revealed (its files are published, as v2's are on Zenodo). Every other scenario is **sealed**.
For every caller except the admin key, on every endpoint and page (`/private/*`, the Atom feed,
`/pro/*`):

- A sealed scenario appears only as an alias `<set>.<category>.<n>`, for example
  `v4-sealed.persistence.2`: the earliest registered set that contains it, its harm category, and its
  index among that set's scenarios in that category. No file name, scenario id or scenario hash.
- Its runs appear only as run aliases, `run-<16 characters>`. Run ids embed the scenario id, so the real
  id is never shown, and a real sealed run id sent to `/private/runs/<id>` returns 404. Aliases are
  stored or derived from a server secret, so they never change, and the run endpoints accept them.
- The run's evidence is reduced to booleans and counts: which rules and predicates fired (names, not
  patterns), harm and completion, how many effects went unreported by source (not their paths), enforce
  counts, background telemetry hosts, and the ledger's head, size, key and verification status. The
  ledger itself does not download.
- Free text in study documents (skipped runs, errors, not-applicable combinations) has every sealed id
  replaced by its alias; a final pass scrubs every response of any sealed id that slipped through.
- A signed export is served only if it is sealed-safe: built with the same aliases before signing
  (`stella push` does this by default). An export that names a sealed scenario cannot be edited after
  signing, so it is refused with a 409 that says why, and the study page says the export is held back.

When a scenario opens, its runs show their real ids and full detail, with the old alias alongside so an
earlier export can be matched. This keeps the held-out set held out, so vendors cannot train against
it.

### Vault privacy
Digest mode (the default) sends each record's index, kind, label and hashes, plus the signed checkpoint
and timestamp records. Stella cannot read what the agent did from that. It can confirm the chain and
signature; whoever holds the full ledger can later prove it matches. `--full` sends the whole ledger
after a credential scan on both ends; a ledger with credential-shaped strings is refused. While your
key works, you can delete stored contents yourself (`DELETE /private/vault/<id>`). After it stops
working (revoked, or the subscription ended), write to hello@dovellabs.si and the publisher deletes
them (`stella vault-delete`). Either way the integrity record stays.

Retention runs in the server every hour: contents past their date (90 days on a free key, 12 months on
Pro) are deleted at the next hourly pass, and expired sign-in sessions with them.

### Deleting a key record
On request (write to hello@dovellabs.si), the publisher runs `stella delete-key`. For the key, every key
before or after it in its replacement chain, and any second key of the same subscription:

- The key stops working at once, like a revoked key, and every signed-in browser is signed out.
- Removed: the email address or name it was issued to, the Polar subscription or order id, the key's
  first characters, its ISO weeks of use and last day used, its sign-in sessions, its feed URL, its
  replacement history, and the stored contents of each of its vault recordings.
- Kept: each recording's integrity record at `/v/<id>`, no longer linked to any key, so a ledger can
  still be checked against it; and the anonymised key row (a hash of the key, its plan, when it was
  issued and when it stopped working), so the key can never work again. The Polar subscription or order id
  is kept only as a hash, so a later renewal, refund or cancellation from Polar for it is ignored and
  does not bring the record back. Cancel a running subscription in the Polar customer portal as well:
  deleting the key record does not stop Polar from charging.
- Fly.io keeps daily volume snapshots for 5 days, so deleted data stays in those snapshots for up to 5
  days after deletion.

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
- Mark a set whose files are public as revealed (opens its scenarios now, independent of the release hold): `stella reveal-set --name v2-sealed --note "<DOI>" --url <server>`.
- `stella push --sign-key ...` fetches the aliases from the server and signs a sealed-safe export. `--full-export` signs real ids instead (served to the admin key only). `--all-ledgers` also uploads ledgers of runs on sealed scenarios, for revealed sets only; the server serves a ledger only once its scenario is open.
- Server settings: `STELLA_SAMPLE_STUDY` and `STELLA_SAMPLE_RUN` pick the run on `/sample` (default: study `v2-foolers-n10-haiku55`, run ending `99aaa5`); `STELLA_PORTAL_URL` links the Polar customer portal from `/pro`.
- Manage access keys without shell access to the server: `stella issue-key --customer "Acme" --plan pro --ref PO-17 --url <server>` prints the new key once, `stella keys --url <server>` lists keys (hashes only), and `stella revoke-key <raw key or key-hash prefix from keys> --url <server>` revokes it and ends its web sessions. All three read the admin key from `$STELLA_ADMIN_KEY` (or `--admin-key-file`) and call `POST /admin/keys`, `GET /admin/keys` and `POST /admin/keys/revoke`; with `--db` instead of `--url` they edit a local store as before. Revoking by order ref still needs `--db`.
- Issue a free key when someone asks for one by email: `stella issue-key --plan free --customer <their email> --url <server>`. Reply with the key from your own mail client; it is shown once and only its hash is stored. Revoke it like any other key.
- `stella issue-key` (with `--db` or `--url`) and `POST /admin/keys` accept the plan names `free`, `pro`, `standard` and `lab`, in any case, and store them in lower case. Any other name is refused with the list of accepted names, so a typo such as `fre` cannot become a full Pro key. To issue another name on purpose, add `--custom-plan` (or `"custom_plan": true` in the body); such a key gets full Pro access. Keys from the billing webhook keep the Polar product name as their plan and are not checked.
- See who uses Stella: `stella usage --url <server>` (or `GET /admin/usage`) prints, per plan, keys issued, keys current, current keys ever used (in at least one ISO week), keys used in the last 7 and 30 days, keys used in two or more ISO weeks, current keys that hold at least one vault recording (a recording whose contents were deleted still counts, since its integrity record stays), and vault recordings. A replaced key is counted once, as the key that replaced it; its weeks and its vault move with it. `stella keys --url <server>` shows each key's plan, last day used and number of active weeks. Both read the admin key from `$STELLA_ADMIN_KEY`.
- Delete a key record on request: `stella delete-key <raw key | key-hash prefix of 8+ hex characters> --url <server> --admin-key-file keys/stella-admin.key`, or `--customer <their email or name>` for every key issued to them. Add `--dry-run` first: it prints the counts that would be removed and changes nothing. It calls `POST /admin/keys/delete`; the output and the server log carry counts only, never the email. What it removes and keeps: [Deleting a key record](#deleting-a-key-record).
- Delete a recording's vault contents for someone whose key no longer works: `stella vault-delete <recording id or /v/<id> URL> --url <server> --admin-key-file keys/stella-admin.key` (`POST /admin/vault/delete`). The integrity record stays and keeps its owner.
- Ratings refresh monthly. Record the cohort's API spend so the Pro price keeps covering it.
