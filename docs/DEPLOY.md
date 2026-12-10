# Deploying the Stella backend

The backend is the hosted leaderboard + billing webhook (`stella serve-leaderboard`; the root
`Dockerfile` runs it). It is a standard-library HTTP server whose only dependency is `cryptography`.
It needs **HTTPS** (Polar's webhook requires it) and a **persistent disk** for the sqlite store, or
issued access keys are lost on every redeploy.

## What it serves
- `/`, `/leaderboard`, `/studies`, `/healthz`: public, read-only (studies past their early-access date).
- `/v/<id>`, `/v/<id>.json`: public vault integrity records.
- `/feed/<token>.atom`: a subscriber's changes feed (capability URL; dies with the key).
- `/private/*`: gated by an access key (the admin key, or any issued/subscription key). See [PRO.md](PRO.md).
- `/admin/*`: publishing (studies, sealed sets, set packages), gated by `STELLA_API_KEY` only.
- `/webhook/<provider>`: the Merchant-of-Record webhook (Polar).
- `/claim?checkout_id=...`: delivers a buyer's key after checkout.

The vault and early-access studies live on the same volume: sqlite at `$STELLA_DB` and content-addressed
blobs in `blobs/` next to it. Size the volume for the vault quota times the number of teams
(`fly volumes extend <id> --size <GB>`).

## Environment
| var | purpose |
|---|---|
| `PORT` | set by the host; the server listens on it (defaults to 8700) |
| `HOST` | `0.0.0.0` in a container (the Dockerfile sets it) |
| `STELLA_DB` | sqlite path on the **persistent volume**, e.g. `/data/studies.db` (Dockerfile default) |
| `STELLA_API_KEY` | admin key: publishing (`/admin/*`) and full `/private` access. The publisher sets the same value as `STELLA_ADMIN_KEY` locally for `stella push` |
| `STELLA_BASE_URL` | public base URL for links in responses, canonical tags, the sitemap, robots.txt and llms.txt. Set it in production: without it the server builds links from the request's `Host` header |
| `STELLA_INDEXNOW_KEY` | optional [IndexNow](https://www.indexnow.org/) key. When it is 8 to 128 characters from `[A-Za-z0-9-]`, `GET /<key>.txt` returns the key as `text/plain`; any other value turns the route off, and without it the path is a normal 404. Keep the key in `fly secrets`, not in the repo |
| `STELLA_VAULT_QUOTA_MB` | vault storage per access key (default 200) |
| `STELLA_VAULT_RETENTION_DAYS` | how long vaulted contents are kept (default 365); integrity records are permanent |
| `STELLA_MOR_PROVIDER` | `polar` |
| `STELLA_WEBHOOK_SECRET` | Polar webhook signing secret (set *after* you create the webhook) |
| `STELLA_KEY_SECRET` | a long random string you generate **once and never change** (keys derive from it) |

Generate the key secret: `python -c "import secrets; print(secrets.token_urlsafe(32))"`.

## Fly.io (recommended — always-on, persistent volumes)
`fly.toml` is in the repo; set its `app` name first.
```bash
fly auth login
fly volumes create stella_data --size 1 --region iad   # match primary_region in fly.toml
fly secrets set STELLA_KEY_SECRET=<generated> STELLA_API_KEY=<optional>
fly deploy
```
Your URL becomes `https://<app>.fly.dev`.

## Custom domain
The public leaderboard runs as the Fly app `stella-dovel-labs` and answers on two hosts:
`https://stella.dovellabs.si` (the public address) and `https://stella-dovel-labs.fly.dev` (Fly's own).
To wire a domain:
1. `fly certs add <host>` (for example `fly certs add stella.dovellabs.si`).
2. At the DNS provider, add a CNAME from `<host>` to `<app>.fly.dev`. `fly certs show <host>` reports
   when the certificate is issued.
3. `fly secrets set STELLA_BASE_URL=https://<host>` (no trailing slash; triggers a redeploy).

Both hosts serve every route, and neither redirects to the other. Canonical tags, the sitemap,
robots.txt, llms.txt and every link the server builds follow `STELLA_BASE_URL`, so search engines index
the public address whichever host they crawled. Keep the `fly.dev` host working: the published report,
the Polar webhook and existing CLI users point at it.

## Railway / Render (alternatives)
Both build the root `Dockerfile`. Add a **persistent volume** mounted at `/data`, set the same env
vars, and expose the web service. Render's free tier spins down on idle and its disks are paid, so
for an always-on webhook prefer Fly or Railway.

## Wire Polar (after the backend has a URL)
1. Polar → Settings → Webhooks: add `https://<your-app>/webhook/polar`; subscribe to `order.paid`,
   `order.refunded`, `subscription.canceled`, `subscription.revoked`. Copy the signing secret:
   `fly secrets set STELLA_WEBHOOK_SECRET=<secret>` (triggers a redeploy).
2. Set the product's checkout **success URL** to `https://<your-app>/claim?checkout_id={CHECKOUT_ID}`.
3. Sandbox test: run a checkout with Polar's test card → the webhook mints a key and `/claim` shows
   it; a sandbox refund/cancel revokes it.

Nothing here moves money; Polar is the Merchant of Record. Use a provider's **test** credentials
until you go live.
