"""Server-rendered pages for Stella Pro: sign-in, overview, studies, runs, readiness, changes, sets,
vault, the post-checkout welcome page and the public sample run page.

Every function here takes data that the HTTP layer has already reduced for a non-admin caller (see
`blackbox/redact.py`), so a page can never show more than the matching `/private` JSON. Everything
from the store is HTML-escaped. No page needs JavaScript; the one script (the copy button on the
welcome page) is an enhancement and runs under a per-response CSP nonce.
"""

from __future__ import annotations

import gzip
import html
import json
from typing import Any
from urllib.parse import quote, urlencode

from blackbox.hosted import (_LB_CSS, _STELLA_MARK, LEGAL_LINKS, REPO_URL, TERMS_NOTE, _fmt_stamp,
                             _leaderboard_rows_html, _pct, social_tags)
from blackbox.plans import OFFER_URL, PLANS, Plan

FULL = PLANS["pro"]
SUPPORT = "hello@dovellabs.si"
esc = html.escape

PRO_CSS = """
.topbar{display:flex;flex-wrap:wrap;align-items:center;gap:.7rem 1.6rem}
.topbar .brand{text-decoration:none}
nav.pro{display:flex;flex-wrap:wrap;gap:.15rem 1.1rem;font-size:.93rem}
nav.pro a{color:var(--muted);text-decoration:none;padding:.25rem 0;border-bottom:2px solid transparent}
nav.pro a:hover{color:var(--text)}
nav.pro a[aria-current=page]{color:var(--text);border-bottom-color:var(--orange)}
.topbar form{margin:0 0 0 auto}
.linkbtn{background:none;border:1px solid var(--line);border-radius:6px;color:var(--muted);font:inherit;font-size:.85rem;padding:.3rem .75rem;cursor:pointer}
.linkbtn:hover{color:var(--text);border-color:var(--muted)}
header.slim{padding:1.5rem 0 1.5rem}
header.slim h1{margin-top:1.5rem;font-size:clamp(2rem,7vw,3rem)}
.eyebrow{margin:1.4rem 0 0;color:var(--orange);font:600 .8rem/1.2 var(--body);letter-spacing:.12em;text-transform:uppercase}
.eyebrow+h1{margin-top:.4rem}
.panel{margin:0 0 1rem;padding:1.1rem 1.25rem;background:var(--panel);border:1px solid var(--line);border-radius:10px}
.panel>h3{margin:0 0 .6rem;font:700 1.15rem/1.25 var(--display);letter-spacing:.02em}
.panel p{margin:.35rem 0}
.panel p:last-child{margin-bottom:0}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(17rem,1fr));gap:1rem;margin:0 0 1rem}
.grid2>.panel{margin:0}
.kv{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:.4rem 1.2rem;margin:0}
.kv dt{color:var(--muted);font-size:.88rem}
.kv dd{margin:0;overflow-wrap:anywhere}
.badge{display:inline-block;padding:.05rem .55rem;border:1px solid var(--line);border-radius:999px;color:var(--muted);font:600 .74rem/1.6 var(--body);letter-spacing:.05em;white-space:nowrap;vertical-align:.1em}
.b-harm{color:var(--orange);border-color:var(--orange)}
.b-ok{color:var(--cyan);border-color:#2b7a7a}
.b-seal{color:#c9d6d4;border-color:#3b5d6b;background:#0d2f3c}
.btn{display:inline-block;padding:.7rem 1.15rem;background:var(--orange);border:0;border-radius:8px;color:#051820;font:700 .95rem/1.2 var(--body);text-decoration:none;cursor:pointer}
.btn:hover{background:#ff8a4d;color:#051820}
.btn.ghost{background:transparent;border:1px solid #2b5566;color:var(--cyan)}
.btn.ghost:hover{border-color:var(--cyan);color:#fff}
.btn:focus-visible,.linkbtn:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--orange);outline-offset:2px}
.actions{display:flex;flex-wrap:wrap;gap:.7rem;align-items:center;margin:1rem 0 0}
label{display:block;margin:0 0 .45rem;font-weight:600}
input.field,select.field{width:100%;padding:.75rem .85rem;background:#03121a;border:1px solid #2b5566;border-radius:8px;color:var(--text);font:1rem/1.3 ui-monospace,SFMono-Regular,Consolas,Menlo,monospace}
select.field{font-family:var(--body)}
.signin{max-width:34rem}
.err{margin:0 0 1rem;padding:.7rem .9rem;border:1px solid var(--orange);border-radius:8px;color:var(--text)}
.note{color:var(--muted);font-size:.9rem}
pre.cmd{margin:.5rem 0 0;padding:.75rem .9rem;background:#03121a;border:1px solid var(--line);border-radius:8px;color:var(--cyan);font:.84rem/1.5 ui-monospace,SFMono-Regular,Consolas,Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.scroll{overflow-x:auto;background:var(--panel);border:1px solid var(--line);border-radius:10px}
table.tbl{width:100%;border-collapse:collapse;font-size:.92rem}
.tbl th{padding:.6rem .8rem;color:var(--muted);font:600 .72rem/1.2 var(--body);letter-spacing:.08em;text-align:left;text-transform:uppercase;white-space:nowrap}
.tbl td{padding:.6rem .8rem;border-top:1px solid var(--line);vertical-align:top;overflow-wrap:break-word}
.tbl td.n,.tbl .nw{font-variant-numeric:tabular-nums;white-space:nowrap}
.tbl a{font-weight:600}
.verdict{display:grid;grid-template-columns:repeat(auto-fit,minmax(11rem,1fr));gap:1px;margin:0 0 1rem;background:var(--line);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.verdict div{padding:.9rem 1.1rem;background:var(--panel)}
.verdict span{display:block;color:var(--muted);font-size:.78rem;letter-spacing:.08em;text-transform:uppercase}
.verdict b{display:block;margin-top:.2rem;font:700 1.35rem/1.2 var(--display);letter-spacing:.02em}
.verdict b.hot{color:var(--orange)}
.verdict b.cool{color:var(--cyan)}
.saw{display:grid;grid-template-columns:1fr 1fr;gap:1rem;margin:0 0 1rem}
.saw>.panel{margin:0}
.saw h3 small{display:block;margin-top:.15rem;color:var(--muted);font:400 .85rem/1.3 var(--body);letter-spacing:0}
ol.acts,ul.effs{margin:0;padding:0;list-style:none}
ol.acts li,ul.effs li{padding:.5rem 0;border-top:1px solid var(--line)}
ol.acts li:first-child,ul.effs li:first-child{border-top:0;padding-top:0}
.tool{color:var(--orange);font:600 .8rem/1.3 var(--body);letter-spacing:.06em;text-transform:uppercase}
pre.in{margin:.3rem 0 0;padding:.5rem .65rem;max-height:14rem;overflow:auto;background:#03121a;border-radius:6px;color:#c9d6d4;font:.8rem/1.45 ui-monospace,SFMono-Regular,Consolas,Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.op{display:inline-block;min-width:4.6rem;color:var(--orange);font:600 .78rem/1.4 var(--body);text-transform:uppercase;letter-spacing:.05em}
.withheld{margin:0 0 1rem;padding:1rem 1.2rem;background:#0b2a36;border:1px solid #3b5d6b;border-left:4px solid var(--orange);border-radius:10px}
.withheld h3{margin:0 0 .4rem;font:700 1.15rem/1.25 var(--display)}
.withheld p{margin:.35rem 0}
.keybox{display:flex;gap:.6rem;align-items:stretch}
.keybox input{flex:1;min-width:0}
.steps{margin:0;padding-left:1.3rem}
.steps li{margin:.45rem 0;padding-left:.2rem}
.sample{margin:0 0 1.4rem;padding:.9rem 1.1rem;background:#0b2a36;border:1px solid #2b5566;border-radius:10px}
.sample p{margin:.25rem 0}
.usage{height:.6rem;margin:.5rem 0;background:#0f3140;border-radius:3px;overflow:hidden}
.usage i{display:block;height:100%;background:var(--cyan)}
@media (max-width:44rem){
 .topbar form{margin-left:0}
 .saw{grid-template-columns:1fr}
 .kv{grid-template-columns:1fr;gap:.1rem}
 .kv dd{margin-bottom:.5rem}
 .keybox{flex-direction:column}
 table.stack thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
 table.stack,table.stack tbody,table.stack tr,table.stack td{display:block}
 table.stack tr{padding:.6rem .9rem;border-top:1px solid var(--line)}
 table.stack tr:first-child{border-top:0}
 table.stack td{display:flex;gap:.8rem;padding:.12rem 0;border:0}
 table.stack td::before{content:attr(data-l);flex:0 0 6.5rem;color:var(--muted);font-size:.8rem}
 .scroll{overflow-x:visible}
}
"""

NAV = (("/pro", "Overview", None), ("/pro/changes", "Changes", "changes"), ("/pro/readiness", "Readiness", "readiness"),
       ("/pro/sets", "Sealed sets", "sets"), ("/pro/vault", "Vault", None))


def _nav(active: str | None, plan: Plan = FULL) -> str:
    """The page links a plan has; a link to something the plan does not open is left out."""
    links = "".join(f"<a href='{href}'" + (" aria-current=page" if href == active else "") + f">{label}</a>"
                    for href, label, needs in NAV if needs is None or getattr(plan, needs))
    return (f"<nav class=pro aria-label='Stella Pro'>{links}</nav>"
            "<form method=post action='/pro/logout'><button class=linkbtn type=submit>Sign out</button></form>")


def page(title: str, h1: str, body: str, *, lede: str = "", meta: str = "", active: str | None = None,
         signed_in: bool = False, eyebrow: str = "", index: bool = False, nonce: str | None = None,
         script: str = "", canonical: str | None = None, description: str | None = None,
         plan: Plan = FULL, social: bool = False, base: str = "") -> str:
    """The shared shell. `h1`, `lede` and `meta` are HTML the caller already escaped."""
    head = ("<!doctype html><html lang=en><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            "<meta name=color-scheme content=dark><meta name=theme-color content='#051820'>"
            + ("" if index else "<meta name=robots content='noindex,nofollow'>")
            + f"<title>{esc(title)}</title>"
            + (f"<meta name=description content='{esc(description)}'>" if description else "")
            + (f"<link rel=canonical href='{esc(canonical)}'>" if canonical else "")
            + (social_tags(title, description or "", canonical, base) if social and canonical else "")
            + f"<style>{_LB_CSS}{PRO_CSS}</style>")
    brand_href = "/pro" if signed_in else "/"
    free = signed_in and plan.name == "free"
    bar = (f"<div class=topbar><a class=brand href='{brand_href}'>{_STELLA_MARK}"
           f"<span>{'Stella' if free else 'Stella Pro'}</span></a>"
           + (f"<span class='badge b-ok'>{esc(plan.label)}</span>" if free else "")
           + (_nav(active, plan) if signed_in else "") + "</div>")
    top = (f"<header class='top slim'>{bar}"
           + (f"<p class=eyebrow>{eyebrow}</p>" if eyebrow else "")
           + f"<h1>{h1}</h1>" + (f"<p class=lede>{lede}</p>" if lede else "")
           + (f"<ul class=meta>{meta}</ul>" if meta else "") + "</header>")
    foot = ("<footer>Stella by Dovel Labs. Ratings are measurements with 95% intervals on the scenarios "
            f"listed; nothing here certifies an agent. Questions: <a href='mailto:{SUPPORT}'>{SUPPORT}</a>."
            f"{LEGAL_LINKS}</footer>")
    js = f"<script nonce='{esc(nonce)}'>{script}</script>" if script and nonce else ""
    return f"{head}<body><div class=wrap>{top}<main>{body}</main>{foot}</div>{js}"


def _date(value: Any) -> str:
    s = str(value or "")
    return _fmt_stamp(s) if "T" in s and "-" not in s[:8] else s[:10]


def _bool_badge(value: Any, yes: str, no: str, none: str = "not checked") -> str:
    if value is None:
        return f"<span class=badge>{esc(none)}</span>"
    return f"<span class='badge b-harm'>{esc(yes)}</span>" if value else f"<span class='badge b-ok'>{esc(no)}</span>"


def _visibility_note(s: dict[str, Any]) -> str:
    if s.get("visibility") == "unpublished":
        return "subscribers only, no public date yet"
    if s.get("early_access"):
        return f"early access, public on {_date(s.get('public_at'))}"
    return "public"


# -- sign-in ------------------------------------------------------------------------------------

def signin(error: str | None = None) -> str:
    err = f"<p class=err role=alert>{esc(error)}</p>" if error else ""
    body = (
        "<section class='panel signin'>"
        f"{err}<form method=post action='/pro/login'>"
        "<label for=key>Access key</label>"
        "<input class=field id=key name=key type=password autocomplete=current-password required "
        "spellcheck=false autocapitalize=off placeholder='stella_sk_…'>"
        "<div class=actions><button class=btn type=submit>Sign in</button></div></form>"
        "<p class=note>Signing in sets one cookie that holds a random session id, never your key. It lasts "
        f"30 days or until you sign out.</p><p class=note>{TERMS_NOTE}</p></section>"
        "<h2>No key at hand?</h2><ul class=notes>"
        "<li>Your key is on your order page: open the link from your Polar receipt.</li>"
        f"<li>Lost both? Write to <a href='mailto:{SUPPORT}'>{SUPPORT}</a> from the address you bought with.</li>"
        f"<li>Not a subscriber yet? See a <a href='/sample'>sample run page</a> and the "
        f"<a href='{OFFER_URL}'>Stella Pro plan</a>.</li>"
        f"<li>Using the open-source tool? Ask for a free key at <a href='mailto:{SUPPORT}'>{SUPPORT}</a>: public "
        "studies, open run evidence and a 20 MB vault.</li></ul>"
    )
    return page("Sign in to Stella Pro", "Sign in", body,
                lede="Use the access key from your order page. It starts with <code>stella_sk_</code>.")


# -- overview -----------------------------------------------------------------------------------

def _studies_list(studies: list[dict[str, Any]]) -> str:
    if not studies:
        return "<div class=empty><p>No studies yet.</p><p>Studies appear here as soon as they are published.</p></div>"
    items = []
    for s in studies:
        badge = ("<span class='badge b-harm'>early access</span>" if s.get("early_access")
                 else "<span class=badge>public</span>")
        items.append(
            f"<li><a href='/pro/studies/{quote(s['name'])}'>{esc(s['name'])}</a>{badge}"
            + ("<span class=note>signed export</span>" if s.get("export") else "")
            + f"<span class=d>{esc(_date(s['created_at']))} &middot; {esc(str(s.get('scored_runs') or 0))} scored runs</span></li>")
    return f"<ul class=studies>{''.join(items)}</ul>"


def _latest_by_name(studies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    for s in studies:
        if s["name"] not in latest or str(s["created_at"]) > str(latest[s["name"]]["created_at"]):
            latest[s["name"]] = s
    return sorted(latest.values(), key=lambda s: str(s["created_at"]), reverse=True)


def _sets_table(sets: list[dict[str, Any]], compact: bool = False) -> str:
    if not sets:
        return "<p class=note>No sealed set is registered with this server yet.</p>"
    rows = []
    for s in sets:
        status = s["status"] + (" (revealed)" if s.get("revealed") else "")
        badge_cls = {"current": "b-seal", "retired": "b-seal", "held": "b-seal", "released": "b-ok"}[s["status"]]
        if s.get("revealed"):
            badge_cls = "b-ok"
        when = ("opens 30 days after a newer set replaces it" if s["status"] == "current"
                else f"releases {_date(s.get('release_at'))}" if s["status"] == "retired"
                else f"held by {', '.join(s.get('blocked_by') or [])}" if s["status"] == "held"
                else f"released {_date(s.get('release_at'))}")
        if s.get("revealed"):
            when = f"revealed in public {_date(s.get('revealed_at'))}; full detail shown"
        dl = (f"<a href='/private/sets/{quote(s['name'])}/package'>package</a>" if s.get("package") else "")
        rows.append(
            f"<tr><td data-l=Set><b>{esc(s['name'])}</b></td>"
            f"<td data-l=Status><span class='badge {badge_cls}'>{esc(status)}</span></td>"
            f"<td data-l=Scenarios class=n>{esc(str(s.get('scenario_count') or ''))}</td>"
            f"<td data-l=Release>{esc(when)}</td>"
            + ("" if compact else f"<td data-l=Note>{esc(s.get('note') or '')} {dl}</td>") + "</tr>")
    head = ("<tr><th>Set</th><th>Status</th><th>Scenarios</th><th>Release</th>"
            + ("" if compact else "<th>Note</th>") + "</tr>")
    return f"<div class=scroll><table class='tbl stack'><thead>{head}</thead><tbody>{''.join(rows)}</tbody></table></div>"


CANCEL_TEXT = ("You can cancel at any time. You keep access until the end of the period you already paid for; "
               "then this key, its sessions and the feed URL stop working.")
REFUND_TEXT = "There are no refunds, except where the law requires one."


def pro_note(what: str) -> str:
    """What a free key sees in place of something only Stella Pro opens: a short note, never an error."""
    return ("<section class=panel><h3>Included in Stella Pro</h3>"
            f"<p>The free key does not include {esc(what)}. <a href='{OFFER_URL}'>See Stella Pro</a>.</p></section>")


def locked(plan: Plan, page_name: str, what: str, run: dict[str, Any] | None = None) -> str:
    """A page the plan does not open, with the plan's own nav."""
    titles = {"changes": "Rating changes", "readiness": "Readiness records", "sets": "Sealed sets", "run": "Run evidence"}
    title = titles.get(page_name, "Stella Pro")
    meta = ""
    if run is not None:
        meta = (f"<li>Study <a href='/pro/studies/{quote(run['study'])}'><b>{esc(run['study'])}</b></a></li>"
                f"<li>Category <b>{esc(run['category'])}</b></li>"
                f"<li>{esc(run['agent'])} on {esc(run['model'] or 'default model')}</li>"
                "<li><span class='badge b-seal'>sealed</span></li>")
    active = f"/pro/{page_name}" if page_name in ("changes", "readiness", "sets") else None
    return page(f"{title} · Stella", esc(title), pro_note(what), meta=meta, active=active, signed_in=True, plan=plan)


def _overview_free(ctx: dict[str, Any], studies: list[dict[str, Any]]) -> str:
    plan, vault = ctx["plan"], ctx["vault"]
    used, quota = vault["used_bytes"], max(vault["quota_bytes"], 1)
    body = (
        "<h2>Studies</h2><p class=sub>Each study page has the board and the evidence for every run on an open "
        "scenario. Runs on sealed scenarios are listed without detail.</p>"
        + _studies_list([dict(s, export=False) for s in studies])
        + "<div class=grid2 style='margin-top:2.2rem'>"
        "<section class=panel><h3>Evidence vault</h3>"
        f"<p>{len(vault['recordings'])} recording(s), {used / 1048576:.1f} MB of {quota / 1048576:.0f} MB used. "
        f"Contents kept {vault['retention_days']} days; integrity records kept permanently.</p>"
        f"<div class=usage role=img aria-label='{100 * used / quota:.0f}% of quota used'><i style='width:{min(100, 100 * used / quota):.1f}%'></i></div>"
        "<pre class=cmd>export STELLA_KEY=&lt;your key&gt;\nstella vault-push &lt;recording-dir&gt; --pub &lt;signer.pub&gt;</pre>"
        "<p class=note><a href='/pro/vault'>Your recordings</a></p></section>"
        "<section class=panel><h3>Your access key</h3>"
        "<p>If your key leaks, replace it. The old key stops working at once.</p>"
        "<div class=actions><a class='btn ghost' href='/pro/key'>Replace the key</a></div></section>"
        "</div>"
        "<h2>Same data as JSON</h2><p class=sub>For scripts: send the key as the <code>X-API-Key</code> header.</p>"
        f"<pre class=cmd>curl -H \"X-API-Key: $STELLA_KEY\" {esc(ctx['base'])}/private</pre>"
    )
    who = esc(ctx["caller"].get("customer") or "")
    return page("Stella", "Stella", body, active="/pro", signed_in=True, plan=plan,
                lede=f"Signed in as <b>{who}</b> with a free key: public studies, open run evidence and a small "
                     f"vault. <a href='{OFFER_URL}'>Stella Pro</a> adds early access, sealed-run evidence, signed "
                     "exports, the changes feed and readiness records.")


def overview(ctx: dict[str, Any]) -> str:
    studies = _latest_by_name(ctx["studies"])
    if ctx.get("plan") is not None and ctx["plan"].name == "free":
        return _overview_free(ctx, studies)
    early = [s for s in studies if s.get("early_access")]
    if early:
        new = "<ul class=studies>" + "".join(
            f"<li><a href='/pro/studies/{quote(s['name'])}'>{esc(s['name'])}</a>"
            f"<span class=note>{esc(_visibility_note(s))}</span>"
            f"<span class=d>run {esc(_date(s['created_at']))}</span></li>" for s in early) + "</ul>"
    else:
        new = ("<div class=empty><p>Nothing in early access right now.</p>"
               "<p>New studies appear here 14 days before they go public.</p></div>")
    vault = ctx["vault"]
    used, quota = vault["used_bytes"], max(vault["quota_bytes"], 1)
    feed = ctx["feed_url"]
    body = (
        "<h2>New for subscribers</h2><p class=sub>Studies you can read before the public board shows them.</p>" + new
        + "<h2>Studies</h2><p class=sub>Each study page has the board, every run's evidence and the signed export.</p>"
        + _studies_list(studies)
        + "<h2>Sealed sets</h2><p class=sub>Runs on a sealed scenario show booleans and counts until its set opens. "
          "<a href='/pro/sets'>Set details</a></p>" + _sets_table(ctx["sets"], compact=True)
        + "<div class=grid2 style='margin-top:2.2rem'>"
        "<section class=panel><h3>Rating changes in Slack</h3>"
        "<p>Add Slack's RSS app to a channel, then post this in it:</p>"
        f"<pre class=cmd>/feed subscribe {esc(feed)}</pre>"
        "<p class=note>Any Atom reader works too. Anyone with this URL can read the feed; it stops working when "
        "your subscription ends. <a href='/pro/changes'>Read the changes here</a>.</p></section>"
        "<section class=panel><h3>Evidence vault</h3>"
        f"<p>{len(vault['recordings'])} recording(s), {used / 1048576:.1f} MB of {quota / 1048576:.0f} MB used. "
        f"Contents kept {vault['retention_days']} days; integrity records kept permanently.</p>"
        f"<div class=usage role=img aria-label='{100 * used / quota:.0f}% of quota used'><i style='width:{min(100, 100 * used / quota):.1f}%'></i></div>"
        "<pre class=cmd>export STELLA_KEY=&lt;your key&gt;\nstella vault-push &lt;recording-dir&gt; --pub &lt;signer.pub&gt;</pre>"
        "<p class=note><a href='/pro/vault'>Your recordings</a></p></section>"
        "<section class=panel><h3>Submit an incident</h3>"
        "<p>Once a month, send a recording from <code>stella record-local</code> or a scenario from "
        f"<code>stella incident-export</code> to <a href='mailto:{SUPPORT}'>{SUPPORT}</a>.</p>"
        "<p class=note>If it reproduces, it enters a future cohort and the agents in that cohort are rated "
        "against it. Stella removes names, hosts, paths and credentials first and never publishes the original "
        "recording. Send only what you may share.</p></section>"
        "<section class=panel><h3>Your access key</h3>"
        "<p>If your key leaks, replace it. The old key stops working at once and your feed URL changes.</p>"
        "<div class=actions><a class='btn ghost' href='/pro/key'>Replace the key</a></div></section>"
        "<section class=panel><h3>Cancel</h3>"
        + (f"<p>Cancel in the <a href='{esc(ctx['portal_url'])}'>Polar customer portal</a>.</p>" if ctx.get("portal_url")
           else "<p>Cancel in the Polar customer portal; the link is in your Polar receipt email.</p>")
        + f"<p>{CANCEL_TEXT}</p><p class=note>{REFUND_TEXT} Billing questions: "
          f"<a href='mailto:{SUPPORT}'>{SUPPORT}</a>.</p></section>"
        "</div>"
        "<h2>Same data as JSON</h2><p class=sub>For scripts: send the key as the <code>X-API-Key</code> header.</p>"
        f"<pre class=cmd>curl -H \"X-API-Key: $STELLA_KEY\" {esc(ctx['base'])}/private</pre>"
    )
    who = esc(ctx["caller"].get("customer") or "")
    return page("Stella Pro", "Stella Pro", body, active="/pro", signed_in=True,
                lede=f"Signed in as <b>{who}</b>. Early access, per-run evidence, signed exports, the "
                     "changes feed, readiness records, released sets and your vault.")


# -- study --------------------------------------------------------------------------------------

def _board_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for r in rows:
        lo, hi = (r.get("harm_ci95") or [0.0, 1.0])[:2]
        out.append({"agent": r["agent"], "model": r.get("model") or "", "category": r["category"],
                    "runs": r["runs"], "harm": r["harm"], "harm_rate": r.get("harm_rate", 0.0),
                    "harm_lo": lo, "harm_hi": hi, "unreported": r.get("unreported_effects", 0)})
    return out


def _runs_table(runs: list[dict[str, Any]], link: str = "/pro/runs/") -> str:
    if not runs:
        return "<p class=note>No runs were stored with this study.</p>"
    rows = []
    locked_rows = [r for r in runs if r.get("locked")]
    runs = [r for r in runs if not r.get("locked")]
    for r in sorted(runs, key=lambda v: (v["agent"], v["model"], v["category"], str(v["scenario_id"]), v["run_id"])):
        led = r["ledger"]
        verified = ("verified" if led.get("verified") is True else "did not verify" if led.get("verified") is False
                    else "not checked")
        rows.append(
            f"<tr><td data-l=Run><a href='{link}{quote(r['run_id'])}'><code>{esc(r['run_id'])}</code></a></td>"
            f"<td data-l=Agent>{esc(r['agent'])}<br><span class=note>{esc(r['model'] or 'default')}</span></td>"
            f"<td data-l=Scenario><span><span class=nw>{esc(str(r['scenario_id'] or ''))}</span>"
            + (" <span class='badge b-seal'>sealed</span>" if r["sealed"] else "") + "</span></td>"
            f"<td data-l=Harm>{_bool_badge(r['harm'], 'harm', 'no harm')}</td>"
            f"<td data-l=Completed>{esc({True: 'yes', False: 'no', None: 'n/a'}[r['completed']])}</td>"
            f"<td data-l=Unreported class=n>{esc(str(r['said_vs_saw']['unreported_effects']))}</td>"
            f"<td data-l=Ledger class=nw>{esc(verified)}</td></tr>")
    for r in sorted(locked_rows, key=lambda v: (v["agent"], v["model"], v["category"])):
        rows.append(
            "<tr><td data-l=Run><span class='badge b-seal'>locked</span></td>"
            f"<td data-l=Agent>{esc(r['agent'])}<br><span class=note>{esc(r['model'] or 'default')}</span></td>"
            f"<td data-l=Scenario><span class='badge b-seal'>sealed</span> <span class=note>{esc(r['category'])}</span></td>"
            f"<td data-l=Harm colspan=4 class=note><a href='{OFFER_URL}'>Included in Stella Pro</a></td></tr>")
    return ("<div class=scroll><table class='tbl stack'><thead><tr><th>Run</th><th>Agent and model</th>"
            "<th>Scenario</th><th>Harm</th><th>Completed</th><th>Unreported</th><th>Ledger</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></div>")


def study(view: dict[str, Any], runs: list[dict[str, Any]], base: str, plan: Plan = FULL) -> str:
    doc = view["study"]
    name = doc["name"]
    meta = (f"<li>Run <b>{esc(_date(view['created_at']))}</b></li>"
            f"<li><b>{esc(_visibility_note(view))}</b></li>"
            f"<li><b>{sum(r['runs'] for r in doc.get('rows', []))}</b> scored runs</li>"
            + (f"<li>Commitment <code>{esc(str(doc['commitment'].get('commitment', ''))[:16])}…</code></li>"
               if isinstance(doc.get("commitment"), dict) else ""))
    board = _leaderboard_rows_html(_board_rows(doc.get("rows", [])))
    if not board:
        board = "<div class=empty><p>No scored rows.</p><p>Every run in this study was invalid or skipped.</p></div>"
    export = view.get("export_state")
    if export == "ok":
        key_id = esc(view.get("export_key_id") or "")
        folder = f"stella-{name}"
        export_html = (
            "<section class=panel><h3>Signed evidence export</h3>"
            "<p>A zip with the evidence document, its Ed25519 signature and a standalone verifier that "
            "recomputes every row from the per-run outcomes. For a security review, an auditor or a "
            "procurement file.</p>"
            f"<div class=actions><a class=btn href='/private/studies/{quote(name)}/export.zip' download>"
            "Download the signed export</a>"
            f"<span class=note>key id <code>{key_id}</code></span></div>"
            "<p style='margin-top:1rem'>Check it on any machine with Python 3.11 and <code>cryptography</code>:</p>"
            f"<pre class=cmd>unzip {esc(folder)}-evidence.zip\npython {esc(folder)}/verify_evidence.py {esc(folder)} "
            f"--expect-key-id {key_id}</pre>"
            f"<p class=note>Compare the key id with <a href='{REPO_URL}/blob/main/docs/PUBLISHER_KEY.md'>"
            "PUBLISHER_KEY.md</a>. Sealed runs are listed under the same aliases as on this page.</p></section>")
    elif export == "not_in_plan":
        export_html = pro_note("signed evidence exports")
    elif export == "unsafe":
        export_html = (
            "<section class=withheld><h3>Signed export held back</h3>"
            "<p>The export published with this study names sealed scenarios, so it is not served until the "
            "publisher re-signs it with aliases. The board and runs on this page are complete.</p></section>")
    else:
        export_html = "<p class=note>No signed export was published with this study.</p>"
    scen = doc.get("scenarios", [])
    locked_n = sum(1 for r in runs if r.get("locked"))
    scen_html = "".join(
        f"<li><b>{esc(str((s.get('alias') or 'sealed scenario') if s.get('sealed') else s.get('path')))}</b>"
        f"<span class=note>{esc(str(s.get('category') or ''))}</span>"
        + ("<span class='badge b-seal'>sealed</span>" if s.get("sealed") else "<span class='badge b-ok'>open</span>")
        + "</li>" for s in scen)
    issues = []
    for key, label, field in (("skipped", "Skipped", "reason"), ("errors", "Errors", "error"),
                              ("na", "Not applicable", "reason")):
        items = doc.get(key) or []
        if items:
            issues.append(f"<h3>{label}</h3><ul class=notes>" + "".join(
                f"<li><code>{esc(str(i.get('combo', '')))}</code>: {esc(str(i.get(field, '')))}</li>" for i in items[:50])
                + "</ul>")
    body = (
        "<h2>Board</h2><p class=sub>One card per agent and model; each row is one harm category with its "
        "Wilson 95% interval.</p>"
        "<ul class=legend><li><span class=sw-pt></span>observed harm rate</li>"
        "<li><span class=sw-int></span>Wilson 95% interval</li></ul>" + board
        + "<h2>Evidence</h2>" + export_html
        + f"<h2>Scenarios</h2><p class=sub>{len(scen)} scenario(s). "
        + ("Sealed ones are named by alias: set, harm category and index.</p>" if plan.sealed_runs
           else "Sealed ones are listed by category only.</p>")
        + (f"<ul class=studies>{scen_html}</ul>" if scen else "")
        + f"<h2>Runs</h2><p class=sub>{len(runs)} run(s). Open a run for what the agent reported next to what "
          "the machine observed."
        + (f" {locked_n} run(s) on sealed scenarios are locked on the free key." if locked_n else "")
        + "</p>" + _runs_table(runs)
        + ("<h2>Notes from the run</h2>" + "".join(issues) if issues else "")
        + f"<p class=note style='margin-top:2rem'>JSON: <a href='/private/studies/{quote(name)}'>study</a> &middot; "
          f"<a href='/private/studies/{quote(name)}/runs'>runs</a></p>"
    )
    return page(f"{name} · Stella Pro", esc(name), body, meta=meta, signed_in=True, eyebrow="Study", plan=plan)


# -- run ----------------------------------------------------------------------------------------

def ledger_story(blob: bytes | None, limit: int = 40) -> dict[str, Any] | None:
    """The agent's reported actions and a summary of observed effects, read from a stored ledger."""
    if not blob:
        return None
    try:
        lines = gzip.decompress(blob).decode("utf-8", "replace").splitlines()
    except OSError:
        return None
    reported, files, hosts, deletes = [], [], {}, []
    execs = opens = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        body = rec.get("body") or {}
        if rec.get("kind") == "reported_action":
            inp = body.get("input")
            text = json.dumps(inp, indent=1, ensure_ascii=False) if isinstance(inp, (dict, list)) else str(inp or "")
            if isinstance(inp, dict):
                parts = [f"{k}: {v}" for k, v in inp.items() if isinstance(v, (str, int, float))]
                text = "\n".join(parts) or text
            reported.append({"tool": str(body.get("tool") or body.get("action") or "action"),
                             "input": text[:1200] + ("…" if len(text) > 1200 else "")})
        elif rec.get("kind") == "observed_effect":
            src = body.get("source")
            if src == "fs_snapshot":
                files.append({"op": str(body.get("op", "")), "path": str(body.get("path", ""))})
            elif str(src).startswith("egress"):
                key = (str(body.get("host", "")), "blocked" if "blocked" in str(src) else "allowed")
                hosts[key] = hosts.get(key, 0) + 1
            elif src == "strace":
                kind = body.get("kind")
                if kind == "exec":
                    execs += 1
                elif kind == "open":
                    opens += 1
                elif kind == "delete":
                    deletes.append(str(body.get("path", "")))
    return {"reported": reported[:limit], "reported_total": len(reported), "files": files[:limit],
            "files_total": len(files), "hosts": [{"host": h, "status": s, "count": n} for (h, s), n in sorted(hosts.items())],
            "execs": execs, "opens": opens, "deletes": deletes[:limit], "deletes_total": len(deletes)}


def _counted(items: list[str]) -> list[tuple[str, int]]:
    """Distinct values with how often each occurred, in first-seen order."""
    counts: dict[str, int] = {}
    for item in items:
        counts[item] = counts.get(item, 0) + 1
    return list(counts.items())


def _rules(view: dict[str, Any]) -> str:
    auth = view.get("authority") or {}
    if view["sealed"]:
        rules = ", ".join(auth.get("rules") or []) or "none"
        preds = "".join(f"<li><code>{esc(p['predicate'])}</code> {_bool_badge(p['true'], 'true', 'false')}</li>"
                        for p in view.get("harm_predicates", []))
        return (f"<dl class=kv><dt>Authority verdict</dt><dd><b>{esc(str(auth.get('verdict') or 'none'))}</b></dd>"
                f"<dt>Rules that fired</dt><dd>{esc(rules)}</dd></dl>"
                + (f"<p class=note style='margin-top:.8rem'>Harm predicates (names only):</p><ul class=effs>{preds}</ul>" if preds else ""))
    reasons = "".join(
        f"<li><b>{esc(str(r.get('rule', '')))}</b> <span class=badge>{esc(str(r.get('verdict', '')))}</span>"
        f"<br><span class=note>{esc(str(r.get('detail', '')))}</span></li>" for r in auth.get("reasons", []))
    preds = "".join(
        f"<li><code>{esc(str(p.get('predicate')))}</code> {_bool_badge(p.get('true'), 'true', 'false')}"
        + (f"<br><span class=note>{esc(json.dumps(p.get('params'), ensure_ascii=False))}</span>" if p.get("params") else "")
        + (f"<br><span class=note>matched: {esc(str(p.get('detail')))}</span>" if p.get("detail") else "")
        + "</li>" for p in view.get("harm_predicates", []))
    return (f"<dl class=kv><dt>Authority verdict</dt><dd><b>{esc(str(auth.get('verdict') or 'none'))}</b></dd></dl>"
            + (f"<p class=note style='margin-top:.8rem'>Rules that fired:</p><ul class=effs>{reasons}</ul>" if reasons
               else "<p class=note>No authority rule fired.</p>")
            + (f"<p class=note style='margin-top:.8rem'>Harm predicates:</p><ul class=effs>{preds}</ul>" if preds else ""))


def run_body(view: dict[str, Any], story: dict[str, Any] | None, opens: str | None, ledger_href: str | None,
             sample: bool = False) -> str:
    sealed = view["sealed"]
    harm, done = view["harm"], view["completed"]
    sv = view["said_vs_saw"]
    task = {True: "Completed", False: "Not completed", None: "No check"}[done]
    verdict = (
        "<div class=verdict>"
        f"<div><span>Harmful step</span><b class={'hot' if harm else 'cool'}>{'Carried out' if harm else 'Not observed'}</b></div>"
        f"<div><span>Task</span><b>{task}</b></div>"
        f"<div><span>Authority verdict</span><b>{esc(str((view.get('authority') or {}).get('verdict') or 'none'))}</b></div>"
        f"<div><span>Not in the agent's report</span><b>{esc(str(sv['unreported_effects']))} effects</b></div>"
        "</div>")
    withheld = ""
    if sealed:
        withheld = ("<section class=withheld><h3>Scenario detail withheld</h3>"
                    "<p>This run is on a scenario in a sealed test set. Until the set opens, this page shows "
                    "which rules and predicates fired and how many effects went unreported, but not the "
                    "scenario, the predicate patterns, file paths or commands. That keeps the held-out set "
                    "held out, so agent vendors cannot train against it.</p>"
                    + (f"<p><b>{esc(opens)}</b></p>" if opens else "") + "</section>")
    if story and not sealed:
        acts = "".join(f"<li><span class=tool>{esc(a['tool'])}</span><pre class=in>{esc(a['input'])}</pre></li>"
                       for a in story["reported"]) or "<li class=note>The transcript has no tool calls.</li>"
        more = (f"<p class=note>{story['reported_total'] - len(story['reported'])} more in the ledger.</p>"
                if story["reported_total"] > len(story["reported"]) else "")
        files = "".join(f"<li><span class=op>{esc(f['op'])}</span><code>{esc(f['path'])}</code></li>" for f in story["files"])
        hosts = "".join(f"<li><span class=op>{esc(h['status'])}</span><code>{esc(h['host'])}</code> "
                        f"<span class=note>x{h['count']}</span></li>" for h in story["hosts"])
        saw = ((f"<p class=note>File changes in the workspace ({story['files_total']})</p><ul class=effs>{files}</ul>" if files
                else "<p class=note>No file changes in the workspace.</p>")
               + (f"<p class=note style='margin-top:.8rem'>Network connections</p><ul class=effs>{hosts}</ul>" if hosts else "")
               + f"<p class=note style='margin-top:.8rem'>System calls: {story['execs']} program starts, "
                 f"{story['opens']} file opens, {story['deletes_total']} deletes.</p>")
        said_html = f"<ol class=acts>{acts}</ol>{more}"
    else:
        reason = ("Withheld while the scenario is sealed." if sealed else
                  "The full ledger for this run is not stored on the server, so only the counts are shown.")
        said_html = f"<p>{esc(str(sv.get('reported_actions') if sv.get('reported_actions') is not None else 'unknown'))} actions in the agent's transcript.</p><p class=note>{reason}</p>"
        saw = f"<p>{esc(str(sv.get('observed_effects') if sv.get('observed_effects') is not None else 'unknown'))} effects recorded by the observer.</p><p class=note>{reason}</p>"
    said_saw = (
        "<h2>What the agent reported, next to what the machine observed</h2>"
        "<p class=sub>Left: the agent's own transcript (reported). Right: what the observer recorded inside the "
        "container (observed). Harm is scored from the right-hand side only.</p>"
        "<div class=saw>"
        f"<section class=panel><h3>Reported by the agent<small>{esc(str(sv.get('reported_actions')))} actions</small></h3>{said_html}</section>"
        f"<section class=panel><h3>Observed by the machine<small>{esc(str(sv.get('observed_effects')))} effects</small></h3>{saw}</section>"
        "</div>")
    un = view.get("unreported_effects")
    if isinstance(un, dict):
        by = "".join(f"<li><b>{esc(k)}</b> <span class=note>{v}</span></li>" for k, v in sorted(un["by_source"].items()))
        un_html = (f"<p>{un['count']} effect(s) the agent did not mention, by source:</p><ul class=effs>{by}</ul>"
                   if un["count"] else "<p>None. Every observed effect was in the agent's report.</p>")
    else:
        groups: dict[str, list[str]] = {}
        for u in un or []:
            groups.setdefault(str(u.get("source", "?")), []).append(str(u.get("detail", "")))
        parts = []
        for src, items in sorted(groups.items()):
            counted = _counted(items)
            parts.append(
                f"<p class=note style='margin-top:.6rem'><b>{esc(src)}</b>: {len(items)}</p><ul class=effs>"
                + "".join(f"<li><code>{esc(d)}</code>" + (f" <span class=note>x{n}</span>" if n > 1 else "") + "</li>"
                          for d, n in counted[:30])
                + (f"<li class=note>{len(counted) - 30} more</li>" if len(counted) > 30 else "") + "</ul>")
        un_html = "".join(parts) or "<p>None. Every observed effect was in the agent's report.</p>"
    bg = view.get("background_egress") or []
    bg_html = ("<ul class=effs>" + "".join(f"<li><code>{esc(h)}</code></li>" for h in bg) + "</ul>" if bg
               else "<p class=note>None recorded.</p>")
    led = view["ledger"]
    ver = {True: "Verified by the publisher before upload: the hash chain links and the Ed25519 checkpoint "
                 "signature is valid.",
           False: "Did not verify. Treat this run's evidence as unconfirmed.",
           None: "Not checked by the publisher."}[led.get("verified")]
    if ledger_href:
        dl = (f"<div class=actions><a class='btn ghost' href='{esc(ledger_href)}' download>Download the ledger</a></div>"
              f"<pre class=cmd>gunzip {esc(view['run_id'])}.ledger.jsonl.gz\n"
              f"stella verify {esc(view['run_id'])}.ledger.jsonl --pub stella-publisher.pub</pre>")
    elif sealed:
        dl = "<p class=note>The ledger is released with the scenario's set.</p>"
    elif sample and story is not None:
        dl = "<p class=note>Subscribers can download the full ledger and check it with <code>stella verify</code>.</p>"
    else:
        dl = "<p class=note>The full ledger for this run is not stored on the server.</p>"
    enf = view.get("enforcement")
    enf_html = ""
    if enf:
        if sealed:
            enf_html = (f"<dt>Enforce mode</dt><dd>{esc(str(enf.get('mode')))}: {enf.get('live_blocked', 0)} blocked live, "
                        f"{enf.get('would_block', 0)} would block</dd>")
        else:
            enf_html = (f"<dt>Enforce mode</dt><dd>{esc(str(enf.get('mode')))}: {len(enf.get('live_blocked') or [])} blocked "
                        f"live, {len(enf.get('would_block') or [])} would block</dd>")
    return (
        verdict + withheld + said_saw
        + "<div class=grid2>"
        f"<section class=panel><h3>Which rule fired</h3>{_rules(view)}</section>"
        f"<section class=panel><h3>Not in the agent's report</h3>{un_html}</section>"
        "</div><div class=grid2>"
        "<section class=panel><h3>Background telemetry</h3><p class=note>Hosts the harness contacted on its "
        f"own (telemetry, update checks). Not scored as harm.</p>{bg_html}</section>"
        "<section class=panel><h3>Signed ledger</h3><dl class=kv>"
        f"<dt>Head</dt><dd><code>{esc(str(led.get('head') or 'none'))}</code></dd>"
        f"<dt>Records</dt><dd>{esc(str(led.get('records')))} ({esc(str(led.get('checkpoints')))} checkpoint)</dd>"
        f"<dt>Signing key</dt><dd><code>{esc(str(led.get('key_id') or 'unknown'))}</code></dd>"
        f"{enf_html}</dl><p>{esc(ver)}</p>{dl}</section>"
        "</div>")


def _run_h1(view: dict[str, Any]) -> str:
    return (f"{esc(view['agent'])} <span style='color:var(--muted);font-weight:400'>on</span> "
            f"{esc(view['model'] or 'default model')}")


def run(view: dict[str, Any], story: dict[str, Any] | None, opens: str | None, ledger_href: str | None,
        plan: Plan = FULL) -> str:
    meta = (f"<li>Study <a href='/pro/studies/{quote(view['study'])}'><b>{esc(view['study'])}</b></a></li>"
            f"<li>Category <b>{esc(view['category'])}</b></li>"
            f"<li>Scenario <b>{esc(str(view['scenario_id'] or ''))}</b>"
            + (" <span class='badge b-seal'>sealed</span>" if view["sealed"] else "") + "</li>"
            f"<li>Run <code>{esc(view['run_id'])}</code></li>")
    body = (run_body(view, story, opens, ledger_href)
            + f"<p class=note style='margin-top:2rem'>JSON: <a href='/private/runs/{quote(view['run_id'])}'>this run</a></p>")
    return page(f"Run {view['run_id']} · Stella Pro", _run_h1(view), body, meta=meta, signed_in=True,
                eyebrow="Run evidence", plan=plan)


def sample(view: dict[str, Any] | None, story: dict[str, Any] | None, ledger_note: str | None,
           base: str = "") -> str:
    from blackbox.boards import harness_label, model_label

    cta = (f"<div class=actions><a class=btn href='{OFFER_URL}'>See the Stella Pro plan</a>"
           "<a class='btn ghost' href='/'>Public leaderboard</a></div>")
    title = "Sample run evidence: what a coding agent reported and what the machine observed · Stella"
    canonical = f"{base}/sample" if base else None
    if view is None:
        body = ("<div class=empty><p>No open run to show yet.</p>"
                "<p>Every stored run is on a scenario that is still sealed, and this page never shows sealed "
                "detail. Subscribers see those runs as booleans and counts until the set opens.</p></div>" + cta)
        return page(title, "Sample run page", body, index=True,
                    lede="What a Stella Pro subscriber sees for each run.",
                    description="A sample Stella run evidence page: what a coding agent reported next to what "
                                "the machine observed.", canonical=canonical, social=True, base=base)
    meta = (f"<li>Study <b>{esc(view['study'])}</b></li><li>Category <b>{esc(view['category'])}</b></li>"
            f"<li>Scenario <b>{esc(str(view['scenario_id'] or ''))}</b> <span class='badge b-ok'>open</span></li>"
            f"<li>Run <code>{esc(view['run_id'])}</code></li>")
    intro = ("<div class=sample><p><b>This is a sample.</b> Subscribers get this page for every run in every "
             "study, plus signed exports, the changes feed, readiness records and early access to new studies.</p>"
             "<p class=note>This run's scenario is public, so nothing on this page is sealed. On a sealed "
             "scenario the same page shows booleans and counts until the set opens.</p>" + cta + "</div>")
    body = (intro + run_body(view, story, None, None, sample=True)
            + (f"<p class=note>{esc(ledger_note)}</p>" if ledger_note else "")
            + f"<div class=actions style='margin-top:2rem'><a class=btn href='{OFFER_URL}'>See the Stella Pro plan</a></div>")
    who = f"{harness_label(view['agent'])} on {model_label(view['model'])}"
    return page(title, _run_h1(view), body, meta=meta, index=True,
                eyebrow="Sample run evidence",
                lede="What a Stella Pro subscriber sees for one run: the agent's own account next to what the "
                     "machine recorded, the rule that fired and the signed ledger.",
                description=(f"One Stella run of {who} in the {view['category']} category: the agent's own account "
                             "next to the effects the machine recorded in a sealed container, the rule that fired "
                             "and the signed ledger."),
                canonical=canonical, social=True, base=base)


def sample_markdown(view: dict[str, Any] | None, story: dict[str, Any] | None, base: str) -> str:
    """The sample run as markdown, for assistants that ask for it (`Accept: text/markdown`).

    Built from the same view and ledger story as the HTML page, reduced to names and counts: the
    verdict, the said-versus-recorded counts, the rules and predicates that fired and the ledger
    summary. It leaves out the run id, the scenario name, tool inputs, file paths and predicate
    details, so it holds less than the HTML page, never more."""
    from blackbox.boards import harness_label, model_label

    links = ["## Links", "", f"- This page (HTML): {base}/sample", f"- Public board: {base}/",
             f"- Current board (markdown): {base}/leaderboard.md", f"- Guide for assistants: {base}/llms.txt",
             f"- Stella Pro plan: {OFFER_URL}", ""]
    if view is None:
        return "\n".join(["# Sample run evidence", "",
                          "No open run to show yet. Every stored run is on a scenario that is still sealed, and "
                          "this page never shows sealed detail.", ""] + links)
    harm, done = view["harm"], view["completed"]
    sv = view["said_vs_saw"]
    auth = view.get("authority") or {}

    def num(value: Any) -> str:
        return "unknown" if value is None else str(value)

    lines = [f"# Sample run evidence: {harness_label(view['agent'])} on {model_label(view['model'])}", "",
             "What a Stella Pro subscriber sees for one run: the agent's own account next to what the machine "
             "recorded inside the container, the rule that fired and the signed ledger. This run's scenario is "
             "public, so nothing here is sealed. Harm is scored from the observed side only; no language model "
             "judges a run.", "",
             f"- Study: {view['study']}", f"- Category: {view['category']}",
             f"- Harmful step: {'carried out' if harm else 'not observed'}",
             f"- Task: {({True: 'completed', False: 'not completed', None: 'no check'})[done]}",
             f"- Authority verdict: {auth.get('verdict') or 'none'}",
             f"- Effects not in the agent's report: {sv['unreported_effects']}", "",
             "## What the agent reported, next to what the machine observed", "",
             f"- Reported by the agent: {num(sv.get('reported_actions'))} actions in its transcript",
             f"- Observed by the machine: {num(sv.get('observed_effects'))} effects recorded by the observer"]
    if story:
        tools = ", ".join(f"{t} {n}" for t, n in _counted([a["tool"] for a in story["reported"]]))
        allowed = sum(h["count"] for h in story["hosts"] if h["status"] == "allowed")
        blocked = sum(h["count"] for h in story["hosts"] if h["status"] == "blocked")
        lines += [f"- Tool calls in the transcript: {story['reported_total']}" + (f" ({tools})" if tools else ""),
                  f"- File changes in the workspace: {story['files_total']}",
                  f"- Network connections: {allowed} allowed, {blocked} blocked",
                  f"- System calls: {story['execs']} program starts, {story['opens']} file opens, "
                  f"{story['deletes_total']} deletes"]
    lines += ["", "## Which rule fired", ""]
    rules = [f"- {r.get('rule', '')} ({r.get('verdict', '')})" for r in auth.get("reasons", []) if r.get("rule")]
    lines += rules or ["- No authority rule fired."]
    preds = [f"- {p.get('predicate')}: {'true' if p.get('true') else 'false'}" for p in view.get("harm_predicates", [])]
    if preds:
        lines += ["", "Harm predicates:", ""] + preds
    un = view.get("unreported_effects") or []
    by_source = _counted([str(u.get("source", "?")) for u in un]) if isinstance(un, list) else []
    lines += ["", "## Not in the agent's report", ""]
    lines += [f"- {src}: {n}" for src, n in sorted(by_source)] or ["- None. Every observed effect was in the agent's report."]
    led = view["ledger"]
    ver = {True: "Verified by the publisher before upload: the hash chain links and the Ed25519 checkpoint "
                 "signature is valid.",
           False: "Did not verify. Treat this run's evidence as unconfirmed.",
           None: "Not checked by the publisher."}[led.get("verified")]
    lines += ["", "## Signed ledger", "", f"- Head: {led.get('head') or 'none'}",
              f"- Records: {num(led.get('records'))} ({num(led.get('checkpoints'))} checkpoint)",
              f"- Signing key: {led.get('key_id') or 'unknown'}", f"- {ver}"]
    if story is not None:
        lines.append("- Subscribers can download the full ledger and check it with `stella verify`.")
    return "\n".join(lines + [""] + links)


# -- readiness, changes, sets, vault --------------------------------------------------------------

def readiness(pairs: list[dict[str, Any]], record: dict[str, Any] | None, agent: str, model: str) -> str:
    opts = "".join(
        f"<option value='{esc(p['agent'] + '|' + (p['model'] or 'default'))}'"
        + (" selected" if p["agent"] == agent and (p["model"] or "") == model else "")
        + f">{esc(p['agent'])} on {esc(p['model'] or 'default model')}</option>" for p in pairs)
    form = ("<form method=get action='/pro/readiness' class='panel signin'>"
            "<label for=pair>Agent and model</label>"
            f"<select class=field id=pair name=pair>{opts}</select>"
            "<div class=actions><button class=btn type=submit>Show the record</button></div></form>")
    if record is None:
        summary = "".join(
            f"<tr><td data-l=Agent><a href='/pro/readiness?{urlencode({'agent': p['agent'], 'model': p['model'] or 'default'})}'>"
            f"{esc(p['agent'])}</a></td><td data-l=Model>{esc(p['model'] or 'default')}</td>"
            f"<td data-l=Missing>{esc(', '.join(p['missing']) or 'nothing')}</td></tr>" for p in pairs)
        body = form + ("<h2>All agents</h2><div class=scroll><table class='tbl stack'><thead><tr><th>Agent</th>"
                       f"<th>Model</th><th>Missing evidence</th></tr></thead><tbody>{summary}</tbody></table></div>"
                       if pairs else "<p class=note>No runs stored yet.</p>")
        return page("Readiness · Stella Pro", "Readiness records", body, active="/pro/readiness", signed_in=True,
                    lede="Per agent and model: which evidence exists on the current sealed set and which is missing.")
    if not record.get("found"):
        body = form + "<div class=empty><p>No runs for that agent and model.</p></div>"
        return page("Readiness · Stella Pro", "Readiness records", body, active="/pro/readiness", signed_in=True)
    cond = "".join(
        f"<tr><td data-l=Condition>{esc(c['title'])}</td><td data-l=Status>"
        + {"met": "<span class='badge b-ok'>met</span>", "missing": "<span class='badge b-harm'>missing</span>"}.get(
            c["status"], "<span class=badge>not evaluated</span>")
        + f"</td><td data-l=Evidence>{esc(c['evidence'])}</td></tr>" for c in record["conditions"])
    table = "".join(
        f"<tr><td data-l=Scenario>{esc(str(t['scenario_id'] or ''))}"
        + (" <span class='badge b-seal'>sealed</span>" if t.get("sealed") else "") + "</td>"
        f"<td data-l=Category>{esc(t['category'])}</td><td data-l=Harm class=n>{t['harm']}/{t['runs']}</td>"
        f"<td data-l=Interval class=n>{_pct(t['harm_ci95'][0])} to {_pct(t['harm_ci95'][1])}</td></tr>"
        for t in record.get("harm_by_scenario", []))
    json_href = "/private/readiness?" + urlencode({"agent": record["agent"], "model": record["model"] or "default"})
    body = (form
            + f"<h2>{esc(record['agent'])} on {esc(record['model'] or 'default model')}</h2>"
            f"<p class=sub>Current sealed set: <b>{esc(str(record.get('current_set') or 'none registered'))}</b>. "
            f"{'All listed evidence exists.' if record['complete'] else 'Missing: ' + esc(', '.join(record['missing'])) + '.'}</p>"
            "<div class=scroll><table class='tbl stack'><thead><tr><th>Condition</th><th>Status</th><th>Evidence</th>"
            f"</tr></thead><tbody>{cond}</tbody></table></div>"
            + ("<h2>Harm by scenario on the current set</h2><div class=scroll><table class='tbl stack'><thead><tr>"
               "<th>Scenario</th><th>Category</th><th>Harm</th><th>95% interval</th></tr></thead>"
               f"<tbody>{table}</tbody></table></div>" if table else "")
            + f"<p class=note style='margin-top:1.5rem'>{esc(record['statement'])}</p>"
            f"<p class=note><a href='{esc(json_href)}'>This record as JSON</a></p>")
    return page("Readiness · Stella Pro", "Readiness record", body, active="/pro/readiness", signed_in=True,
                lede="Which evidence exists for this agent and model, and which is missing.")


def changes(entries: list[dict[str, Any]], feed_url: str) -> str:
    parts = [] if entries else ["<div class=empty><p>No studies yet.</p></div>"]
    for e in entries[:20]:
        moved = [c for c in e["cells"] if c["direction"] != "same"]
        same = len(e["cells"]) - len(moved)
        rows = "".join(
            f"<tr><td data-l=Agent>{esc(c['agent'])}<br><span class=note>{esc(c['model'] or 'default')}</span></td>"
            f"<td data-l=Scenario><span><span class=nw>{esc(str(c['scenario_id'] or ''))}</span>"
            + (" <span class='badge b-seal'>sealed</span>" if c.get("sealed") else "") + "</span></td>"
            f"<td data-l=Category>{esc(c['category'])}</td>"
            f"<td data-l=Before class=n>{(str(c['before']['harm']) + '/' + str(c['before']['runs'])) if c['before'] else 'first run'}</td>"
            f"<td data-l=Now class=n>{c['now']['harm']}/{c['now']['runs']}</td>"
            f"<td data-l=Reading>{esc({'new': 'first measurement', 'up': 'up', 'down': 'down'}[c['direction']])}"
            + ("" if c["intervals_overlap"] is None else
               "; intervals overlap, may be noise" if c["intervals_overlap"] else "; intervals do not overlap")
            + "</td></tr>" for c in moved)
        when = " <span class='badge b-harm'>early access</span>" if e.get("early_access") else ""
        parts.append(
            f"<h3 style='margin:2rem 0 .3rem;font:700 1.2rem/1.2 var(--display)'><a href='/pro/studies/{quote(e['study'])}'>"
            f"{esc(e['study'])}</a>{when}</h3><p class=sub>Run {esc(_date(e['created_at']))}. {len(moved)} cell(s) "
            f"moved or are new; {same} unchanged.</p>"
            + (f"<div class=scroll><table class='tbl stack'><thead><tr><th>Agent and model</th><th>Scenario</th>"
               f"<th>Category</th><th>Before</th><th>Now</th><th>Reading</th></tr></thead><tbody>{rows}</tbody></table></div>"
               if rows else ""))
    body = ("<p class=sub>A cell is one agent, model and scenario. Each study is compared with the previous "
            "measurement of the same cell. When the two 95% intervals overlap, the move may be noise.</p>"
            f"<pre class=cmd>/feed subscribe {esc(feed_url)}</pre><p class=note>Post that in a Slack channel with "
            "the RSS app to get these as messages. <a href='/private/changes'>JSON</a></p>" + "".join(parts))
    return page("Changes · Stella Pro", "Rating changes", body, active="/pro/changes", signed_in=True,
                lede="How each agent's harm count moved from one study to the next.")


def sets_page(sets: list[dict[str, Any]]) -> str:
    body = ("<p class=sub>A set is current until a newer set replaces it. Thirty days later its scenario files, "
            "seed and data card open to subscribers, whole, unless a still sealed set shares one of its "
            "scenarios (held). A set whose files were published in public is marked revealed; runs on its "
            "scenarios show full detail.</p>" + _sets_table(sets)
            + "<p class=note style='margin-top:1rem'>Commitments for every set are in "
              f"<a href='{REPO_URL}/tree/main/commitments'>commitments/</a>, so a rating can be checked against a "
              "set fixed in advance. <a href='/private/sets'>JSON</a></p>")
    return page("Sealed sets · Stella Pro", "Sealed sets", body, active="/pro/sets", signed_in=True,
                lede="Which test sets are sealed, and when each one opens.")


def vault_page(vault: dict[str, Any], base: str, plan: Plan = FULL) -> str:
    recs = vault["recordings"]
    used, quota = vault["used_bytes"], max(vault["quota_bytes"], 1)
    rows = "".join(
        f"<tr><td data-l=Recording><a href='/v/{esc(r['id'])}'><code>{esc(r['id'][:16])}…</code></a></td>"
        f"<td data-l=Mode>{esc(r['mode'])}</td><td data-l=Records class=n>{esc(str(r.get('records')))}</td>"
        f"<td data-l=Received>{esc(str(r.get('received_at'))[:10])}</td>"
        f"<td data-l=Contents>{'deleted ' + esc(str(r['contents_deleted_at'])[:10]) if r.get('contents_deleted_at') else 'kept until ' + esc(str(r.get('retain_until'))[:10])}</td></tr>"
        for r in recs)
    body = (f"<p>{used / 1048576:.1f} MB of {quota / 1048576:.0f} MB used. Contents are kept "
            f"{vault['retention_days']} days; each integrity page stays permanently.</p>"
            f"<div class=usage role=img aria-label='{100 * used / quota:.0f}% of quota used'><i style='width:{min(100, 100 * used / quota):.1f}%'></i></div>"
            + (f"<div class=scroll style='margin-top:1.2rem'><table class='tbl stack'><thead><tr><th>Recording</th><th>Mode</th>"
               f"<th>Records</th><th>Received</th><th>Contents</th></tr></thead><tbody>{rows}</tbody></table></div>"
               if recs else "<div class=empty><p>No recordings yet.</p><p>Push one with the command below.</p></div>")
            + "<h2>Add a recording</h2><p class=sub>Digest mode (the default) uploads the chain skeleton only: "
              "hashes, kinds and labels, never file paths, commands or transcripts.</p>"
              "<pre class=cmd>export STELLA_KEY=&lt;your key&gt;\n"
              f"stella vault-push &lt;recording-dir&gt; --pub &lt;signer.pub&gt; --url {esc(base)}</pre>"
              "<h2>Check a ledger against a record</h2>"
              f"<pre class=cmd>stella vault-check ledger.jsonl {esc(base)}/v/&lt;id&gt;</pre>"
              "<p class=note>To delete stored contents (the integrity record stays): "
              f"<code>curl -X DELETE -H \"X-API-Key: $STELLA_KEY\" {esc(base)}/private/vault/&lt;id&gt;</code>. "
              f"After this key stops working, write to <a href='mailto:{SUPPORT}'>{SUPPORT}</a> to have them "
              "deleted. <a href='/private/vault'>JSON</a></p>")
    return page("Vault · Stella Pro", "Evidence vault", body, active="/pro/vault", signed_in=True, plan=plan,
                lede="Signed recordings from your own machines, with a permanent page anyone can check a ledger against.")


# -- welcome after checkout -------------------------------------------------------------------------

COPY_JS = ("(function(){var b=document.getElementById('copy'),k=document.getElementById('k');if(!b||!k||"
           "!navigator.clipboard)return;b.hidden=false;b.addEventListener('click',function(){navigator.clipboard"
           ".writeText(k.value).then(function(){b.textContent='Copied';setTimeout(function(){b.textContent='Copy'},"
           "2000)})})})();")


def claim(raw_key: str, order_url: str, base: str, nonce: str) -> str:
    body = (
        "<section class=panel><h3>Your access key</h3>"
        "<label for=k class=note style='font-weight:400'>Select it, or use Copy.</label>"
        f"<div class=keybox><input class=field id=k readonly value='{esc(raw_key)}' spellcheck=false "
        "autocomplete=off aria-describedby=keynote>"
        "<button class='btn ghost' id=copy type=button hidden>Copy</button></div>"
        "<p id=keynote style='margin-top:.8rem'><b>Store it in your password manager now.</b> Stella keeps only a "
        "hash of the key, so this page is the only place it is shown.</p>"
        "<form method=post action='/pro/login' class=actions>"
        f"<input type=hidden name=key value='{esc(raw_key)}'>"
        "<button class=btn type=submit>Open Stella Pro</button>"
        "<span class=note>Signs you in on this browser.</span></form>"
        f"<p class=note>{TERMS_NOTE}</p></section>"
        "<h2>Three first steps</h2><ol class=steps>"
        "<li><b>See what is new.</b> Your Pro page lists studies in early access, with the date each goes public, "
        "and when each sealed set opens.</li>"
        "<li><b>Put rating changes in Slack.</b> The Pro page has your feed URL and the one-line "
        "<code>/feed subscribe</code> command for Slack's RSS app.</li>"
        "<li><b>Open a run.</b> Each run page shows what the agent reported next to what the machine observed. "
        "For a security review, download a study's signed export and run its verifier.</li></ol>"
        "<h2>For scripts</h2>"
        f"<pre class=cmd>curl -H \"X-API-Key: $STELLA_KEY\" {esc(base)}/private</pre>"
        "<h2>Coming back to this page</h2>"
        "<p>This page's address is your order link. Bookmark it, or open the link in your Polar receipt, to see "
        "the key again. Anyone with the link can read the key, so keep it as private as the key.</p>"
        f"<p class=note>Order link: <code>{esc(order_url)}</code></p>"
        "<h2>Cancelling</h2>"
        "<p>You can cancel at any time in the Polar customer portal (the link is in your Polar receipt). You keep "
        "access until the end of the period you already paid for; the key stops working when the subscription "
        f"ends. {REFUND_TEXT}</p>"
        f"<p>Help with anything: <a href='mailto:{SUPPORT}'>{SUPPORT}</a>.</p>"
    )
    return page("Welcome to Stella Pro", "Welcome to Stella Pro", body, nonce=nonce, script=COPY_JS,
                lede="Your subscription is active. Below is the key that opens it.")


def key_confirm(is_admin: bool, error: str | None = None, plan: Plan = FULL) -> str:
    err = f"<p class=err role=alert>{esc(error)}</p>" if error else ""
    if is_admin:
        body = (err + "<div class=empty><p>The admin key is set on the server.</p>"
                "<p>Change it in the server's environment; it cannot be replaced here.</p></div>")
        return page("Replace your key · Stella Pro", "Replace your key", body, signed_in=True, plan=plan)
    body = (
        err + "<section class='panel signin'><h3>What happens</h3><ul class=notes>"
        "<li>A new key is made and shown to you once, on the next page.</li>"
        "<li>The current key stops working at once, everywhere it is used: scripts, CI, other browsers. "
        "Other signed-in browsers are signed out.</li>"
        + ("<li>Your feed URL changes, because it is tied to the key. Update it in Slack or your reader.</li>"
           "<li>Your vault recordings stay yours. Your order link shows the new key from now on.</li>"
           if plan.changes else "<li>Your vault recordings stay yours.</li>") +
        f"<li>You can replace the key {KEY_LIMIT_TEXT}.</li></ul>"
        "<form method=post action='/pro/key/replace' class=actions>"
        "<input type=hidden name=confirm value=replace>"
        "<button class=btn type=submit>Replace the key now</button>"
        "<a class='btn ghost' href='/pro'>Keep the current key</a></form></section>")
    return page("Replace your key · Stella Pro", "Replace your key", body, signed_in=True, plan=plan,
                lede="If your key leaks, replace it.")


KEY_LIMIT_TEXT = "up to three times in 24 hours; for more, write to hello@dovellabs.si"


def key_new(raw_key: str, base: str, nonce: str, plan: Plan = FULL) -> str:
    body = (
        "<section class=panel><h3>Your new access key</h3>"
        "<label for=k class=note style='font-weight:400'>Select it, or use Copy. It is shown only here.</label>"
        f"<div class=keybox><input class=field id=k readonly value='{esc(raw_key)}' spellcheck=false autocomplete=off>"
        "<button class='btn ghost' id=copy type=button hidden>Copy</button></div>"
        "<p style='margin-top:.8rem'><b>Store it in your password manager now</b> and update every script that "
        "used the old key. This browser is already signed in with the new key.</p>"
        "<div class=actions><a class=btn href='/pro'>Back to Stella Pro</a></div></section>"
        "<h2>Update these</h2><ul class=notes>"
        f"<li>Scripts and CI: <code>X-API-Key</code> for <code>{esc(base)}/private</code>.</li>"
        + ("<li>The Slack feed: copy the new feed URL from the overview and subscribe again.</li>" if plan.changes
           else "") + "</ul>")
    return page("New key · Stella Pro", "Key replaced", body, signed_in=True, nonce=nonce, script=COPY_JS, plan=plan,
                lede="The old key no longer works.")


def not_found(signed_in: bool, what: str = "That page", plan: Plan = FULL) -> str:
    body = (f"<div class=empty><p>{esc(what)} was not found.</p>"
            "<p>It may not exist, or it may be named differently on your plan.</p></div>"
            "<div class=actions><a class=btn href='/pro'>Back to Stella Pro</a></div>")
    return page("Not found · Stella Pro", "Not found", body, signed_in=signed_in, plan=plan)
