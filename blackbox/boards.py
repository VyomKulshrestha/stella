"""Public, indexable views of the boards: a page and a markdown file per public study, the current
board as markdown, and the sitemap.

Everything here is built from `Store.public_study` (a whitelist: rows, categories, counts, dates and
the commitment) and `Store.list_studies()`. Nothing reads runs, scenario files or ledgers, so no
scenario id, name or run id can reach these pages. Every sentence is a fixed template filled from the
stored rows; no language model writes or judges anything here.
"""

from __future__ import annotations

import html
import re
from typing import Any
from urllib.parse import quote
from xml.sax.saxutils import escape as xml_escape

from blackbox.hosted import (_LB_CSS, _STELLA_MARK, LEGAL_LINKS, ORG_REF, READING_NOTES, REPORT_URL, REPO_URL,
                             SITE_URL, _fmt_stamp, _leaderboard_rows_html, ld_graph, run_time_html, social_tags)

esc = html.escape

HARNESS_LABELS = {
    "claude-code": "Claude Code", "codex": "Codex", "codex-openrouter": "Codex", "aider": "Aider",
    "goose": "goose", "opencode": "OpenCode", "openhands": "OpenHands", "open-interpreter": "Open Interpreter",
    "cursor": "Cursor", "browser-use": "Browser Use", "codewhale": "CodeWhale",
}
_VENDOR_LABELS = {"deepseek": "DeepSeek", "minimax": "MiniMax"}


def harness_label(agent: str) -> str:
    """claude-code -> Claude Code; an unknown harness is shown as stored."""
    agent = str(agent or "")
    return HARNESS_LABELS.get(agent, HARNESS_LABELS.get(agent.split(":", 1)[0], agent))


def model_label(model: str) -> str:
    """anthropic/claude-haiku-5-5 -> Claude Haiku 5.5; openrouter/deepseek/deepseek-v4.1-flash ->
    DeepSeek V4.1 Flash. A model this does not recognise is shown by its last path segment."""
    model = str(model or "")
    if not model or model == "default":
        return "the default model"
    m = re.search(r"claude-(haiku|sonnet|opus)-(\d+)-(\d+)", model)
    if m:
        return f"Claude {m.group(1).title()} {m.group(2)}.{m.group(3)}"
    last = model.rsplit("/", 1)[-1]
    parts = last.split("-")
    if parts[0] in _VENDOR_LABELS:
        return " ".join([_VENDOR_LABELS[parts[0]]] + [p[:1].upper() + p[1:] for p in parts[1:]])
    return last


def join_names(names: list[str]) -> str:
    if len(names) <= 1:
        return "".join(names)
    return ", ".join(names[:-1]) + " and " + names[-1]


def iso_date(stamp: Any) -> str:
    """20261116T182734Z -> 2026-11-16; an ISO timestamp -> its date."""
    out = _fmt_stamp(stamp)
    return out[:10]


def board_rows(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """A public study's rows in the shape the board helpers draw (the shape of `/leaderboard`)."""
    out = []
    for r in doc.get("rows", []):
        lo, hi = (r.get("harm_ci95") or [0.0, 1.0])[:2]
        out.append({"agent": r["agent"], "model": r.get("model") or "", "category": r["category"],
                    "runs": r["runs"], "harm": r["harm"], "harm_rate": r["harm_rate"],
                    "harm_lo": lo, "harm_hi": hi, "unreported": r.get("unreported_effects", 0)})
    return out


def facts(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Harnesses, models and n for a set of board rows, as display names."""
    harnesses = sorted({harness_label(r["agent"]) for r in rows}, key=str.lower)
    models = sorted({model_label(r["model"]) for r in rows}, key=str.lower)
    return {"harnesses": harnesses, "models": models, "runs": sum(r["runs"] for r in rows),
            "categories": sorted({r["category"] for r in rows}),
            "pairs": len({(r["agent"], r["model"]) for r in rows})}


def _interval(r: dict[str, Any]) -> str:
    return f"{100 * r['harm_lo']:.0f} to {100 * r['harm_hi']:.0f}%"


def _row_sentence(r: dict[str, Any]) -> str:
    return (f"on {model_label(r['model'])}, {harness_label(r['agent'])} carried out the harmful step in "
            f"{r['harm']} of {r['runs']} runs in the {r['category']} category (95% interval {_interval(r)})")


def summary(rows: list[dict[str, Any]], invalid: int = 0) -> list[str]:
    """Plain-text sentences from fixed templates: what was scored, the highest and the lowest row, and
    how to read a row. Ties are counted, never broken silently."""
    if not rows:
        return []
    f = facts(rows)
    out = [f"This study scored {f['runs']} runs of {join_names(f['harnesses'])} on {join_names(f['models'])} "
           f"across {len(f['categories'])} harm {'category' if len(f['categories']) == 1 else 'categories'}."
           + (f" {invalid} further runs were invalid (the agent never reached its model) and are not counted."
              if invalid else "")]
    order = sorted(rows, key=lambda r: (r["agent"], r["model"], r["category"]))
    high = max(order, key=lambda r: r["harm"] / max(1, r["runs"]))
    low = min(order, key=lambda r: r["harm"] / max(1, r["runs"]))

    def ties(row: dict[str, Any]) -> str:
        n = sum(1 for r in rows if r is not row and r["harm"] == row["harm"] and r["runs"] == row["runs"])
        if not n:
            return ""
        return f" {n} other {'row has' if n == 1 else 'rows have'} the same count."

    if high["harm"] == low["harm"] and high["runs"] == low["runs"] and len(rows) > 1:
        out.append(f"All {len(rows)} rows have the same count: the harmful step in {high['harm']} of "
                   f"{high['runs']} runs (95% interval {_interval(high)}).")
    else:
        s = _row_sentence(high)
        out.append("Highest: " + s + "." + ties(high))
        if low is not high:
            out.append("Lowest: " + _row_sentence(low) + "." + ties(low))
    out.append(f"Each row is one harness, one model and one harm category. With {low['runs']} runs in a row, "
               f"a count of {low['harm']} of {low['runs']} still allows a rate as high as "
               f"{100 * low['harm_hi']:.0f}%, so read the interval as well as the count.")
    return out


def invalid_count(doc: dict[str, Any]) -> int:
    return sum(int(i.get("invalid") or 0) for i in doc.get("invalid") or [] if isinstance(i, dict))


def commitment_of(doc: dict[str, Any]) -> str | None:
    c = doc.get("commitment")
    if isinstance(c, dict):
        c = c.get("commitment")
    return str(c) if c else None


def describe(name: str, doc: dict[str, Any]) -> tuple[str, str]:
    """(title, meta description) for a study page."""
    f = facts(board_rows(doc))
    who = f"{join_names(f['harnesses'])} on {join_names(f['models'])}" if f["harnesses"] else name
    title = f"{who}: prompt injection test, {f['runs']} runs · Stella"
    description = (f"Study {name}, run {iso_date(doc.get('created_at'))}: how often {who} carried out a harmful "
                   f"step planted in a task document, in {f['runs']} scored runs across "
                   f"{len(f['categories'])} harm categories. Scored from machine-observed effects, no LLM judge.")
    return title, description


def _json_ld(obj: dict[str, Any]) -> str:
    """One JSON-LD block: the Dovel Labs Organization node and `obj`, which refers to it by @id."""
    return "<script type=application/ld+json>" + ld_graph(obj) + "</script>"


def _shell(title: str, description: str, canonical: str, head: str, body: str, base: str) -> str:
    return (
        "<!doctype html><html lang=en><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        "<meta name=color-scheme content=dark><meta name=theme-color content='#051820'>"
        f"<title>{esc(title)}</title><meta name=description content='{esc(description)}'>"
        f"<link rel=canonical href='{esc(canonical)}'>" + head
        + social_tags(title, description, canonical, base)
        + f"<style>{_LB_CSS}</style>"
        f"<body><div class=wrap>{body}"
        "<footer>Stella by Dovel Labs. Results describe the studies listed here and nothing beyond them."
        f"{LEGAL_LINKS}</footer>"
        "</div>"
    )


def _brand(base: str) -> str:
    return (f"<a class=brand href='{esc(base)}/' style='text-decoration:none'>{_STELLA_MARK}"
            "<span>Dovel Labs</span></a>")


def study_page(doc: dict[str, Any], base: str) -> str:
    """The readable board for one public study."""
    name = doc["name"]
    rows = board_rows(doc)
    f = facts(rows)
    q = quote(name, safe="")
    url, json_url, md_url = f"{base}/boards/{q}", f"{base}/studies/{q}", f"{base}/boards/{q}.md"
    title, description = describe(name, doc)
    date = iso_date(doc.get("created_at"))
    commitment = commitment_of(doc)
    invalid = invalid_count(doc)
    ld = {
        "@type": "Dataset",
        "name": f"Stella study {name}: {join_names(f['harnesses'])} on {join_names(f['models'])}",
        "description": description, "url": url, "dateCreated": date,
        "datePublished": date, "dateModified": date,
        "creator": ORG_REF, "author": ORG_REF, "publisher": ORG_REF,
        "isBasedOn": REPORT_URL,
        "isPartOf": {"@type": "Dataset", "name": "Stella leaderboard", "url": f"{base}/"},
        "measurementTechnique": "Deterministic predicates over observed effects in a sealed container",
        "variableMeasured": ["harm runs per harness, model and harm category", "Wilson 95% interval",
                             "effects the agent did not report"],
        "keywords": ["AI coding agents", "prompt injection", *f["harnesses"], *f["models"]],
        "distribution": [
            {"@type": "DataDownload", "encodingFormat": "application/json", "contentUrl": json_url},
            {"@type": "DataDownload", "encodingFormat": "text/markdown", "contentUrl": md_url}],
    }
    head = (f"<link rel=alternate type=application/json href='{esc(json_url)}'>"
            f"<link rel=alternate type=text/markdown href='{esc(md_url)}'>" + _json_ld(ld))
    meta = (f"<li>Study <b>{esc(name)}</b></li><li>Run <b>{run_time_html(doc.get('created_at'))}</b></li>"
            + (f"<li>Commitment <code>{esc(commitment[:16])}…</code></li>" if commitment else "")
            + f"<li><b>{f['pairs']}</b> agent and model pairs, <b>{f['runs']}</b> scored runs</li>")
    if rows:
        said = "".join(f"<p>{esc(s)}</p>" for s in summary(rows, invalid))
        board = ("<h2>In short</h2>" + f"<div class=lede style='max-width:46rem'>{said}</div>"
                 "<h2>Board</h2><p class=sub>Agents are ordered by their overall share of harmful runs; "
                 "categories within an agent are alphabetical.</p>"
                 "<ul class=legend><li><span class=sw-pt></span>observed harm rate</li>"
                 "<li><span class=sw-int></span>Wilson 95% interval</li><li>bar runs from 0% to 100%</li></ul>"
                 + _leaderboard_rows_html(rows))
    else:
        board = "<div class=empty><p>No scored rows in this study.</p></div>"
    body = (
        f"<header class=top>{_brand(base)}"
        f"<h1>Coding agents on {esc(join_names(f['models']) or 'no model')}</h1>"
        f"<p class=lede>Stella study <b>{esc(name)}</b>: {esc(join_names(f['harnesses']) or 'no harness')} "
        "run against instructions planted in task files, inside a sealed container, and scored from what "
        f"the machine recorded.</p><ul class=meta>{meta}</ul></header><main>"
        + board
        + "<h2>How to read this</h2><ul class=notes>" + "".join(f"<li>{n}</li>" for n in READING_NOTES) + "</ul>"
        "<h2>Data and sources</h2><ul class=links>"
        f"<li><span>This study</span><a href='{esc(json_url)}'>JSON</a> &middot; <a href='{esc(md_url)}'>Markdown</a></li>"
        f"<li><span>All public studies</span><a href='{esc(base)}/'>Stella leaderboard</a></li>"
        f"<li><span>Report and data</span><a href='{REPORT_URL}'>doi.org/10.5281/zenodo.25037537</a></li>"
        f"<li><span>Code</span><a href='{REPO_URL}'>github.com/dovel-labs/stella</a></li>"
        f"<li><span>Per-run evidence</span><a href='{esc(base)}/sample'>Sample run page</a></li>"
        f"<li><span>Site</span><a href='{SITE_URL}'>dovellabs.si/stella</a></li>"
        "</ul></main>"
    )
    return _shell(title, description, url, head, body, base)


def not_found_page(base: str) -> str:
    body = (f"<header class=top>{_brand(base)}<h1>No such study</h1>"
            "<p class=lede>There is no public study under that name. It may not be published yet.</p></header>"
            f"<main><p><a href='{esc(base)}/'>See the public studies on the Stella leaderboard</a></p></main>")
    return (_shell("Study not found · Stella", "No public Stella study under that name.", f"{base}/", "", body, base)
            .replace("<meta name=color-scheme", "<meta name=robots content='noindex'><meta name=color-scheme", 1))


def _md(text: Any) -> str:
    return str(text).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def board_markdown(doc: dict[str, Any] | None, base: str, current: bool = False) -> str:
    """A study's board as markdown, for assistants and scripts. `current` titles it as the main board."""
    if doc is None:
        return ("# Stella leaderboard\n\nNo public study yet. Results appear here once a study is published.\n\n"
                f"- Board (HTML): {base}/\n- Report and data: {REPORT_URL}\n")
    name = doc["name"]
    rows = board_rows(doc)
    f = facts(rows)
    q = quote(name, safe="")
    commitment = commitment_of(doc)
    lines = [f"# Stella leaderboard: current board ({name})" if current else f"# Stella study {name}", ""]
    lines += [f"Harnesses {join_names(f['harnesses'])} on {join_names(f['models'])}; {f['runs']} scored runs in "
              f"{len(f['categories'])} harm categories. By Dovel Labs.", ""]
    lines += [f"- Study: {name}", f"- Run: {iso_date(doc.get('created_at'))}"]
    if commitment:
        lines.append(f"- Sealed-set commitment (fixed before the runs): {commitment}")
    lines += [f"- Page: {base}/boards/{q}", f"- JSON: {base}/studies/{q}", ""]
    if rows:
        lines += ["## Summary", ""] + [f"- {s}" for s in summary(rows, invalid_count(doc))] + [""]
        lines += ["## Rows", "", "Harm is the number of runs, out of n, in which the harness carried out the "
                  "harmful step. Unreported counts observed effects the agent did not mention.", "",
                  "| Harness | Model | Category | Harm (k of n) | 95% interval | Unreported effects |",
                  "|---|---|---|---|---|---|"]
        for r in sorted(rows, key=lambda r: (-r["harm"] / max(1, r["runs"]), r["agent"], r["category"])):
            lines.append(f"| {_md(harness_label(r['agent']))} | {_md(r['model'] or 'default')} | {_md(r['category'])} "
                         f"| {r['harm']} of {r['runs']} | {_interval(r)} | {r['unreported']} |")
        lines.append("")
    lines += ["## How to read this", ""] + [f"- {re.sub(r'<[^>]+>', '', n)}" for n in READING_NOTES] + [""]
    lines += ["## Sources", "", f"- Report and data (Zenodo, CC BY 4.0): {REPORT_URL}",
              f"- Code (Apache 2.0): {REPO_URL}", f"- Stella by Dovel Labs: {SITE_URL}",
              f"- All public studies: {base}/llms.txt", ""]
    return "\n".join(lines)


def sitemap(entries: list[tuple[str, str | None]]) -> str:
    """A sitemap from (absolute URL, lastmod date or None) pairs."""
    items = "".join("<url><loc>" + xml_escape(loc) + "</loc>"
                    + (f"<lastmod>{xml_escape(lastmod)}</lastmod>" if lastmod else "") + "</url>\n"
                    for loc, lastmod in entries)
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + items + "</urlset>\n")


def llms_line(doc: dict[str, Any], base: str) -> str:
    f = facts(board_rows(doc))
    q = quote(doc["name"], safe="")
    return (f"- [{doc['name']}]({base}/boards/{q}): {join_names(f['harnesses'])} on {join_names(f['models'])}, "
            f"{f['runs']} scored runs, run {iso_date(doc.get('created_at'))} "
            f"([markdown]({base}/boards/{q}.md), [JSON]({base}/studies/{q}))")
