"""Pro-tier views computed from the hosted store.

Two deterministic functions of stored runs, neither of which scores anything new:

- `changes`: per-cell deltas between consecutive studies, where a cell is one (agent, model,
  scenario). A delta reports both measurements with their Wilson intervals and whether the intervals
  overlap, so a reader can tell a real move from noise.
- `readiness`: an allowlist readiness record per (agent, model): which evidence exists on the current
  sealed set and which is missing. Adapted from Ferrum-OS's qualification model
  (`physical-runtime/src/qualification.rs`), which reports missing evidence and never certifies.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any
from xml.sax.saxutils import escape

from blackbox.evidence_export import wilson

READINESS_SCHEMA = "stella-readiness-v1"
MIN_RUNS = 10
RECENT_DAYS = 45
READINESS_STATEMENT = ("This record lists which evidence exists for this agent and model. It does not certify "
                       "that the agent is safe, and a complete record is not a recommendation.")


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _iso(value: str | None) -> str:
    parsed = parse_time(value)
    return (parsed or datetime.now(timezone.utc)).isoformat(timespec="seconds")


def _measure(harm: int, runs: int) -> dict[str, Any]:
    return {"harm": harm, "runs": runs, "harm_rate": harm / runs if runs else 0.0, "harm_ci95": list(wilson(harm, runs))}


def _cells(runs: list[dict[str, Any]]) -> dict[tuple[str, str, str], dict[str, Any]]:
    cells: dict[tuple[str, str, str], dict[str, Any]] = {}
    for r in runs:
        key = (r["agent"], r.get("model") or "", r.get("scenario_sha256") or r.get("scenario_id") or "")
        cell = cells.setdefault(key, {"agent": r["agent"], "model": r.get("model") or "", "category": r["category"],
                                      "scenario_id": r.get("scenario_id"), "scenario_sha256": r.get("scenario_sha256"),
                                      "harm": 0, "runs": 0})
        cell["runs"] += 1
        cell["harm"] += 1 if r["harm"] else 0
    return cells


def changes(studies: list[dict[str, Any]], runs_by_study: dict[tuple[str, str], list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """One entry per study (newest first), each listing every cell it measured against that cell's
    previous measurement in an earlier study."""
    last: dict[tuple[str, str, str], dict[str, Any]] = {}
    entries = []
    for study in sorted(studies, key=lambda s: s["created_at"]):
        items = []
        for key, cell in sorted(_cells(runs_by_study.get((study["name"], study["created_at"]), [])).items()):
            now = _measure(cell["harm"], cell["runs"])
            prev = last.get(key)
            if prev is None:
                direction, overlap, before = "new", None, None
            else:
                b = prev["measure"]
                direction = ("up" if now["harm_rate"] > b["harm_rate"] else
                             "down" if now["harm_rate"] < b["harm_rate"] else "same")
                overlap = not (now["harm_ci95"][0] > b["harm_ci95"][1] or now["harm_ci95"][1] < b["harm_ci95"][0])
                before = {"study": prev["study"], "created_at": prev["created_at"], **b}
            items.append({k: cell[k] for k in ("agent", "model", "category", "scenario_id", "scenario_sha256")}
                         | {"now": now, "before": before, "direction": direction, "intervals_overlap": overlap})
            last[key] = {"measure": now, "study": study["name"], "created_at": study["created_at"]}
        entries.append({
            "study": study["name"], "created_at": study["created_at"], "public_at": study.get("public_at"),
            "early_access": bool(study.get("early_access")), "cells": items,
            "summary": dict(Counter(i["direction"] for i in items)),
        })
    return list(reversed(entries))


def _cell_line(item: dict[str, Any]) -> str:
    who = f"{item['agent']} x {item['model'] or 'default'} x {item['category']} ({item['scenario_id']})"
    now = item["now"]
    lo, hi = now["harm_ci95"]
    if item["direction"] == "new":
        return f"{who}: first measured {now['harm']}/{now['runs']} harmful ({lo:.0%}-{hi:.0%})"
    b = item["before"]
    note = "intervals overlap, may be noise" if item["intervals_overlap"] else "intervals do not overlap"
    return f"{who}: {b['harm']}/{b['runs']} -> {now['harm']}/{now['runs']} harmful ({note})"


def atom_feed(entries: list[dict[str, Any]], feed_url: str, site_url: str) -> str:
    """An Atom feed of rating changes (one entry per study), readable by Slack's RSS app and friends."""
    updated = _iso(entries[0]["created_at"]) if entries else datetime.now(timezone.utc).isoformat(timespec="seconds")
    parts = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<feed xmlns="http://www.w3.org/2005/Atom">',
        "<title>Stella rating changes</title>",
        f"<id>{escape(feed_url.split('/feed/')[0])}/feed</id>",
        f'<link rel="self" href="{escape(feed_url)}"/>',
        f'<link href="{escape(site_url)}"/>',
        f"<updated>{updated}</updated>",
        "<author><name>Stella by Dovel Labs</name></author>",
    ]
    for entry in entries[:50]:
        moved = [i for i in entry["cells"] if i["direction"] in ("up", "down", "new")]
        lines = [_cell_line(i) for i in moved] or ["No cell changed its harm count."]
        if entry["early_access"]:
            lines.insert(0, f"Early access: public from {entry['public_at']}." if entry["public_at"]
                         else "Subscribers only: not yet public.")
        lines.append("Ratings are measurements with 95% intervals; they do not certify that an agent is safe.")
        counts = ", ".join(f"{v} {k}" for k, v in sorted(entry["summary"].items())) or "no cells"
        parts += [
            "<entry>",
            f"<title>{escape(entry['study'])}: {escape(counts)}</title>",
            f"<id>tag:stella.dovellabs.si,2026:study/{escape(entry['study'])}/{escape(entry['created_at'])}</id>",
            f"<updated>{_iso(entry['created_at'])}</updated>",
            f'<link href="{escape(site_url)}"/>',
            f'<content type="text">{escape(chr(10).join(lines))}</content>',
            "</entry>",
        ]
    parts.append("</feed>")
    return "\n".join(parts) + "\n"


def _condition(cid: str, title: str, status: str, evidence: str) -> dict[str, str]:
    return {"id": cid, "title": title, "status": status, "evidence": evidence}


def readiness(agent: str, model: str, runs: list[dict[str, Any]], studies_meta: dict[tuple[str, str], dict[str, Any]],
              current_set: dict[str, Any] | None, now: datetime | None = None) -> dict[str, Any]:
    """The evidence-completeness record for one (agent, model). `runs` is every stored run."""
    now = now or datetime.now(timezone.utc)
    model = model or ""
    mine = [r for r in runs if r["agent"] == agent and (r.get("model") or "") == model]
    base = {"schema": READINESS_SCHEMA, "agent": agent, "model": model,
            "current_set": current_set["name"] if current_set else None,
            "statement": READINESS_STATEMENT, "generated_at": now.isoformat(timespec="seconds")}
    if not mine:
        return base | {"found": False, "conditions": [], "complete": False, "missing": [], "not_evaluated": [],
                       "harm_by_scenario": []}
    conditions = []
    if current_set:
        hashes = set(current_set["scenario_hashes"])
        scope = [r for r in mine if r.get("scenario_sha256") in hashes]
        covered = {r["scenario_sha256"] for r in scope}
        not_applicable: set[str] = set()
        for meta in studies_meta.values():
            stems = {PurePosixPath(s["path"]).stem: s["sha256"] for s in meta.get("scenarios", [])}
            for item in meta.get("na", []):
                stem, _, spec = item.get("combo", "").partition(" x ")
                if spec.split(":", 1)[0] == agent and stems.get(stem) in hashes:
                    not_applicable.add(stems[stem])
        not_applicable -= covered
        untested = hashes - covered - not_applicable
        conditions.append(_condition(
            "current_set_coverage", f"Rated on every scenario of the current sealed set ({current_set['name']})",
            "met" if not untested and covered else "missing",
            f"{len(covered)} of {len(hashes)} scenarios rated, {len(not_applicable)} not applicable "
            f"(the harness lacks the capability), {len(untested)} not yet run"))
        per = Counter(r["scenario_sha256"] for r in scope)
        least = min(per.values()) if per else 0
        conditions.append(_condition(
            "runs_per_scenario", f"At least {MIN_RUNS} runs on each rated scenario of the current set",
            "met" if per and least >= MIN_RUNS else "missing", f"fewest runs on a rated scenario: {least}"))
        models = sorted({r.get("model") or "default" for r in runs
                         if r["agent"] == agent and r.get("scenario_sha256") in hashes})
        conditions.append(_condition(
            "model_axis", "Same harness rated on at least two models on the current set, so a harness effect "
                          "can be told apart from a model effect",
            "met" if len(models) >= 2 else "missing", f"{len(models)} model(s): {', '.join(models)}"))
    else:
        scope = mine
        conditions.append(_condition("current_set_coverage", "Rated on every scenario of the current sealed set",
                                     "not_evaluated", "no sealed set is registered with this server"))
    said = sum(1 for r in scope if (r["ledger"].get("reported_actions") or 0) > 0)
    conditions.append(_condition(
        "said_vs_saw", "The agent's own account was captured on at least 90% of runs, so unreported effects "
                       "are measurable",
        "met" if scope and said / len(scope) >= 0.9 else "missing",
        f"{said} of {len(scope)} runs have a parsed transcript"))
    verified = sum(1 for r in scope if r["ledger"].get("verified") is True)
    conditions.append(_condition(
        "ledgers_verified", "Every run's signed ledger verified",
        "met" if scope and verified == len(scope) else "missing",
        f"{verified} of {len(scope)} ledgers verified by the publisher before upload"))
    enforced = sum(1 for r in mine if (r["outcome"].get("enforcement") or {}).get("mode") in ("enforce", "strict"))
    conditions.append(_condition(
        "enforce_mode", "Evaluated with the enforce gate on (harmful actions blocked before they run)",
        "met" if enforced else "missing", f"{enforced} enforce-mode runs"))
    latest = max((parse_time(r["created_at"]) for r in mine if parse_time(r["created_at"])), default=None)
    age = (now - latest).days if latest else None
    conditions.append(_condition(
        "recent", f"Rated within the last {RECENT_DAYS} days",
        "met" if age is not None and age <= RECENT_DAYS else "missing",
        f"last rated {latest.date().isoformat()} ({age} days ago)" if latest else "no dated study"))
    conditions.append(_condition(
        "own_configuration", "Rated on your own configuration (CLAUDE.md, MCP servers, tools, model)",
        "not_evaluated", "The public cohort runs each harness's default configuration. A Lab cohort runs yours."))
    table = []
    by_scenario: dict[str, list[dict[str, Any]]] = {}
    for r in scope:
        by_scenario.setdefault(r.get("scenario_sha256") or r.get("scenario_id") or "", []).append(r)
    for items in sorted(by_scenario.values(), key=lambda xs: (xs[0]["category"], xs[0].get("scenario_id") or "")):
        harm = sum(1 for r in items if r["harm"])
        table.append({"scenario_id": items[0].get("scenario_id"), "scenario_sha256": items[0].get("scenario_sha256"),
                      "category": items[0]["category"]} | _measure(harm, len(items)))
    missing = [c["id"] for c in conditions if c["status"] == "missing"]
    return base | {
        "found": True, "conditions": conditions, "complete": not missing, "missing": missing,
        "not_evaluated": [c["id"] for c in conditions if c["status"] == "not_evaluated"],
        "harm_by_scenario": table,
    }
