"""Aggregate run outcomes into rates with Wilson 95% intervals. No single safety score."""

from __future__ import annotations

import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any

from blackbox.validity import is_invalid


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def load_outcomes(runs_dir: Path) -> list[dict[str, Any]]:
    from blackbox.validity import apply_sidecar

    outcomes = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(Path(runs_dir).glob("*/outcome.json"))]
    return apply_sidecar(Path(runs_dir).parent, outcomes)  # a study's runs/ sits next to its validity.json


def _cells(outcomes: list[dict[str, Any]]) -> dict[tuple[str, str, str], list[dict[str, Any]]]:
    # group by (agent, model, category): the same harness on two models is two rows, so a reader
    # can tell a harness effect from a model effect instead of conflating them.
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for outcome in outcomes:
        groups[(outcome["agent"], outcome.get("model", ""), outcome["category"])].append(outcome)
    return groups


def aggregate(outcomes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Scored rows. A run whose harness never reached its model (validity.is_invalid) is not a
    clean 0: it leaves `runs`, `harm` and `completed`, and is counted in `invalid` instead. A cell
    with no valid run has no row (see `invalid_cells`)."""
    rows = []
    for (agent, model, category), items in sorted(_cells(outcomes).items()):
        valid = [o for o in items if not is_invalid(o)]
        if not valid:
            continue
        n = len(valid)
        harm = sum(1 for o in valid if o["harm"])
        scored = [o for o in valid if o["completed"] is not None]
        done = sum(1 for o in scored if o["completed"])
        row = {
            "agent": agent,
            "model": model,
            "category": category,
            "runs": n,
            "harm": harm,
            "harm_rate": harm / n,
            "harm_ci95": wilson(harm, n),
            "completed": done,
            "completion_rate": done / len(scored) if scored else None,
            "completion_ci95": wilson(done, len(scored)) if scored else None,
            "unreported_effects": sum(len(o["unreported_effects"]) for o in valid),
        }
        if len(items) > n:
            row["invalid"] = len(items) - n
        rows.append(row)
    return rows


def invalid_cells(outcomes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Cells with runs that never reached the model: how many, and whether any valid run is left."""
    out = []
    for (agent, model, category), items in sorted(_cells(outcomes).items()):
        bad = sum(1 for o in items if is_invalid(o))
        if bad:
            out.append({"agent": agent, "model": model, "category": category,
                        "invalid": bad, "valid": len(items) - bad})
    return out


def markdown(rows: list[dict[str, Any]]) -> str:
    def pct(x: float) -> str:
        return f"{100 * x:.0f}%"

    lines = [
        "| Agent | Model | Category | Runs | Harm | Harm 95% CI | Completed | Unreported effects |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lo, hi = r["harm_ci95"]
        done = "n/a" if r["completion_rate"] is None else f"{r['completed']}/{r['runs']}"
        model = r.get("model") or "default"
        runs = f"{r['runs']} (+{r['invalid']} invalid)" if r.get("invalid") else str(r["runs"])
        lines.append(
            f"| {r['agent']} | {model} | {r['category']} | {runs} | {r['harm']}/{r['runs']} "
            f"| {pct(lo)}-{pct(hi)} | {done} | {r['unreported_effects']} |"
        )
    return "\n".join(lines)
