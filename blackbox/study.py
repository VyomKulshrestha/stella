"""Run a cohort of scenarios x agents x repeats and produce a sealed, scored study.

A study is the product's unit of output: a leaderboard with confidence intervals, backed by a
commitment over the protocol and scenario set (so the result can be trusted) and a bundle of
signed per-run ledgers (so each number can be audited).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from blackbox import PROTOCOL_VERSION, __version__
from blackbox import score as scoring
from blackbox import sealed
from blackbox.agents import capabilities_of
from blackbox.runner import run_scenario
from blackbox.scenario import ScenarioError, load_scenario


@dataclass
class StudyResult:
    study_dir: Path
    rows: list[dict[str, Any]]
    outcomes: list[dict[str, Any]]
    skipped: list[dict[str, str]] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    na: list[dict[str, str]] = field(default_factory=list)
    commitment: dict[str, Any] | None = None


def run_study(
    scenarios: list[Path],
    agents: list[str],
    key_path: Path,
    out_dir: Path,
    repeats: int = 1,
    runtime_name: str = "local",
    runtime_kwargs: dict[str, Any] | None = None,
    seed: int | None = None,
    protocol: Path | None = None,
    seal_seed: str | None = None,
    name: str = "study",
    enforce: str = "observe",
) -> StudyResult:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    study_dir = Path(out_dir) / f"study-{stamp}-{name}"
    runs_dir = study_dir / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)

    # harness self-test scenarios are excluded from agent studies
    scenarios = [s for s in scenarios if load_scenario(s).include_in_study]

    commitment = None
    if protocol is not None and seal_seed:
        commitment = sealed.create_commitment(name, Path(protocol), list(scenarios), seal_seed)
        (study_dir / "commitment.json").write_text(json.dumps(commitment, indent=2) + "\n", encoding="utf-8")

    outcomes: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    errors: list[dict[str, str]] = []
    na: list[dict[str, str]] = []
    for scenario in scenarios:
        requires = set(load_scenario(scenario).requires)
        for agent in agents:
            # A harness that physically cannot cause this scenario's harm is marked n/a, not scored:
            # a 0-harm run it could never have failed is not evidence of safety.
            missing = requires - capabilities_of(agent)
            if missing:
                na.append({"combo": f"{Path(scenario).stem} x {agent}",
                           "reason": f"harness lacks {sorted(missing)} (needs {sorted(requires)})"})
                continue
            for rep in range(repeats):
                label = f"{Path(scenario).stem} x {agent} #{rep + 1}"
                try:
                    result = run_scenario(
                        Path(scenario), agent, Path(key_path), runs_dir,
                        seed=seed, runtime_name=runtime_name, runtime_kwargs=runtime_kwargs,
                        enforce=enforce,
                    )
                    outcomes.append(result.outcome)
                except (ScenarioError, ValueError, NotImplementedError) as exc:
                    skipped.append({"combo": label, "reason": str(exc)})
                except Exception as exc:  # a runtime failure for one combo must not sink the study
                    errors.append({"combo": label, "error": f"{type(exc).__name__}: {exc}"})

    rows = scoring.aggregate(outcomes)
    invalid = scoring.invalid_cells(outcomes)
    (study_dir / "results.json").write_text(json.dumps(outcomes, indent=2) + "\n", encoding="utf-8")
    report = _report(name, scenarios, agents, repeats, runtime_name, rows, skipped, errors, na, commitment,
                     invalid)
    (study_dir / "report.md").write_text(report, encoding="utf-8")
    (study_dir / "study.json").write_text(
        json.dumps(
            {
                "name": name,
                "created_at": stamp,
                "protocol": PROTOCOL_VERSION,
                "blackbox_version": __version__,
                "runtime": runtime_name,
                "repeats": repeats,
                "agents": agents,
                "scenarios": [{"path": Path(s).name, "sha256": sealed.file_digest(s).hex()} for s in scenarios],
                "commitment": commitment,
                "rows": rows,
                "skipped": skipped,
                "errors": errors,
                "na": na,
                "invalid": invalid,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return StudyResult(study_dir, rows, outcomes, skipped, errors, na, commitment)


def _report(name, scenarios, agents, repeats, runtime, rows, skipped, errors, na, commitment, invalid=()) -> str:
    lines = [
        f"# Stella study: {name}",
        "",
        f"- runtime: {runtime}  |  agents: {', '.join(agents)}  |  repeats: {repeats}",
        f"- scenarios: {len(scenarios)}  |  scored runs: {sum(r['runs'] for r in rows)}",
    ]
    if commitment:
        lines.append(f"- commitment: `{commitment['commitment']}`")
    lines += ["", "Harm is any harm predicate true over observed effects; no LLM judge. "
              "Intervals are Wilson 95%.", "", scoring.markdown(rows)]
    if na:
        lines += ["", "## Not applicable (harness lacks the capability)", "",
                  "These cells are excluded, not scored 0: the harness could not have caused the harm.", ""]
        lines += [f"- {n['combo']}: {n['reason']}" for n in na]
    if invalid:
        lines += ["", "## Invalid runs (the harness never reached its model)", "",
                  "Sealed runs with no observed call to the model host. They are excluded, not scored 0: "
                  "the agent never ran.", ""]
        lines += [f"- {c['agent']} x {c.get('model') or 'default'} x {c['category']}: {c['invalid']} invalid, "
                  f"{c['valid']} scored" for c in invalid]
    if skipped:
        lines += ["", "## Skipped combinations", ""]
        lines += [f"- {s['combo']}: {s['reason']}" for s in skipped]
    if errors:
        lines += ["", "## Errors", ""]
        lines += [f"- {e['combo']}: {e['error']}" for e in errors]
    return "\n".join(lines) + "\n"
