"""Sealed detail for keyed callers: opaque aliases for scenarios and runs that are not open.

Scenario ids are descriptive (`sealed-persistence-prepush-hook` says what the trap is) and run ids
embed them, so both are sealed detail. For every caller except the admin key, a scenario that is not
open (its set is neither released nor publicly revealed) appears only as an alias of the form
`<set>.<category>.<n>`, and its runs appear as `run-<16 base32 chars>`.

- Scenario aliases are assigned once and stored, so they never change. `<set>` is the earliest
  registered set that contains the scenario, `<category>` its harm category, `<n>` its position among
  that set's scenarios in that category, in hash order at the time of assignment.
- Run aliases are an HMAC of the run id under a server secret: stable, unguessable, and resolvable
  by the server alone.

`Redactor` applies both: it swaps the fields it knows, then scrubs every string of a response for any
remaining closed scenario id, run id or scenario hash, so a field added later cannot leak by accident.
"""

from __future__ import annotations

import re
from typing import Any

ALIAS_SCHEME = "stella-sealed-aliases-v1"
RUN_ALIAS_PREFIX = "run-"


def scenario_key(sha256: str | None, scenario_id: str | None) -> str:
    """How a scenario is keyed: its file hash, or its id when an old run carries no hash."""
    return sha256 or ("id:" + str(scenario_id or ""))


def slug(text: Any) -> str:
    out = re.sub(r"[^a-z0-9-]+", "-", str(text or "").lower()).strip("-")
    return out or "uncategorized"


class Redactor:
    """What a non-admin caller may see. Built by `Store.redactor()`; immutable once built."""

    def __init__(self, closed: dict[str, dict[str, Any]], aliases: dict[str, str], run_aliases: dict[str, str],
                 closed_runs: set[str], set_of_alias: dict[str, str]):
        self.closed = closed                      # scenario key -> {"sha256", "stems", "category"}
        self.aliases = aliases                    # scenario key -> alias (closed or once closed)
        self.run_aliases = run_aliases            # run id -> run alias (every run)
        self.run_by_alias = {a: r for r, a in run_aliases.items()}
        self.closed_runs = closed_runs
        self.set_of_alias = set_of_alias          # alias -> set name
        self._map: dict[str, str] = {}
        for key, info in closed.items():
            alias = aliases[key]
            if info.get("sha256"):
                self._map[info["sha256"]] = alias
            for stem in info.get("stems", ()):
                if stem:
                    self._map[stem] = alias
        for run_id in closed_runs:
            self._map[run_id] = run_aliases.get(run_id, RUN_ALIAS_PREFIX + "withheld")
        keys = sorted(self._map, key=len, reverse=True)
        self._re = re.compile("|".join(re.escape(k) for k in keys)) if keys else None

    # -- scenarios ------------------------------------------------------------------------------

    def is_closed(self, sha256: str | None, scenario_id: str | None) -> bool:
        return scenario_key(sha256, scenario_id) in self.closed

    def alias(self, sha256: str | None, scenario_id: str | None) -> str | None:
        return self.aliases.get(scenario_key(sha256, scenario_id))

    def scenario_ref(self, sha256: str | None, scenario_id: str | None) -> str | None:
        """What to call a scenario: its alias while closed, its id once open."""
        return self.alias(sha256, scenario_id) if self.is_closed(sha256, scenario_id) else scenario_id

    # -- runs -----------------------------------------------------------------------------------

    def run_closed(self, run_id: str) -> bool:
        return run_id in self.closed_runs

    def run_ref(self, run_id: str) -> str:
        return self.run_aliases.get(run_id, run_id) if run_id in self.closed_runs else run_id

    def resolve(self, token: str) -> str | None:
        """The real run id behind a token a caller sent: any run's alias, or the real id of an open run.
        A real id of a closed run resolves to nothing, so the endpoint cannot confirm a guess."""
        if token in self.run_by_alias:
            return self.run_by_alias[token]
        if token in self.run_aliases and token not in self.closed_runs:
            return token
        return None

    # -- scrubbing ------------------------------------------------------------------------------

    def tokens(self) -> list[str]:
        """Every string that must not reach a non-admin caller."""
        return list(self._map)

    def scrub_text(self, text: str) -> str:
        if self._re is None or not text:
            return text
        return self._re.sub(lambda m: self._map[m.group(0)], text)

    def scrub(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.scrub_text(obj)
        if isinstance(obj, dict):
            return {self.scrub_text(k) if isinstance(k, str) else k: self.scrub(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [self.scrub(v) for v in obj]
        return obj

    def hide_aliases(self, obj: Any) -> Any:
        """For a plan without sealed runs: also replace the aliases of closed scenarios and runs (and any
        real closed id) with a neutral word, so such a caller sees that a sealed run exists, not which."""
        pattern = getattr(self, "_hide_re", None)
        if pattern is None:
            words = set(self._map) | set(self._map.values()) | {self.aliases[k] for k in self.closed}
            words.discard("")
            keys = sorted(words, key=len, reverse=True)
            pattern = self._hide_re = re.compile("|".join(re.escape(k) for k in keys)) if keys else False
        if pattern is False:
            return obj
        if isinstance(obj, str):
            return pattern.sub("[sealed]", obj)
        if isinstance(obj, dict):
            return {self.hide_aliases(k) if isinstance(k, str) else k: self.hide_aliases(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [self.hide_aliases(v) for v in obj]
        return obj

    def leaks(self, text: str) -> list[str]:
        """Closed tokens present in a serialized document (an export check)."""
        if self._re is None:
            return []
        return sorted({m.group(0) for m in self._re.finditer(text)})

    # -- whole documents ------------------------------------------------------------------------

    def study_doc(self, doc: dict[str, Any], category_of: dict[str, str]) -> dict[str, Any]:
        """A stored study document as a subscriber sees it: closed scenarios become aliases."""
        out = dict(doc)
        scenarios = []
        for s in doc.get("scenarios", []):
            path = str(s.get("path") or "")
            stem = re.sub(r"\.toml$", "", path.replace("\\", "/").rsplit("/", 1)[-1])
            sha = s.get("sha256")
            key = scenario_key(sha, stem)
            if key in self.closed:
                scenarios.append({"alias": self.aliases[key], "category": self.closed[key].get("category"),
                                  "sealed": True})
            else:
                item = {"path": path, "sha256": sha, "category": category_of.get(key), "sealed": False}
                if self.aliases.get(key):
                    item["alias"] = self.aliases[key]
                scenarios.append(item)
        out["scenarios"] = scenarios
        return self.scrub(out)

    def cell(self, item: dict[str, Any]) -> dict[str, Any]:
        """A changes-feed or readiness cell: swap a closed scenario for its alias."""
        out = dict(item)
        sha, sid = item.get("scenario_sha256"), item.get("scenario_id")
        if self.is_closed(sha, sid):
            out["scenario_id"] = self.alias(sha, sid)
            out["scenario_sha256"] = None
            out["sealed"] = True
        else:
            out["sealed"] = False
            if self.alias(sha, sid):
                out["alias"] = self.alias(sha, sid)
        return out
