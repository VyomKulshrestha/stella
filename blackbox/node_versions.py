"""Which Node.js a detonation runs, from the release's `engines.node`.

The quarantine image carries several Node.js majors under /opt/node/<major>/ (the current LTS is
also the default `node`). A release's `engines.node` is an npm semver range; `choose` picks the
newest major whose installed version satisfies it, which is what a developer on the newest line the
release accepts would run. A release without `engines.node` runs on the current LTS. When no
installed major satisfies the range, or the range cannot be read, the release still runs on the
current LTS and the verdict says so in its limitations (npm only warns about engines, so this is
also what an install on that machine does).

`satisfies` implements npm's range grammar for release versions: `||` alternatives, space-separated
comparators (`<`, `<=`, `>`, `>=`, `=`), `x`/`*` and partial versions, `~`, `^`, and hyphen ranges.
Prerelease tags in a range are ignored (the installed versions are releases). The range comes from
package metadata: it is cut to 256 characters and read by splitting, with one anchored pattern per
comparator, so the work is linear in its length.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# what sandbox/Dockerfile.quarantine installs (the image reports its own; this is the fallback)
IMAGE_NODE = {"22": "22.23.5", "24": "24.22.3", "26": "26.13.1"}
LTS_MAJOR = "26"
MAX_RANGE = 256

_COMPARATOR = re.compile(r"(<=|>=|<|>|=|~>|~|\^)?v?([0-9xX*]+)(?:\.([0-9xX*]+))?(?:\.([0-9xX*]+))?(?:[-+][0-9A-Za-z.+-]*)?")
_HYPHEN = re.compile(r"(\S+) - (\S+)")


class RangeError(ValueError):
    pass


def _num(part: str | None) -> int | None:
    """A version part, or None for a wildcard or a missing part."""
    if part is None or part in ("x", "X", "*"):
        return None
    return int(part)


def _parse_version(text: str) -> tuple[int, int, int]:
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?", text.strip())
    if not m:
        raise RangeError("not a version")
    return int(m[1]), int(m[2]), int(m[3])


def _bounds(op: str, parts: tuple[int | None, int | None, int | None]) -> list[tuple[str, tuple[int, int, int]]]:
    """A comparator as (op, version) constraints with op in <, <=, >, >=."""
    major, minor, patch = parts
    if major is None:
        return [] if op in ("", "=", ">=", "<=", "~", "^") else ([(">=", (0, 0, 0))] if op == ">" else [("<", (0, 0, 0))])
    lo = (major, minor or 0, patch or 0)
    if minor is None:
        up = (major + 1, 0, 0)
    elif patch is None:
        up = (major, minor + 1, 0)
    else:
        up = None
    if op in ("", "="):
        return [(">=", lo), ("<", up)] if up else [(">=", lo), ("<=", lo)]
    if op == ">=":
        return [(">=", lo)]
    if op == ">":
        return [(">=", up)] if up else [(">", lo)]
    if op == "<":
        return [("<", lo)]
    if op == "<=":
        return [("<", up)] if up else [("<=", lo)]
    if op in ("~", "~>"):
        return [(">=", lo), ("<", (major + 1, 0, 0) if minor is None else (major, minor + 1, 0))]
    if op == "^":
        if major > 0 or minor is None:
            ceiling = (major + 1, 0, 0)
        elif minor > 0 or patch is None:
            ceiling = (0, minor + 1, 0)
        else:
            ceiling = (0, 0, patch + 1)
        return [(">=", lo), ("<", ceiling)]
    raise RangeError("an unknown operator")


def _comparator(token: str) -> list[tuple[str, tuple[int, int, int]]]:
    m = _COMPARATOR.fullmatch(token)
    if not m:
        raise RangeError("not a comparator")
    return _bounds(m[1] or "", (_num(m[2]), _num(m[3]), _num(m[4])))


def _alternative(text: str) -> list[tuple[str, tuple[int, int, int]]]:
    text = " ".join(text.split())
    if text in ("", "*", "x", "X", "latest"):
        return []
    hyphen = _HYPHEN.fullmatch(text)
    if hyphen:
        low = _comparator(">=" + hyphen[1].lstrip("v"))
        high = _comparator("<=" + hyphen[2].lstrip("v"))
        return low + high
    # an operator followed by a space (">= 18") belongs to the next token
    text = re.sub(r"(<=|>=|<|>|=|~>|~|\^) ", r"\1", text)
    out: list[tuple[str, tuple[int, int, int]]] = []
    for token in text.split(" "):
        out += _comparator(token)
    return out


def _holds(version: tuple[int, int, int], op: str, bound: tuple[int, int, int]) -> bool:
    return {"<": version < bound, "<=": version <= bound, ">": version > bound, ">=": version >= bound}[op]


def satisfies(version: str, range_text: str) -> bool:
    """Whether a release version satisfies an npm semver range. Raises RangeError when it cannot be read."""
    if not isinstance(range_text, str) or len(range_text) > MAX_RANGE:
        raise RangeError("not a range of at most 256 characters")
    v = _parse_version(version)
    return any(all(_holds(v, op, bound) for op, bound in _alternative(alt)) for alt in range_text.split("||"))


@dataclass
class Choice:
    major: str
    version: str
    matched: bool  # the range was satisfied (or there was none)
    reason: str  # in Stella's words; the range itself only escaped by the caller


def choose(range_text: str | None, available: dict[str, str] | None = None) -> Choice:
    """The newest installed major whose version satisfies `range_text`, else the current LTS."""
    available = available or IMAGE_NODE
    lts = LTS_MAJOR if LTS_MAJOR in available else max(available, key=int)
    if not range_text or not str(range_text).strip():
        return Choice(lts, available[lts], True, "no engines.node: the current LTS")
    try:
        fitting = [m for m in sorted(available, key=int, reverse=True) if satisfies(available[m], str(range_text))]
    except (RangeError, ValueError):
        return Choice(lts, available[lts], False, "engines.node could not be read: the current LTS")
    if fitting:
        return Choice(fitting[0], available[fitting[0]], True, "the newest installed major engines.node accepts")
    return Choice(lts, available[lts], False, "engines.node accepts none of the installed majors: the current LTS")
