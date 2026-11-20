"""Which CPython a detonation runs, from the release's Requires-Python.

The quarantine image carries CPython 3.10, 3.11, 3.12 (the base image's), 3.13 and 3.14, each
installed as its official image built it (`/usr/local/bin/python3.<minor>`), listed in
`/opt/python/versions`. A release's Requires-Python is a PEP 440 specifier set; `choose` picks the
newest installed minor whose version it admits. When the release ships wheels pip would install on
some of the admitted minors, it picks the newest of those: the sandbox has no compiler, so a newer
minor its wheels do not cover would only try to build it from source. A release without
Requires-Python runs on the default, 3.12. When no installed minor is admitted, or the specifier
cannot be read, the release still runs on the default and the verdict says so in its limitations
(pip ignores a Requires-Python it cannot read; one that excludes the interpreter it refuses, so the
detonation then installs with `--ignore-requires-python`).

`admits` implements PEP 440's version specifiers for candidates that are final releases (installed
interpreters are): comma-separated clauses with `===`, `==` and `!=` (with `.*` prefix matching and
local labels), `<=`, `>=`, `<`, `>` and `~=`, over versions with epochs, pre-, post- and dev-release
segments and local labels, in the normalized and the alternative spellings PEP 440 accepts. The
text comes from package metadata: it is at most 512 characters and read by hand in one pass, each
character looked at a bounded number of times, with no regular expression.
"""

from __future__ import annotations

from dataclasses import dataclass

from blackbox.predicates import esc

# what sandbox/Dockerfile.quarantine installs (the image lists its own in /opt/python/versions; this
# is the fallback, and what the static checks select a release's files for)
IMAGE_PYTHON = {"3.10": "3.10.22", "3.11": "3.11.18", "3.12": "3.12.16", "3.13": "3.13.18", "3.14": "3.14.10"}
DEFAULT_MINOR = "3.12"
MAX_SPECIFIER = 512

_DIGITS = frozenset("0123456789")
_ALNUM = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")
_SEPARATORS = frozenset("-_.")
# longest spelling first where one is a prefix of another (preview/pre, alpha/a, beta/b)
_PRE = (("preview", 2), ("alpha", 0), ("beta", 1), ("pre", 2), ("rc", 2), ("a", 0), ("b", 1), ("c", 2))
_POST = ("post", "rev", "r")
_OPERATORS = ("===", "~=", "==", "!=", "<=", ">=", "<", ">")


class SpecifierError(ValueError):
    pass


@dataclass(frozen=True)
class Version:
    epoch: int
    release: tuple[int, ...]
    pre: tuple[int, int] | None = None  # (0 alpha, 1 beta, 2 rc; number)
    post: int | None = None
    dev: int | None = None
    local: str | None = None

    def key(self) -> tuple:
        """PEP 440's ordering (as `packaging` sorts): trailing zeros of the release do not count, a
        dev release of a final comes before its pre-releases, the final after them, post-releases
        after the final. The local label never takes part here (ordered comparisons refuse one)."""
        release = list(self.release)
        while release and release[-1] == 0:
            release.pop()
        if self.pre is None and self.post is None and self.dev is not None:
            pre: tuple = (-1,)
        elif self.pre is None:
            pre = (1,)
        else:
            pre = (0, *self.pre)
        post = (-1,) if self.post is None else (0, self.post)
        dev = (1,) if self.dev is None else (0, self.dev)
        return (self.epoch, tuple(release), pre, post, dev)

    @property
    def final(self) -> bool:
        return self.pre is None and self.post is None and self.dev is None and self.local is None


def _digits_end(s: str, i: int) -> int:
    n = len(s)
    while i < n and s[i] in _DIGITS:
        i += 1
    return i


def _separator(s: str, i: int) -> int:
    """`i` moved past one optional separator."""
    return i + 1 if i < len(s) and s[i] in _SEPARATORS else i


def _number(s: str, i: int) -> tuple[int, int]:
    """(the number at i, or 0 when there is none; the index after it)."""
    j = _digits_end(s, i)
    return (int(s[i:j]) if j > i else 0), j


def parse_version(text: str, wildcard: bool = False) -> tuple[Version, bool]:
    """A PEP 440 version (lower-cased, `v` prefix allowed) and whether it ended in `.*` (only when
    `wildcard`, as `==` and `!=` allow). Raises SpecifierError for anything else."""
    s = text.lower()
    n = len(s)
    i = 1 if s.startswith("v") else 0
    j = _digits_end(s, i)
    if j == i:
        raise SpecifierError("a version starts with a number")
    epoch = 0
    if j < n and s[j] == "!":
        epoch, i = int(s[i:j]), j + 1
        j = _digits_end(s, i)
        if j == i:
            raise SpecifierError("an epoch is followed by a release")
    release = [int(s[i:j])]
    i = j
    while i + 1 < n and s[i] == "." and s[i + 1] in _DIGITS:
        j = _digits_end(s, i + 1)
        release.append(int(s[i + 1:j]))
        i = j
    if wildcard and n - i == 2 and s.endswith(".*"):
        return Version(epoch, tuple(release)), True
    pre = post = dev = None
    local = None
    k = _separator(s, i)
    for word, letter in _PRE:
        if s.startswith(word, k):
            number, i = _number(s, _separator(s, k + len(word)))
            pre = (letter, number)
            break
    if i + 1 < n and s[i] == "-" and s[i + 1] in _DIGITS:  # 1.0-1, an implicit post-release
        post, i = _number(s, i + 1)
    else:
        k = _separator(s, i)
        for word in _POST:
            if s.startswith(word, k):
                post, i = _number(s, _separator(s, k + len(word)))
                break
    k = _separator(s, i)
    if s.startswith("dev", k):
        dev, i = _number(s, _separator(s, k + 3))
    if i < n and s[i] == "+":
        start = i = i + 1
        run = 0
        while i < n and (s[i] in _ALNUM or (s[i] in _SEPARATORS and run)):
            run = 0 if s[i] in _SEPARATORS else run + 1
            i += 1
        if run == 0:
            raise SpecifierError("a local label is letters and digits between separators")
        local = s[start:i].replace("-", ".").replace("_", ".")
    if i != n:
        raise SpecifierError("not a PEP 440 version")
    return Version(epoch, tuple(release), pre, post, dev, local), False


@dataclass(frozen=True)
class Clause:
    op: str
    version: Version | None  # None for ===
    wildcard: bool
    text: str  # the version as written, lower-cased (=== compares it as a string)


def _clause(part: str) -> Clause:
    op = next((o for o in _OPERATORS if part.startswith(o)), None)
    if op is None:
        raise SpecifierError("a clause starts with an operator")
    rest = part[len(op):].strip()
    if any(c.isspace() for c in rest):
        raise SpecifierError("a clause holds one version")
    if op == "===":  # any text but whitespace, ';' and ')', compared as a string (even an empty one)
        if ";" in rest or ")" in rest:
            raise SpecifierError("not an arbitrary-equality version")
        return Clause(op, None, False, rest.lower())
    if not rest:
        raise SpecifierError("a clause holds one version")
    version, wildcard = parse_version(rest, wildcard=op in ("==", "!="))
    if op in ("<=", ">=", "<", ">", "~=") and version.local is not None:
        raise SpecifierError("an ordered comparison takes no local label")
    if op == "~=" and len(version.release) < 2:
        raise SpecifierError("~= needs at least two release numbers")
    return Clause(op, version, wildcard, rest.lower())


def parse(spec: str) -> list[Clause]:
    """A specifier set: clauses separated by commas, empty ones skipped (as `packaging` does)."""
    if not isinstance(spec, str) or len(spec) > MAX_SPECIFIER:
        raise SpecifierError(f"not a specifier of at most {MAX_SPECIFIER} characters")
    return [_clause(part.strip()) for part in spec.split(",") if part.strip()]


def _prefix(candidate: Version, spec: Version) -> bool:
    """`== spec.*`: the candidate's release, zero-padded, starts with the spec's."""
    if candidate.epoch != spec.epoch:
        return False
    width = len(spec.release)
    padded = candidate.release + (0,) * max(0, width - len(candidate.release))
    return padded[:width] == spec.release


def _holds(clause: Clause, candidate: Version, key: tuple, text: str) -> bool:
    op, spec = clause.op, clause.version
    if op == "===":
        return text == clause.text
    assert spec is not None
    if op in ("==", "!="):
        if clause.wildcard:
            equal = _prefix(candidate, spec)
        elif spec.local is not None:
            equal = False  # a final candidate has no local label
        else:
            equal = key == spec.key()
        return equal if op == "==" else not equal
    bound = spec.key()
    if op == ">=":
        return key >= bound
    if op == "<=":
        return key <= bound
    if op == ">":  # a final release is never a post-release or local version of the bound
        return key > bound
    if op == "<":  # nor a pre-release of it
        return key < bound
    # ~=: at least the version, and the same release up to its last number
    return key >= bound and _prefix(candidate, Version(spec.epoch, spec.release[:-1]))


def admits(clauses: list[Clause], version: str) -> bool:
    """Whether every clause admits `version`, a final release such as an installed CPython's."""
    candidate, _ = parse_version(version.strip())
    if not candidate.final:
        raise SpecifierError("candidates are final releases")
    key = candidate.key()
    text = version.strip().lower()
    return all(_holds(c, candidate, key, text) for c in clauses)


def _minor_key(minor: str) -> tuple[int, ...]:
    return tuple(int(p) for p in minor.split("."))


@dataclass
class Choice:
    minor: str
    version: str
    matched: bool  # the specifier admitted it (or there was none)
    reason: str  # in Stella's words; the specifier itself only escaped by the caller
    unreadable: bool = False


def choose(spec: str | None, available: dict[str, str] | None = None,
           wheel_minors: set[str] | frozenset[str] | None = None) -> Choice:
    """The newest installed minor `spec` admits (the newest of those the release has a wheel for,
    when it has one for any), else the default. `available` maps a minor to its full version."""
    available = available or IMAGE_PYTHON
    default = DEFAULT_MINOR if DEFAULT_MINOR in available else max(available, key=_minor_key)
    if spec is None or not str(spec).strip():
        return Choice(default, available[default], True, "no requires-python: the default")
    try:
        clauses = parse(str(spec))
        admitted = [m for m in sorted(available, key=_minor_key, reverse=True) if admits(clauses, available[m])]
    except (SpecifierError, ValueError):
        return Choice(default, available[default], False, "requires-python could not be read: the default", True)
    if not clauses:
        return Choice(default, available[default], True, "no requires-python: the default")
    if not admitted:
        return Choice(default, available[default], False, "requires-python admits none of the installed minors: the default")
    with_wheel = [m for m in admitted if m in (wheel_minors or ())]
    if with_wheel and with_wheel[0] != admitted[0]:
        newer = [m for m in admitted if _minor_key(m) > _minor_key(with_wheel[0])]
        return Choice(with_wheel[0], available[with_wheel[0]], True,
                      "the newest installed minor requires-python admits that the release has a wheel for "
                      f"(none for {', '.join(sorted(newer, key=_minor_key))})")
    return Choice(admitted[0], available[admitted[0]], True, "the newest installed minor requires-python admits")


_SPEC_WORDS = (("===", " identical to "), ("~=", " compatible with "), ("!=", " not "), ("==", " equal to "),
               (">=", " at least "), ("<=", " at most "), (">", " above "), ("<", " below "), (".*", ".x"))


def spec_words(spec: str | None) -> str:
    """A specifier in a verdict's character set: operators as words, the rest escaped."""
    text = str(spec or "")[:120]
    for op, word in _SPEC_WORDS:
        text = text.replace(op, word)
    return " ".join(esc(part, 40) for part in text.replace(",", " , ").split()).replace(" , ", ", ") or "(empty)"
