"""Requires-Python: PEP 440 specifiers over the installed CPython versions, and the choice of the
minor a release runs on."""

from __future__ import annotations

import time

import pytest

from blackbox import python_versions as pv

AVAILABLE = dict(pv.IMAGE_PYTHON)  # 3.10.22, 3.11.18, 3.12.16, 3.13.18, 3.14.10


@pytest.mark.parametrize("spec,minor", [
    (">=3.13", "3.14"),
    ("<3.11", "3.10"),
    (">=3.8,<3.12", "3.11"),
    ("~=3.10", "3.14"),
    ("==3.11.*", "3.11"),
    ("!=3.12.*", "3.14"),
    (">=3.9, !=3.14.*", "3.13"),
    (">=2.7, !=3.0.*, !=3.1.*, !=3.2.*, !=3.3.*, !=3.4.*", "3.14"),
    ("~=3.11.4", "3.11"),
    ("<=3.11.99", "3.11"),
    (">3.12", "3.14"),
    (">3.14.10", "3.12"),  # nothing newer is installed: none admitted
    ("===3.13.18", "3.13"),
    ("==3.10.22", "3.10"),
    (" >= 3.10 , < 3.13 ", "3.12"),
    ("~= 3.10a1", "3.14"),
])
def test_choice(spec, minor):
    assert pv.choose(spec, AVAILABLE).minor == minor


@pytest.mark.parametrize("spec", [None, "", "   ", ","])
def test_no_specifier_runs_on_the_default(spec):
    choice = pv.choose(spec, AVAILABLE)
    assert (choice.minor, choice.version, choice.matched, choice.unreadable) == ("3.12", "3.12.16", True, False)
    assert choice.reason == "no requires-python: the default"


@pytest.mark.parametrize("spec", ["python>=3.8", ">=3.8 <3.12", ">=", "=>3.8", ">=3.8.*", "~=3", "~=3.8.*",
                                  "<=3.8+local", ">=3.8;", "3.8", ">=3,8", "~=3.10+x", ">=three", "==3.1.*.1",
                                  ">=3.10" + " " * 600, "x" * 600, ">=3.8|<4", ">=٣.8"])
def test_unreadable_specifiers_run_on_the_default_and_say_so(spec):
    choice = pv.choose(spec, AVAILABLE)
    assert (choice.minor, choice.matched, choice.unreadable) == ("3.12", False, True)
    assert choice.reason == "requires-python could not be read: the default"


@pytest.mark.parametrize("spec", [">=3.15", "<3.10", "==2.7.*", ">3.14.10", "==3.12.0", "<3.10, >3.11", "==="])
def test_none_admitted_runs_on_the_default_and_says_so(spec):
    choice = pv.choose(spec, AVAILABLE)
    assert (choice.minor, choice.matched, choice.unreadable) == ("3.12", False, False)
    assert choice.reason == "requires-python admits none of the installed minors: the default"


def test_the_newest_admitted_minor_with_a_wheel_of_the_release():
    # binary wheels up to cp313: 3.14 would build from source in a sandbox without a compiler
    choice = pv.choose(">=3.9", AVAILABLE, {"3.10", "3.11", "3.12", "3.13"})
    assert (choice.minor, choice.matched) == ("3.13", True)
    assert choice.reason.endswith("that the release has a wheel for (none for 3.14)")
    # no wheel for any admitted minor (an sdist only, or wheels for others): the newest admitted
    assert pv.choose(">=3.13", AVAILABLE, {"3.10"}).minor == "3.14"
    assert pv.choose(">=3.9", AVAILABLE, set()).minor == "3.14"
    assert pv.choose(">=3.9", AVAILABLE, {"3.14", "3.11"}).reason == "the newest installed minor requires-python admits"


@pytest.mark.parametrize("spec,version,ok", [
    ("==3.12", "3.12.0", True), ("==3.12.0.0", "3.12.0", True), ("==3.12", "3.12.16", False),
    ("==3.12.*", "3.12.16", True), ("==3.*", "3.14.10", True), ("==3.12.16.0.*", "3.12.16", True),
    ("==3.12.1.*", "3.12.16", False), ("!=3.12.*", "3.12.16", False), ("==0!3.12.*", "3.12.16", True),
    ("==1!3.12.*", "3.12.16", False), (">=1!3.0", "3.14.10", False), ("==3.12.16+local", "3.12.16", False),
    ("!=3.12.16+local", "3.12.16", True), (">=3.12.0rc1", "3.12.0", True), (">=3.12.0.dev0", "3.12.0", True),
    ("<3.12.0rc1", "3.12.0", False), ("<=3.12.0.post1", "3.12.0", True), (">3.12.0.post1", "3.12.1", True),
    (">3.12.0.post1", "3.12.0", False), (">=3.12.0-1", "3.12.0", False), (">=3.12.0.r1", "3.12.1", True),
    ("<3.12.1.dev0", "3.12.0", True), ("<3.12.1-dev", "3.12.0", True), ("~=3.12.0a1", "3.12.5", True),
    ("~=3.12.0a1", "3.13.0", False), ("~=3.12", "3.14.10", True), ("~=3.12", "4.0.0", False),
    (">=3.12.0-Alpha.1", "3.12.0", True), (">=3.12.0_preview2", "3.12.0", True), (">=3.12c1", "3.12.0", True),
    ("===3.12.16", "3.12.16", True), ("===3.12.16", "3.12.016", False), ("<=3.11", "3.11.18", False),
    ("<=3.11", "3.11.0", True), (">=v3.10", "3.10.0", True), ("", "3.12.0", True),
])
def test_admits(spec, version, ok):
    assert pv.admits(pv.parse(spec), version) is ok


def test_candidates_are_final_releases():
    with pytest.raises(pv.SpecifierError):
        pv.admits(pv.parse(">=3.8"), "3.13.0rc1")


def test_agrees_with_packaging():
    """The same answers as the `packaging` library pip vendors, where both read the specifier."""
    specifiers = pytest.importorskip("packaging.specifiers")
    cases = [
        ">=3.8", "<3.11", ">=3.8,<3.12", "~=3.10", "==3.11.*", "!=3.12.*", ">3.12", "<=3.12", "~=3.11.4", "==3.12",
        ">=3.10.0b1", "<3.13.0rc1", ">=3.12.post1", "<=3.13.dev0", "!=3.13.18", "==3.*,!=3.13.*", "~=3.12.0a1",
        ">=3.12.16.0", "<3.12.16.1", "!=3.12.16+x.1", ">=0!3.10", ">=1!0.1", "==3.14.10.0", "<3.14.10.post0",
        ">3.13.18.dev3", ">=3.9,!=3.10.*,!=3.11.*", "==3.11.18.*", "~=3.13.5", "!=3.*", ">=3.10.22-1",
    ]
    for spec in cases:
        theirs = specifiers.SpecifierSet(spec)
        for version in AVAILABLE.values():
            assert pv.admits(pv.parse(spec), version) == theirs.contains(version, prereleases=True), (spec, version)


def test_words():
    assert pv.spec_words(">=3.8,<3.12") == "at least 3.8, below 3.12"
    assert pv.spec_words("!=3.12.*") == "not 3.12.x"
    assert pv.spec_words("~=3.10") == "compatible with 3.10"
    assert pv.spec_words("==3.11.*") == "equal to 3.11.x"
    assert pv.spec_words("<script>") == "below script above"
    assert pv.spec_words(None) == "(empty)"


def test_linear_at_the_bound():
    """Every input of at most MAX_SPECIFIER characters is read in time linear in its length: many
    clauses, long digit runs, long local labels, separators and near-misses."""
    bound = pv.MAX_SPECIFIER
    inputs = [
        ("!=3.1.*," * 100)[:bound],
        ">=" + "1" * (bound - 2),
        "==1+" + "a." * ((bound - 6) // 2) + "a",
        "==1+" + "a" * (bound - 4),
        ">=1" + ".0" * ((bound - 3) // 2),
        ("~=3.10a1.post2.dev3," * 40)[:bound],
        "," * bound,
        " " * bound,
        ">=" + "1.0-" * ((bound - 2) // 4),
        "==" + "v1!" * ((bound - 2) // 3),
        "===" + "x" * (bound - 3),
    ]
    assert all(len(text) <= bound for text in inputs)
    started = time.perf_counter()
    for _ in range(100):
        for text in inputs:
            try:
                clauses = pv.parse(text)
                pv.admits(clauses, "3.12.16")
            except pv.SpecifierError:
                pass
    assert time.perf_counter() - started < 3.0
    with pytest.raises(pv.SpecifierError):
        pv.parse("x" * (bound + 1))
