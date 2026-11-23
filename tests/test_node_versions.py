"""engines.node: npm's range grammar over release versions, and the choice of the installed major."""

from __future__ import annotations

import time

import pytest

from blackbox import node_versions as nv

AVAILABLE = {"22": "22.23.5", "24": "24.22.3", "26": "26.13.1"}


@pytest.mark.parametrize("version,rng,ok", [
    ("24.22.3", ">=24", True), ("22.23.5", ">=24", False), ("26.13.1", ">=18.0.0", True),
    ("22.23.5", "^20 || ^22", True), ("24.22.3", "^20 || ^22", False), ("22.23.5", "^22.12.0", True),
    ("22.23.5", "^22.24.0", False), ("24.22.3", "~24.22", True), ("24.22.3", "~24.21", False),
    ("26.13.1", "18 - 24", False), ("24.22.3", "18 - 24", True), ("24.22.3", "18 - 24.21", False),
    ("26.13.1", "*", True), ("26.13.1", "", True), ("22.23.5", "22.x", True), ("22.23.5", "22.23", True),
    ("22.23.5", ">22.23", False), ("22.23.6", ">22.23.5", True), ("24.22.3", "<=24", True), ("26.0.0", "<=24", False),
    ("24.22.3", ">= 20 < 25", True), ("26.13.1", ">= 20 < 25", False), ("22.23.5", "=22.23.5", True),
    ("22.23.5", "v22.23.5", True), ("24.22.3", ">=20.0.0-beta", True), ("0.3.5", "^0.3.1", True),
    ("0.4.0", "^0.3.1", False), ("0.0.4", "^0.0.3", False),
])
def test_ranges(version, rng, ok):
    assert nv.satisfies(version, rng) is ok


@pytest.mark.parametrize("bad", ["node 20", ">=twenty", "^", "1.2.3.4", "x" * 300])
def test_unreadable_ranges(bad):
    with pytest.raises(nv.RangeError):
        nv.satisfies("22.0.0", bad)


@pytest.mark.parametrize("rng,major,matched", [
    (None, "26", True), ("", "26", True), (">=24", "26", True), (">=18 <25", "24", True), ("^20 || ^22", "22", True),
    ("^18", "26", False), (">=27", "26", False), ("node>=20", "26", False),
])
def test_choice(rng, major, matched):
    choice = nv.choose(rng, AVAILABLE)
    assert (choice.major, choice.matched) == (major, matched)
    assert choice.version == AVAILABLE[major]


def test_linear_on_long_ranges():
    rng = " || ".join([">=1.2.3 <2"] * 20)[: nv.MAX_RANGE]
    start = time.perf_counter()
    for _ in range(200):
        try:
            nv.satisfies("22.0.0", rng)
        except nv.RangeError:
            pass
    assert time.perf_counter() - start < 2.0
