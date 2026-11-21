"""The Node.js a detonation runs: chosen from the release's engines.node among the majors the image
lists, put first on PATH for every phase, recorded in conditions.runtime, and said in the
limitations when no installed major fits."""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from blackbox import detonate as det
from blackbox import keys, verdict

from test_detonate import FakeSandbox, install_demo
from test_package_static import npm_source

SETUP = ("node v26.13.1\nnpm 11.20.0\nPython 3.12.16\nnode-major 22 v22.23.5 10.9.9\nnode-major 24 v24.22.3 11.19.1\n"
         "node-major 26 v26.13.1 11.20.0\n")


class ImageSandbox(FakeSandbox):
    """A stand-in whose setup prints what the v2 image's does; it keeps every phase's environment."""

    def run_phase(self, phase, env, timeout, out_dir):
        result = super().run_phase(phase, env, timeout, out_dir)
        if phase.name == "setup":
            (out_dir / "setup.stdout.txt").write_text(SETUP)
        self.envs = getattr(self, "envs", {})
        self.envs[phase.name] = dict(env)
        return result


@pytest.fixture
def key(tmp_path):
    priv, _ = keys.save_keypair(keys.generate(), tmp_path / "keys" / "q")
    return priv


def _run(tmp_path, key, engines, kind="package"):
    manifest = {"engines": {"node": engines}} if engines is not None else {}
    src = npm_source("demo-pkg", {"1.0.1": {"files": {"index.js": "1"}, "manifest": manifest}})
    boxes = []

    def factory(run_dir, home, **kw):
        sb = ImageSandbox(run_dir, home, script={"install": install_demo})
        boxes.append(sb)
        return sb

    result = det.detonate("npm", "demo-pkg", "1.0.1", key, tmp_path / "out", static_source=src, sandbox_factory=factory,
                          rng=random.Random(2), kind=kind)
    return result, boxes[0]


@pytest.mark.parametrize("engines,node,path", [
    (">=24", "26.13.1", "/opt/node/26/bin:"),
    ("^20 || ^22", "22.23.5", "/opt/node/22/bin:"),
    (">=18 <25", "24.22.3", "/opt/node/24/bin:"),
    (None, "26.13.1", "/opt/node/26/bin:"),
])
def test_the_newest_accepted_major_runs_every_phase(tmp_path, key, engines, node, path):
    result, sb = _run(tmp_path, key, engines)
    doc = result.document
    assert doc["conditions"]["runtime"] == {"node": node, "python": "3.12.16"}
    assert verdict.document_errors(doc) == []
    assert all(env["PATH"].startswith(path) for name, env in sb.envs.items() if name != "setup")
    assert any(f"Node.js {node}" in line for line in doc["limitations"])  # the platform line names it
    assert not any("engines.node" in line for line in doc["limitations"])


@pytest.mark.parametrize("engines,said", [
    ("^18", "accepts none of the image's Node.js majors (22, 24, 26)"),
    ("node>=20", "could not be read"),
])
def test_no_fitting_major_runs_on_the_lts_and_says_so(tmp_path, key, engines, said):
    result, sb = _run(tmp_path, key, engines)
    doc = result.document
    assert doc["conditions"]["runtime"]["node"] == "26.13.1"
    line = next(line for line in doc["limitations"] if line.startswith("engines.node"))
    assert said in line and "ran on Node.js 26.13.1, the current LTS" in line
    assert doc["verdict"] == "no_harm_observed"  # a limitation, not a reason


def test_an_older_image_without_the_majors_keeps_its_node(tmp_path, key):
    src = npm_source("demo-pkg", {"1.0.1": {"files": {"index.js": "1"}, "manifest": {"engines": {"node": ">=24"}}}})
    result = det.detonate("npm", "demo-pkg", "1.0.1", key, tmp_path / "out", static_source=src,
                          sandbox_factory=lambda run_dir, home, **kw: FakeSandbox(run_dir, home, script={"install": install_demo}),
                          rng=random.Random(2))
    assert result.document["conditions"]["runtime"] == {"arch": "x86_64", "node": "22.1.0", "python": "3.12.4"}


def test_runtime_in_the_contract():
    from test_verdict import document

    assert verdict.document_errors(document(conditions={**document()["conditions"], "runtime": {"node": "24.22.3"}})) == []
    bad = document(conditions={**document()["conditions"], "runtime": {"node": 24, "ruby": "3"}})
    errors = verdict.document_errors(bad)
    assert any("conditions.runtime.node" in e for e in errors) and any("unexpected ['ruby']" in e for e in errors)


def test_an_extension_runs_on_its_editors_node(tmp_path, key):
    from blackbox import extension_static as es
    from test_extension import FIXTURES, _unpack

    es.build_test_gallery(FIXTURES, tmp_path / "gallery")
    boxes = []

    def factory(run_dir, home, **kw):
        sb = ImageSandbox(run_dir, home, script={"install": _unpack})
        boxes.append(sb)
        return sb

    result = det.detonate("openvsx", "stella-quarantine-test.secret-sync", "1.1.0", key, tmp_path / "out",
                          static_source=es.LocalGallerySource(tmp_path / "gallery"), sandbox_factory=factory,
                          rng=random.Random(3), kind="ide_extension")
    assert result.document["conditions"]["runtime"]["node"] == "22.23.5"
    assert boxes[0].envs["activate"]["PATH"].startswith("/opt/node/22/bin:")


def test_ranges_are_quoted_in_words():
    assert det.range_words(">=24") == "at least 24"
    assert det.range_words("^20 || ^22") == "compatible with 20 or compatible with 22"
    assert det.range_words("<script>") == "below script above"
