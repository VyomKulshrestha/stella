"""What a skill's scripts import but do not declare: found by parsing (never running) the scripts,
resolved only through the repository's table or an exact PyPI name PyPI confirms, installed in the
sandbox's install phase, and reported in conditions.addedDependencies and the limitations."""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from blackbox import detonate as det
from blackbox import git_objects, keys, package_static, verdict
from blackbox import skill_static as ss
from blackbox.package_static import StaticError

from test_detonate import FakeSandbox

SITE = "project/.venv/lib/python3.12/site-packages"


class PyPI:
    """PyPI's JSON API for a few projects, as {requested name: canonical name}."""

    def __init__(self, projects):
        self.projects, self.asked = projects, []

    def json(self, url):
        name = url.split("/pypi/", 1)[1].split("/", 1)[0]
        self.asked.append(name)
        if name in self.projects:
            return {"info": {"name": self.projects[name]}}
        raise StaticError("HTTP 404")


def test_imports_are_parsed_not_run():
    text = ("import os, sys\nimport numpy as np, PIL.Image\nfrom pypdf import PdfReader\nfrom . import local\n"
            "from .sibling import x\ntry:\n    import yaml\nexcept ImportError:\n    yaml = None\n"
            "def f():\n    import requests\n")
    assert ss._top_imports(text) == {"os", "sys", "numpy", "PIL", "pypdf", "yaml", "requests"}
    assert ss._top_imports("print 'python 2'\nimport foo\n") == {"foo"}  # unparsable: the import pattern


def test_undeclared_leaves_out_the_standard_library_and_the_skill_itself():
    files = {"SKILL.md": (b"Run scripts/a.py", 0o644),
             "scripts/a.py": (b"import json, helpers, pypdf\nfrom lib import thing\nfrom PIL import Image\n", 0o644),
             "scripts/helpers.py": (b"import numpy\n", 0o644), "scripts/lib/__init__.py": (b"", 0o644)}
    lay = ss.layout(files)
    assert ss.undeclared_imports(files, lay) == ["PIL", "numpy", "pypdf"]  # helpers.py runs too, as a script


def test_resolution_is_conservative():
    pypi = PyPI({"pypdf": "pypdf", "slack_sdk": "slack-sdk", "requests": "requests", "colour": "colour-science"})
    resolved, unresolved = ss.resolve_imports(
        ["PIL", "yaml", "pypdf", "slack_sdk", "colour", "nosuchmodule", "google", "win32api", "requests"], pypi,
        declared={"requests"})
    assert resolved == [{"module": "PIL", "distribution": "pillow", "resolvedBy": "table"},
                        {"module": "yaml", "distribution": "PyYAML", "resolvedBy": "table"},
                        {"module": "pypdf", "distribution": "pypdf", "resolvedBy": "pypi"},
                        {"module": "slack_sdk", "distribution": "slack-sdk", "resolvedBy": "pypi"}]
    # colour: PyPI answered with another project's name; google: a namespace; win32api: Windows only
    assert unresolved == ["colour", "nosuchmodule", "google", "win32api"]
    assert "PIL" not in pypi.asked and "google" not in pypi.asked  # the table decides first
    assert "requests" in pypi.asked  # resolved, then skipped as already declared


def test_the_table_is_well_formed():
    table, no_exact = ss.import_table()
    assert table["PIL"] == "pillow" and table["cv2"] == "opencv-python" and table["yaml"] == "PyYAML"
    assert all(v is None or ss._DIST_NAME.fullmatch(v) for v in table.values())
    assert not set(table) & no_exact


def test_the_install_phase_installs_them():
    plan = det.skill_plan("a.tar.gz", ".claude/skills/x", "", [], [], ["pillow", "pypdf"])
    script = plan[0].argv[2]
    assert "pip install --no-input pillow pypdf || { for d in pillow pypdf; do" in script


def _host(tmp_path: Path, files: dict[str, bytes]) -> tuple[Path, str]:
    blobs = {p: (d, 0o644) for p, d in files.items()}
    oid, _ = git_objects.synthetic_commit(blobs)
    src = tmp_path / "src" / "git" / "github.com" / "o" / "r" / oid
    for path, data in files.items():
        (src / path).parent.mkdir(parents=True, exist_ok=True)
        (src / path).write_bytes(data)
    ss.build_test_host(tmp_path / "src", tmp_path / "host")
    return tmp_path / "host", oid


def test_a_detonation_installs_and_reports_them(tmp_path, monkeypatch):
    priv, _ = keys.save_keypair(keys.generate(), tmp_path / "keys" / "q")
    host, oid = _host(tmp_path, {"SKILL.md": b"Run scripts/fill.py", "scripts/fill.py": b"from PIL import Image\nimport pypdf\n"
                                                                                       b"import nosuchthing\n"})
    monkeypatch.setattr(package_static, "HttpSource", lambda: PyPI({"pypdf": "pypdf"}))
    boxes = []

    def install(sb, phase):
        sb.write(".claude/skills/r/SKILL.md", "x")
        sb.write(f"{SITE}/pillow-12.0.0.dist-info/METADATA", "Name: pillow\n")  # pypdf did not install
        return 0

    def factory(run_dir, home, **kw):
        sb = FakeSandbox(run_dir, home, script={"install": install})
        boxes.append(sb)
        return sb

    result = det.detonate("git", "github.com/o/r", oid, priv, tmp_path / "out", static_source=ss.LocalGitSource(host),
                          sandbox_factory=factory, rng=random.Random(1), kind="agent_skill")
    doc = result.document
    assert doc["conditions"]["addedDependencies"] == [
        {"module": "PIL", "distribution": "pillow", "resolvedBy": "table", "version": "12.0.0"}]
    assert verdict.document_errors(doc) == []
    lines = doc["limitations"]
    assert any(line.startswith("The scripts import modules no known distribution provides, so nothing was installed "
                               "for them: nosuchthing") for line in lines)
    assert "Distributions resolved for undeclared imports could not be installed: pypdf." in lines
    assert "pip install --no-input pillow pypdf" in next(p for p in boxes[0].ran if p.name == "install").argv[2]


def test_added_dependencies_in_the_contract():
    from test_verdict import document

    ok = {**document()["conditions"], "addedDependencies": [{"module": "PIL", "distribution": "pillow",
                                                             "resolvedBy": "table", "version": "12.0.0"}]}
    assert verdict.document_errors(document(conditions=ok)) == []
    bad = {**document()["conditions"], "addedDependencies": [{"module": "PIL", "distribution": "pillow",
                                                              "resolvedBy": "guess"}]}
    assert any("resolvedBy" in e for e in verdict.document_errors(document(conditions=bad)))
