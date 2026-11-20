"""The CPython a detonation runs: chosen from the release's Requires-Python among the minors the
image lists, the project's venv made with it before any package code, recorded in the notes and in
conditions.runtime, and said in the limitations when no installed minor is admitted."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import random
import re
import zipfile

import pytest

from blackbox import detonate as det
from blackbox import keys, package_static, verdict
from blackbox import skill_static as ss

from test_detonate import FakeSandbox
from test_package_static import DictSource, tgz

SETUP = ("node v26.13.1\nnpm 11.20.0\nPython 3.12.16\nnode-major 22 v22.23.5 10.9.9\nnode-major 24 v24.22.3 11.19.1\n"
         "node-major 26 v26.13.1 11.20.0\npython-minor 3.10 Python 3.10.22\npython-minor 3.11 Python 3.11.18\n"
         "python-minor 3.12 Python 3.12.16\npython-minor 3.13 Python 3.13.18\npython-minor 3.14 Python 3.14.10\n")
VERSIONS = {"3.10": "3.10.22", "3.11": "3.11.18", "3.12": "3.12.16", "3.13": "3.13.18", "3.14": "3.14.10"}


class ImageSandbox(FakeSandbox):
    """A stand-in whose setup lists what the v3 image carries and whose venv step reports the
    interpreter it was given; it keeps every phase's argv and environment."""

    minor = None

    def run_phase(self, phase, env, timeout, out_dir):
        self.envs = getattr(self, "envs", {})
        self.envs[phase.name] = dict(env)
        if phase.name == "venv":
            m = re.match(r"/usr/local/bin/python(3\.\d+) -m venv ", phase.argv[2])
            self.minor = m[1] if m else "3.12"
        result = super().run_phase(phase, env, timeout, out_dir)
        if phase.name == "setup":
            (out_dir / "setup.stdout.txt").write_text(SETUP)
        if phase.name == "venv":
            (out_dir / "venv.stdout.txt").write_text(f"Python {VERSIONS[self.minor]}\n")
        return result

    @property
    def site(self):
        return f"project/.venv/lib/python{self.minor}/site-packages"


def install_demo(sb, phase):
    """pip's result in whichever venv the run made: the release and its console script."""
    site = getattr(sb, "site", det.SITE_PACKAGES)  # an older image's stand-in: the default venv
    data = b"x = 1\n"
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    sb.write(f"{site}/demo/__init__.py", data.decode())
    sb.write(f"{site}/demo-1.0.1.dist-info/RECORD", f"demo/__init__.py,sha256={digest},6\n")
    sb.write(f"{site}/demo-1.0.1.dist-info/METADATA", "Name: demo\nVersion: 1.0.1\n")
    sb.write(f"{site}/demo-1.0.1.dist-info/top_level.txt", "demo\n")
    sb.write(f"{site}/demo-1.0.1.dist-info/entry_points.txt", "[console_scripts]\ndemo = demo:main\n")
    return 0


def _wheel(files: dict[str, str]) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as zf:
        for path, content in files.items():
            zf.writestr(path, content)
    return raw.getvalue()


def pypi_source(spec, wheels=(), pkg_info_spec=None, info_spec="same"):
    """PyPI's JSON for demo 1.0.1: an sdist and the given wheels, each file carrying `spec` as its
    requires_python (None: no value at all) and the release `info_spec` ("same": `spec`)."""
    pkg_info = "Metadata-Version: 2.1\nName: demo\nVersion: 1.0.1\n"
    if pkg_info_spec:
        pkg_info += f"Requires-Python: {pkg_info_spec}\n"
    blobs = {"https://files.pythonhosted.org/packages/xx/demo-1.0.1.tar.gz":
             tgz({"PKG-INFO": pkg_info + "\n", "demo/__init__.py": "x = 1\n"}, prefix="demo-1.0.1/")}
    for name in wheels:
        blobs[f"https://files.pythonhosted.org/packages/xx/{name}"] = _wheel({"demo/__init__.py": "x = 1\n"})
    urls = []
    for url, data in blobs.items():
        filename = url.rsplit("/", 1)[1]
        urls.append({"filename": filename, "url": url, "digests": {"sha256": hashlib.sha256(data).hexdigest()},
                     "packagetype": "bdist_wheel" if filename.endswith(".whl") else "sdist", "size": len(data),
                     "requires_python": spec})
    info = {"author_email": "a@example.com", "requires_python": spec if info_spec == "same" else info_spec}
    return DictSource({"https://pypi.org/pypi/demo/1.0.1/json": {"info": info, "urls": urls}}, blobs)


@pytest.fixture
def key(tmp_path):
    priv, _ = keys.save_keypair(keys.generate(), tmp_path / "keys" / "q")
    return priv


def _run(tmp_path, key, source, kind="package", sandbox=ImageSandbox):
    boxes = []

    def factory(run_dir, home, **kw):
        sb = sandbox(run_dir, home, script={"install": install_demo})
        boxes.append(sb)
        return sb

    result = det.detonate("pypi", "demo", "1.0.1", key, tmp_path / "out", static_source=source, sandbox_factory=factory,
                          rng=random.Random(4), kind=kind)
    return result, boxes[0]


def _phase(sb, name):
    return next(p for p in sb.ran if p.name == name)


@pytest.mark.parametrize("spec,minor,words", [
    (">=3.13", "3.14", "at least 3.13"),
    ("<3.11", "3.10", "below 3.11"),
    (">=3.8,<3.12", "3.11", "at least 3.8, below 3.12"),
    ("~=3.10", "3.14", "compatible with 3.10"),
    ("==3.11.*", "3.11", "equal to 3.11.x"),
    ("!=3.12.*", "3.14", "not 3.12.x"),
])
def test_the_newest_admitted_minor_makes_the_venv(tmp_path, key, spec, minor, words):
    result, sb = _run(tmp_path, key, pypi_source(spec))
    doc, version = result.document, VERSIONS[minor]
    assert verdict.document_errors(doc) == []
    assert doc["verdict"] == "no_harm_observed"
    assert doc["conditions"]["runtime"] == {"node": "26.13.1", "python": version}
    assert _phase(sb, "venv").argv[2] == (f"/usr/local/bin/python{minor} -m venv /home/agent/project/.venv && "
                                          "/home/agent/project/.venv/bin/python -V")
    assert not _phase(sb, "venv").traced
    assert [p.name for p in sb.ran[:3]] == ["setup", "venv", "install"]  # before any package code
    # every phase after it runs the venv's interpreter, and finds the release in that venv's site-packages
    assert all(env["PATH"].startswith("/home/agent/project/.venv/bin:") for name, env in sb.envs.items())
    assert _phase(sb, "load").argv[0] == "/home/agent/project/.venv/bin/python"
    assert _phase(sb, "bins").argv[-1] == "/home/agent/project/.venv/bin/demo"
    assert "--ignore-requires-python" not in _phase(sb, "install").argv
    assert f"Python {version}: the newest installed minor requires-python admits (requires-python {words})" \
        in result.outcome["notes"]
    assert any(f"CPython {version}" in line for line in doc["limitations"])  # the platform line names it
    assert not any("requires-python" in line for line in doc["limitations"])


def test_no_requires_python_runs_on_the_default(tmp_path, key):
    result, sb = _run(tmp_path, key, pypi_source(None))
    assert result.document["conditions"]["runtime"]["python"] == "3.12.16"
    assert _phase(sb, "venv").argv[2].startswith("/usr/local/bin/python3.12 -m venv ")
    assert "Python 3.12.16: no requires-python: the default" in result.outcome["notes"]


def test_none_admitted_runs_on_the_default_ignoring_requires_python_and_says_so(tmp_path, key):
    result, sb = _run(tmp_path, key, pypi_source(">=3.15"))
    doc = result.document
    assert doc["conditions"]["runtime"]["python"] == "3.12.16"
    for name in ("install", "install-ci"):
        argv = _phase(sb, name).argv
        assert argv[:3] == ["/home/agent/project/.venv/bin/pip", "install", "--ignore-requires-python"]
    line = next(line for line in doc["limitations"] if line.startswith("requires-python"))
    assert line == ("requires-python (at least 3.15) admits none of the image's CPython minors (3.10, 3.11, 3.12, "
                    "3.13, 3.14); the release ran on CPython 3.12.16, the default, installed with pip's "
                    "--ignore-requires-python (pip refuses it otherwise); code that needs another Python may have "
                    "behaved differently.")
    assert doc["verdict"] == "no_harm_observed"  # a limitation, not a reason
    assert ("Python 3.12.16: requires-python admits none of the installed minors: the default "
            "(requires-python at least 3.15)") in result.outcome["notes"]


def test_unreadable_runs_on_the_default_as_pip_would_and_says_so(tmp_path, key):
    result, sb = _run(tmp_path, key, pypi_source("python>=3.8"))
    doc = result.document
    assert doc["conditions"]["runtime"]["python"] == "3.12.16"
    assert "--ignore-requires-python" not in _phase(sb, "install").argv  # pip ignores what it cannot read
    line = next(line for line in doc["limitations"] if line.startswith("requires-python"))
    assert line.startswith("requires-python (python at least 3.8) could not be read; the release ran on CPython "
                           "3.12.16, the default, as pip installs a release whose requires-python it cannot read")


def test_the_newest_admitted_minor_the_release_has_a_wheel_for(tmp_path, key):
    wheels = [f"demo-1.0.1-cp3{n}-cp3{n}-manylinux_2_17_x86_64.manylinux2014_x86_64.whl" for n in (10, 11, 12, 13)]
    result, sb = _run(tmp_path, key, pypi_source(">=3.10", wheels))
    assert result.document["conditions"]["runtime"]["python"] == "3.13.18"
    assert ("Python 3.13.18: the newest installed minor requires-python admits that the release has a wheel for "
            "(none for 3.14) (requires-python at least 3.10)") in result.outcome["notes"]
    # the static checks read the wheel pip installs on 3.13
    assert [a["filename"] for a in result.document["subject"]["artifacts"]] == [
        "demo-1.0.1.tar.gz", "demo-1.0.1-cp313-cp313-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"]


def test_requires_python_from_the_core_metadata_when_pypi_has_none(tmp_path, key):
    source = pypi_source(None, ["demo-1.0.1-cp312-cp312-manylinux_2_17_x86_64.whl",
                                "demo-1.0.1-cp314-cp314-manylinux_2_17_x86_64.whl"], pkg_info_spec=">=3.13")
    static = package_static.check_pypi(source, "demo", "1.0.1", None)
    assert static.extra["python"]["requires_python"] == ">=3.13" and static.extra["python"]["from"] == "metadata"
    assert static.extra["python"]["minor"] == "3.14"
    # read again for 3.14: the cp314 wheel, not the cp312 one the first pass (the default) read
    assert [a["filename"] for a in static.artifacts] == ["demo-1.0.1.tar.gz",
                                                         "demo-1.0.1-cp314-cp314-manylinux_2_17_x86_64.whl"]
    result, sb = _run(tmp_path, key, source)
    assert result.document["conditions"]["runtime"]["python"] == "3.14.10"


def test_files_that_disagree_use_the_releases_value_and_say_so():
    source = pypi_source(">=3.9", info_spec=">=3.11")
    doc = source.docs["https://pypi.org/pypi/demo/1.0.1/json"]
    doc["urls"].append({**doc["urls"][0], "filename": "demo-1.0.1.zip", "requires_python": ">=3.13"})
    spec, where, note = package_static.requires_python(doc)
    assert (spec, where) == (">=3.11", "pypi_release")
    assert note == "the release's files declare 2 different requires-python values; at least 3.11 was used"


def test_an_mcp_server_from_pypi_gets_the_same_choice(tmp_path, key):
    result, sb = _run(tmp_path, key, pypi_source(">=3.13"), kind="mcp_server")
    assert result.document["conditions"]["runtime"]["python"] == "3.14.10"
    assert _phase(sb, "mcp-initialize").argv == ["/home/agent/project/.venv/bin/demo"]
    # the previous release's listing (its own sandbox) is set up on the same CPython
    script = det._setup_script("pypi", det._venv_interpreter(det.PythonChoice("3.14", "3.14.10", "", True)))
    assert "&& /usr/local/bin/python3.14 -m venv /home/agent/project/.venv &&" in script


def test_an_older_image_without_the_list_keeps_its_python(tmp_path, key):
    result, sb = _run(tmp_path, key, pypi_source(">=3.13"), sandbox=FakeSandbox)
    assert result.document["conditions"]["runtime"]["python"] == "3.12.4"  # setup's python3
    assert _phase(sb, "venv").argv[2].startswith("python3 -m venv ")
    assert not any(note.startswith("Python ") for note in result.outcome["notes"])


def test_an_image_with_other_minors_chooses_among_its_own_and_says_what_was_read(tmp_path, key):
    class Older(ImageSandbox):
        def run_phase(self, phase, env, timeout, out_dir):
            result = super().run_phase(phase, env, timeout, out_dir)
            if phase.name == "setup":
                (out_dir / "setup.stdout.txt").write_text("Python 3.12.16\npython-minor 3.12 Python 3.12.16\n"
                                                          "python-minor 3.13 Python 3.13.18\n")
            return result

    result, sb = _run(tmp_path, key, pypi_source(">=3.13"), sandbox=Older)
    assert result.document["conditions"]["runtime"]["python"] == "3.13.18"
    assert ("The static checks read the files pip installs on CPython 3.14; the release ran on CPython 3.13, so a "
            "wheel for it was not inspected.") in result.document["limitations"]


def test_a_skill_that_admits_no_installed_minor_says_so_without_touching_pip():
    python = det.PythonChoice("3.12", "3.12.16", "", False, ">=3.15", False, ("3.10", "3.12"))
    assert det._python_limitation(python, "agent_skill") == (
        "The skill's requires-python (at least 3.15) admits none of the image's CPython minors (3.10, 3.12); its "
        "scripts ran on CPython 3.12.16, the default; code that needs another Python may have behaved differently.")
    plan = det.skill_plan("a.tar.gz", ".claude/skills/x", "", ["requirements.txt"], [], [])
    det.ignore_requires_python(plan)  # a skill's installs are sh scripts: never flagged
    assert "--ignore-requires-python" not in plan[0].argv[2]


def test_an_npm_release_has_no_venv(tmp_path, key):
    from test_detonate import install_demo as install_npm
    from test_package_static import npm_source

    src = npm_source("demo-pkg", {"1.0.1": {"files": {"index.js": "1"}}})
    boxes = []

    def factory(run_dir, home, **kw):
        sb = ImageSandbox(run_dir, home, script={"install": install_npm})
        boxes.append(sb)
        return sb

    result = det.detonate("npm", "demo-pkg", "1.0.1", key, tmp_path / "out", static_source=src, sandbox_factory=factory,
                          rng=random.Random(2))
    assert "venv" not in [p.name for p in boxes[0].ran]
    assert result.document["conditions"]["runtime"]["python"] == "3.12.16"  # the image's python3


def _skill_host(tmp_path, files):
    from test_skill_imports import _host

    return _host(tmp_path, files)


def test_a_skill_follows_what_its_scripts_and_pyproject_declare(tmp_path, key, monkeypatch):
    script = b"# /// script\n# requires-python = \">=3.11\"\n# dependencies = []\n# ///\nprint('hi')\n"
    host, oid = _skill_host(tmp_path, {"SKILL.md": b"Run scripts/tool.py", "scripts/tool.py": script,
                                       "pyproject.toml": b"[project]\nname = \"x\"\nrequires-python = \"<3.14\"\n"})
    monkeypatch.setattr(package_static, "HttpSource", lambda: DictSource())
    boxes = []

    def factory(run_dir, home, **kw):
        sb = ImageSandbox(run_dir, home, script={"install": lambda sb, phase: sb.write(".claude/skills/r/SKILL.md", "x") or 0})
        boxes.append(sb)
        return sb

    result = det.detonate("git", "github.com/o/r", oid, key, tmp_path / "out", static_source=ss.LocalGitSource(host),
                          sandbox_factory=factory, rng=random.Random(1), kind="agent_skill")
    assert result.document["conditions"]["runtime"]["python"] == "3.13.18"  # >=3.11 and <3.14
    assert ("Python 3.13.18: the newest installed minor requires-python admits (requires-python below 3.14, "
            "at least 3.11, declared in pyproject.toml, scripts/tool.py)") in result.outcome["notes"]
    assert _phase(boxes[0], "skill-scripts").argv[2].count("/home/agent/project/.venv/bin/python ") == 1


def test_inline_script_metadata():
    block = b"# /// script\n# requires-python = \">=3.12\"\n# [tool.x]\n# a = \"# ///\"\n# ///\nimport os\n"
    assert ss.inline_requires_python(block) == ">=3.12"
    assert ss.inline_requires_python(b"# /// script\n# requires-python = \">=3.12\"\nimport os\n") is None  # unclosed
    assert ss.inline_requires_python(b"import os\n") is None
    assert ss.inline_requires_python(b"# /// script\n# requires-python = [\n# ///\n") is None  # not TOML


@pytest.mark.parametrize("filename,minor,fits", [
    ("x-1.0-py3-none-any.whl", "3.10", True),
    ("x-1.0-py311-none-any.whl", "3.12", True),
    ("x-1.0-py313-none-any.whl", "3.12", False),
    ("x-1.0-cp313-cp313-manylinux_2_17_x86_64.whl", "3.13", True),
    ("x-1.0-cp313-cp313-manylinux_2_17_x86_64.whl", "3.14", False),
    ("x-1.0-cp313-cp313t-manylinux_2_17_x86_64.whl", "3.13", False),  # free-threaded build only
    ("x-1.0-cp39-abi3-manylinux_2_28_x86_64.whl", "3.10", True),
    ("x-1.0-cp314-abi3-manylinux_2_28_x86_64.whl", "3.13", False),
    ("x-1.0-cp312-none-linux_x86_64.whl", "3.12", True),
    ("x-1.0-cp3²-cp312-manylinux_2_17_x86_64.whl", "3.12", False),
])
def test_wheel_fit_per_minor(filename, minor, fits):
    assert package_static.wheel_fits_sandbox(filename, minor) is fits


def test_the_image_lists_and_site_packages():
    assert det.python_minors(SETUP) == VERSIONS
    assert det.python_minors("python-minor 3.13 Python 3.12.0\npython-minor x Python 3.1.1\n") == {}
    assert det.site_packages("3.13.18") == "project/.venv/lib/python3.13/site-packages"
    assert det.site_packages(None) == det.SITE_PACKAGES == "project/.venv/lib/python3.12/site-packages"
    assert det.site_packages("../x") == det.SITE_PACKAGES
    assert "while read -r m rest" in det._setup_script("pypi") and "-m venv" not in det._setup_script("pypi")


def test_static_json_records_the_choice(tmp_path, key):
    result, _ = _run(tmp_path, key, pypi_source(">=3.13"))
    static = json.loads((result.run_dir / "static.json").read_text())
    assert static["extra"]["python"] == {"requires_python": ">=3.13", "from": "pypi_files", "minor": "3.14", "wheels": []}
