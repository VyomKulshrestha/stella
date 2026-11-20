"""Static checks on a release, before anything runs: each finding fires on what it names and stays
quiet on ordinary code (a lodash-style upgrade, an embedded wasm blob)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile
import time
import zipfile

import pytest

from blackbox import package_static as ps
from blackbox.package_static import StaticError

REG = "https://registry.npmjs.org"


class DictSource:
    def __init__(self, docs=None, blobs=None):
        self.docs, self.blobs = docs or {}, blobs or {}

    def json(self, url):
        if url in self.docs:
            return self.docs[url]
        raise StaticError("HTTP 404")

    def bytes(self, url, limit=ps.MAX_ARTIFACT):
        if url in self.blobs:
            return self.blobs[url]
        raise StaticError("HTTP 404")


def tgz(files: dict[str, str | bytes], prefix: str = "package/") -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as tar:
        for path, content in files.items():
            data = content.encode() if isinstance(content, str) else content
            info = tarfile.TarInfo(prefix + path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return raw.getvalue()


def sri(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def npm_source(name: str, versions: dict[str, dict]) -> DictSource:
    """versions: {version: {"files": {...}, "meta": {...}}}"""
    doc = {"name": name, "versions": {}}
    blobs = {}
    for version, spec in versions.items():
        files = {"package.json": json.dumps({"name": name, "version": version, **spec.get("manifest", {})}),
                 **spec["files"]}
        data = tgz(files)
        url = f"{REG}/{name}/-/{name.split('/')[-1]}-{version}.tgz"
        blobs[url] = data
        dist = {"tarball": url, "integrity": sri(data)}
        if spec.get("attestations"):
            dist["attestations"] = {"url": "x", "provenance": {"predicateType": "https://slsa.dev/provenance/v1"}}
        doc["versions"][version] = {"name": name, "version": version, "dist": dist, **spec.get("meta", {}),
                                    **spec.get("manifest", {})}
    return DictSource({f"{REG}/{name.replace('/', '%2F')}": doc}, blobs)


LODASH_LIKE = "var root = freeGlobal || Function('return this')();\nfunction chunk(a){return a}\nmodule.exports = chunk;\n"


def test_ordinary_upgrade_has_no_findings():
    src = npm_source("lodash", {
        "4.17.20": {"files": {"lodash.js": LODASH_LIKE}, "meta": {"_npmUser": {"name": "bnjmnt4n"}}, "attestations": True},
        "4.17.21": {"files": {"lodash.js": LODASH_LIKE + "// fix\n"}, "meta": {"_npmUser": {"name": "bnjmnt4n"}},
                    "attestations": True},
    })
    result = ps.check_npm(src, "lodash", "4.17.21", "4.17.20")
    assert result.findings == [] and result.found and not result.mismatch
    assert result.artifacts[0]["filename"] == "lodash-4.17.21.tgz" and len(result.artifacts[0]["sha256"]) == 64


def test_install_script_and_build_step_added():
    src = npm_source("pkg", {
        "1.0.0": {"files": {"index.js": "x"}, "manifest": {"scripts": {"install": "node a.js"}}},
        "1.1.0": {"files": {"index.js": "x", "binding.gyp": "{}"},
                  "manifest": {"scripts": {"install": "node b.js", "postinstall": "node c.js"}}},
    })
    checks = [(f["check"], f["detail"]) for f in ps.check_npm(src, "pkg", "1.1.0", "1.0.0").findings]
    assert ("install_script_changed", "scripts.install changed since 1.0.0") in checks
    assert ("install_script_added", "scripts.postinstall added (absent in 1.0.0)") in checks
    assert any(c == "build_step_added" for c, _ in checks)


@pytest.mark.parametrize("code,expected", [
    ("eval(atob('Y29uc29sZS5sb2coMSk='))", "decoded data passed straight"),
    ("new Function(Buffer.from(x, 'base64').toString())()", "decoded data passed straight"),
    ("var _0xab12=1;" * 120, "obfuscator-style identifiers"),
    ("const blob = '" + "QUJD" * 400 + "'; const s = Buffer.from(blob, 'base64'); eval(s.toString());",
     "1600-character encoded blob"),
    # an embedded wasm/font blob that is decoded but never executed is ordinary
    ("const wasm = '" + "QUJD" * 400 + "'; WebAssembly.instantiate(Buffer.from(wasm, 'base64'));", None),
    (LODASH_LIKE, None),
])
def test_obfuscation_signals(code, expected):
    found = ps.js_signals(code)["obfuscation"]
    assert (found is None) if expected is None else (expected in found)


def test_python_obfuscation_and_imports():
    assert "decoded data" in ps.py_signals("import base64\nexec(base64.b64decode('cHJpbnQoMSk='))\n")["obfuscation"]
    assert ps.py_signals("import ast\nast.literal_eval(x)\nre.compile('a')\n")["obfuscation"] is None
    sig = ps.py_signals("from urllib import request\nimport subprocess as sp\n")
    assert sig["network"] and sig["spawn"]
    assert not ps.py_signals("from urllib.parse import quote\nimport os\n")["network"]


def test_obfuscation_already_in_the_previous_version_is_not_new():
    obf = "eval(atob('Y29uc29sZS5sb2coMSk='))"
    src = npm_source("pkg", {"1.0.0": {"files": {"a.js": obf}}, "1.0.1": {"files": {"a.js": obf + "\n"}}})
    assert ps.check_npm(src, "pkg", "1.0.1", "1.0.0").findings == []


def test_new_spawn_and_network_use():
    src = npm_source("pkg", {
        "1.0.0": {"files": {"index.js": "module.exports = 1;"}},
        "1.0.1": {"files": {"index.js": "const cp = require('node:child_process');", "net.js": "fetch('https://x')"}},
    })
    details = [f["detail"] for f in ps.check_npm(src, "pkg", "1.0.1", "1.0.0").findings if f["check"] == "new_capability"]
    assert details == ["process spawning added since 1.0.0: index.js", "network module use added since 1.0.0: net.js"]


def test_publisher_maintainer_and_provenance():
    src = npm_source("pkg", {
        "1.0.0": {"files": {"i.js": "1"}, "attestations": True,
                  "meta": {"_npmUser": {"name": "alice"}, "maintainers": [{"name": "alice"}]}},
        "1.0.1": {"files": {"i.js": "1"},
                  "meta": {"_npmUser": {"name": "mallory"}, "maintainers": [{"name": "alice"}, {"name": "mallory"}]}},
    })
    checks = {f["check"]: f["detail"] for f in ps.check_npm(src, "pkg", "1.0.1", "1.0.0").findings}
    assert checks["publisher_changed"] == "published by mallory; 1.0.0 was published by alice"
    assert checks["maintainer_added"] == "maintainers added since 1.0.0: mallory"
    assert checks["provenance_missing"] == "1.0.0 was published with provenance attestations; 1.0.1 has none"


def test_digest_mismatches_are_reported():
    src = npm_source("pkg", {"1.0.0": {"files": {"i.js": "1"}}})
    good = ps.check_npm(src, "pkg", "1.0.0", None)
    assert good.mismatch is None
    bad_job = ps.check_npm(src, "pkg", "1.0.0", None, job_artifacts=[{"filename": "pkg-1.0.0.tgz", "sha256": "0" * 64}])
    assert "the job names sha256" in bad_job.mismatch
    url = f"{REG}/pkg/-/pkg-1.0.0.tgz"
    src.blobs[url] = tgz({"package.json": "{}", "i.js": "tampered"})
    assert "integrity" in ps.check_npm(src, "pkg", "1.0.0", None).mismatch


def test_missing_release_and_missing_package():
    src = npm_source("pkg", {"1.0.0": {"files": {"i.js": "1"}}})
    missing = ps.check_npm(src, "pkg", "9.9.9", None)
    assert not missing.found and missing.missing_release
    absent = ps.check_npm(DictSource(), "nope", "1.0.0", None)
    assert not absent.found and absent.missing_release
    previous_gone = ps.check_npm(src, "pkg", "1.0.0", "0.0.1")
    assert previous_gone.previous_found is False and "change-based" in previous_gone.notes[0]


def test_archive_reading_is_bounded_and_skips_traversal(monkeypatch):
    data = tgz({"ok.js": "1", "../escape.js": "2", "big.bin": b"x" * 50})
    files = ps.read_archive(data, "p.tgz", strip_first=True)
    assert set(files) == {"ok.js", "big.bin"}
    monkeypatch.setattr(ps, "MAX_MEMBER_SIZE", 10)
    with pytest.raises(StaticError):
        ps.read_archive(data, "p.tgz", strip_first=True)


def test_signal_scans_are_linear():
    adversarial = ("require(" * 20_000) + ("eval(" * 20_000) + ("A" * 300_000) + ("_0x" * 50_000) + ("\\x4" * 50_000)
    started = time.perf_counter()
    ps.js_signals(adversarial)
    ps.py_signals(("import " * 50_000) + ("exec(" * 20_000) + ("from x import " * 20_000))
    assert time.perf_counter() - started < 5.0


@pytest.mark.parametrize("filename,fits", [
    ("requests-2.32.3-py3-none-any.whl", True),
    ("numpy-2.1.0-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", True),
    ("cryptography-44.0.0-cp39-abi3-manylinux_2_28_x86_64.whl", True),
    ("numpy-2.1.0-cp312-cp312-win_amd64.whl", False),
    ("numpy-2.1.0-cp311-cp311-manylinux_2_17_x86_64.whl", False),
    ("x-1.0-cp312-cp312-musllinux_1_2_x86_64.whl", False),
    ("x-1.0-cp312-cp312-manylinux_2_17_aarch64.whl", False),
])
def test_wheel_selection(filename, fits):
    assert ps.wheel_fits_sandbox(filename) is fits


def _zip(files: dict[str, str]) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as zf:
        for path, content in files.items():
            zf.writestr(path, content)
    return raw.getvalue()


def _pypi_source(versions: dict[str, list[tuple[str, bytes]]], provenance: dict[str, dict] | None = None) -> DictSource:
    docs, blobs = {}, {}
    for version, files in versions.items():
        urls = []
        for filename, data in files:
            url = f"https://files.pythonhosted.org/packages/xx/{filename}"
            blobs[url] = data
            urls.append({"filename": filename, "url": url, "digests": {"sha256": hashlib.sha256(data).hexdigest()},
                         "packagetype": "bdist_wheel" if filename.endswith(".whl") else "sdist", "size": len(data)})
        docs[f"https://pypi.org/pypi/demo/{version}/json"] = {"info": {"author_email": "a@example.com"}, "urls": urls}
    for key, doc in (provenance or {}).items():
        docs[key] = doc
    return DictSource(docs, blobs)


def test_pypi_build_step_pth_and_provenance():
    prev_wheel = _zip({"demo/__init__.py": "x = 1\n"})
    cur_sdist = tgz({"setup.py": "from setuptools import setup\nsetup(cmdclass={'install': X})\n",
                     "demo/__init__.py": "import socket\n"}, prefix="demo-1.1/")
    prov = {"https://pypi.org/integrity/demo/1.0/demo-1.0-py3-none-any.whl/provenance":
            {"attestation_bundles": [{"publisher": {"kind": "GitHub", "repository": "a/demo", "workflow": "release.yml"}}]}}
    src = _pypi_source({"1.0": [("demo-1.0-py3-none-any.whl", prev_wheel)], "1.1": [("demo-1.1.tar.gz", cur_sdist)]}, prov)
    result = ps.check_pypi(src, "demo", "1.1", "1.0")
    checks = {f["check"] for f in result.findings}
    assert {"build_step_added", "install_script_added", "new_capability", "provenance_missing"} <= checks
    assert result.artifacts[0]["filename"] == "demo-1.1.tar.gz"

    cur_wheel = _zip({"demo/__init__.py": "x = 2\n", "demo_hook.pth": "import os\n"})
    src = _pypi_source({"1.0": [("demo-1.0-py3-none-any.whl", prev_wheel)],
                        "1.1": [("demo-1.1-py3-none-any.whl", cur_wheel)]})
    details = [f["detail"] for f in ps.check_pypi(src, "demo", "1.1", "1.0").findings]
    assert any(".pth file added" in d for d in details)


def test_pypi_unknown_release():
    result = ps.check_pypi(DictSource(), "demo", "1.0", None)
    assert not result.found and result.missing_release


def test_http_source_only_fetches_registries():
    with pytest.raises(StaticError):
        ps.HttpSource().bytes("https://evil.example.com/x.tgz")
    with pytest.raises(StaticError):
        ps.HttpSource().bytes("http://registry.npmjs.org/x.tgz")
