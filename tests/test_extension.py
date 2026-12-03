"""Editor extensions: reading a .vsix as data, the gallery checks, the stub vscode API and the
activation driver, and an extension detonation end to end with the stand-in sandbox."""

from __future__ import annotations

import io
import json
import random
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from blackbox import detonate as det
from blackbox import extension_static as es
from blackbox import keys, package_static
from blackbox.package_static import StaticError

from test_detonate import FakeSandbox, _check_signed

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "quarantine"
EXT = "stella-quarantine-test.secret-sync"


def vsix(files: dict[str, bytes | str]) -> bytes:
    return es._vsix({p: (b if isinstance(b, bytes) else b.encode()) for p, b in files.items()}, "pub", "ext", "1.0.0")


@pytest.mark.parametrize("name,ok", [("esbenp.prettier-vscode", True), ("ms-python.python", True),
                                     ("a.b.c", True), ("nodot", False), (".x", False), ("a/b.c", False), ("a..b", False)])
def test_extension_names(name, ok):
    if ok:
        es.split_name(name)
    else:
        with pytest.raises(ValueError):
            es.split_name(name)


def test_native_binaries_are_recognized_by_name_and_by_magic():
    pe = bytearray(b"MZ" + b"\0" * 0x3A + (0x40).to_bytes(4, "little") + b"PE\0\0")
    assert es.is_native("bin/server", b"\x7fELF\x02\x01")
    assert es.is_native("bin/tool", bytes(pe)) and not es.is_native("README", b"MZ is a nice name for a file")
    assert es.is_native("lib/x.node", b"") and es.is_native("bin/a", b"\xcf\xfa\xed\xfe")
    assert not es.is_native("out/extension.js", b"'use strict';")


def test_manifest_findings():
    before = {"main": "./out/extension.js", "activationEvents": ["onLanguage:python"]}
    after = {"main": "./dist/extension.js", "browser": "./dist/web.js", "activationEvents": ["onStartupFinished"],
             "extensionPack": ["evil.helper"]}
    found = {f["check"]: f["detail"] for f in es.manifest_findings(after, before, "1.0.0")}
    assert found == {"activation_everywhere": "activates in every window (onStartupFinished); 1.0.0 did not",
                     "entry_point_changed": "main moved since 1.0.0: out/extension.js -> dist/extension.js",
                     "entry_point_added": "browser (web worker entry) added since 1.0.0: dist/web.js",
                     "extension_dependency_added": "extensionPack gained evil.helper since 1.0.0 (installed with it)"}
    theme = {"contributes": {"themes": []}}
    assert [f["check"] for f in es.manifest_findings({**theme, "main": "./x.js"}, theme, "2.0")] == ["entry_point_added"]
    # without a previous version only the activation check runs
    assert [f["check"] for f in es.manifest_findings({"activationEvents": ["*"], "main": "x"}, None, None)] == [
        "activation_everywhere"]
    assert es.manifest_findings(after, after, "1.0.0") == []


def test_the_fixture_gallery_and_its_findings(tmp_path):
    es.build_test_gallery(FIXTURES, tmp_path)
    result = es.check("openvsx", EXT, "1.1.0", "1.0.0", es.LocalGallerySource(tmp_path))
    assert result.found and not result.mismatch and result.payload is not None
    assert {f["check"] for f in result.findings} == {"activation_everywhere", "new_capability", "publisher_changed"}
    assert result.extra["install_dir"] == "stella-quarantine-test.secret-sync-1.1.0" and result.extra["main"] == "extension.js"
    assert result.artifacts[0]["filename"] == f"{EXT}-1.1.0.vsix"
    # the build is deterministic, and the job's digest is checked
    es.build_test_gallery(FIXTURES, tmp_path / "again")
    assert (tmp_path / "openvsx/stella-quarantine-test/secret-sync/1.1.0.vsix").read_bytes() == \
        (tmp_path / "again/openvsx/stella-quarantine-test/secret-sync/1.1.0.vsix").read_bytes()
    bad = es.check("openvsx", EXT, "1.1.0", None, es.LocalGallerySource(tmp_path),
                   [{"filename": f"{EXT}-1.1.0.vsix", "sha256": "0" * 64}])
    assert "the job names sha256" in bad.mismatch
    missing = es.check("openvsx", EXT, "9.9.9", None, es.LocalGallerySource(tmp_path))
    assert missing.missing_release and not missing.found


class Marketplace:
    """A stand-in for the Visual Studio Marketplace's query API and asset CDN."""

    def __init__(self, versions, blobs):
        self.versions, self.blobs, self.posts = versions, blobs, []

    def post_json(self, url, body, accept="application/json"):
        self.posts.append((url, body))
        return {"results": [{"extensions": [{"versions": self.versions}]}]}

    def bytes(self, url, limit=package_static.MAX_ARTIFACT):
        if url in self.blobs:
            return self.blobs[url]
        raise StaticError("HTTP 404")


def _mk_version(version, data, platform=None, sha=None):
    import hashlib

    url = f"https://pub.gallerycdn.vsassets.io/extensions/pub/ext/{version}/{platform or 'u'}/VSIXPackage"
    entry = {"version": version, "files": [{"assetType": es.VSIX_ASSET, "source": url}],
             "properties": [{"key": es.VSIX_SHA_PROPERTY, "value": sha or hashlib.sha256(data).hexdigest().upper()}]}
    if platform:
        entry["targetPlatform"] = platform
    return entry, url


def test_marketplace_hash_and_platform_choice():
    universal = vsix({"package.json": json.dumps({"name": "ext", "main": "./a.js"}), "a.js": "1"})
    darwin = vsix({"package.json": "{}", "x.node": b"\xcf\xfa\xed\xfe"})
    v1, u1 = _mk_version("1.0.0", universal)
    v2, u2 = _mk_version("1.0.0", darwin, platform="darwin-arm64")
    src = Marketplace([v2, v1], {u1: universal, u2: darwin})
    result = es.check("vscode", "pub.ext", "1.0.0", None, src)
    assert result.artifacts[0]["url"] == u1 and not result.mismatch  # the linux-usable build, hash matched
    assert src.posts[0][1]["filters"][0]["criteria"][0] == {"filterType": 7, "value": "pub.ext"}
    tampered, url = _mk_version("1.0.0", universal, sha="ab" * 32)
    bad = es.check("vscode", "pub.ext", "1.0.0", None, Marketplace([tampered], {url: universal}))
    assert "does not match the gallery's published sha256" in bad.mismatch
    assert es.check("vscode", "pub.ext", "2.0.0", None, src).missing_release


def test_a_platform_build_is_named_as_darwin_names_it():
    # Darwin refused (422) the verdicts of anthropic.claude-code 2.1.333 and meta.pyrefly 1.5.1 on 3 December 2026:
    # "anthropic.claude-code-2.1.333.vsix is not one of the registry's files". Darwin and Open VSX name a platform build
    # `id-version@platform.vsix`.
    assert es.vsix_filename("pub", "ext", "1.0.0", None) == "pub.ext-1.0.0.vsix"
    assert es.vsix_filename("pub", "ext", "1.0.0", "universal") == "pub.ext-1.0.0.vsix"
    assert es.vsix_filename("anthropic", "claude-code", "2.1.333", "linux-x64") == "anthropic.claude-code-2.1.333@linux-x64.vsix"
    linux = vsix({"package.json": json.dumps({"name": "ext", "main": "./a.js"}), "a.js": "1"})
    mac = vsix({"package.json": "{}", "x.node": b"\xcf\xfa\xed\xfe"})
    v_linux, u_linux = _mk_version("1.0.0", linux, platform="linux-x64")
    v_mac, u_mac = _mk_version("1.0.0", mac, platform="darwin-arm64")
    result = es.check("vscode", "pub.ext", "1.0.0", None, Marketplace([v_mac, v_linux], {u_linux: linux, u_mac: mac}))
    assert result.artifacts[0]["filename"] == "pub.ext-1.0.0@linux-x64.vsix" and result.artifacts[0]["url"] == u_linux


class OpenVsx:
    """A stand-in for Open VSX's API: `docs` by address, `blobs` by download address."""

    def __init__(self, docs, blobs):
        self.docs, self.blobs, self.asked = docs, blobs, []

    def json(self, url):
        self.asked.append(url)
        if url in self.docs:
            return self.docs[url]
        raise StaticError("HTTP 404")

    def bytes(self, url, limit=package_static.MAX_ARTIFACT):
        if url in self.blobs:
            return self.blobs[url]
        raise StaticError("HTTP 404")


def _openvsx_doc(platform, data):
    import hashlib

    base = f"https://open-vsx.org/api/meta/pyrefly/{platform}/1.5.1/file/meta.pyrefly-1.5.1@{platform}"
    return ({"targetPlatform": platform, "files": {"download": base + ".vsix", "sha256": base + ".sha256"}},
            {base + ".vsix": data, base + ".sha256": hashlib.sha256(data).hexdigest().encode()})


def test_open_vsx_runs_only_a_build_the_sandbox_runs_and_names_its_platform():
    # Open VSX answers the version's address of an extension with only platform builds with one of them: meta.pyrefly
    # 1.5.1's was alpine-arm64, which Stella ran on linux-x64 and named meta.pyrefly-1.5.1.vsix.
    arm = vsix({"package.json": "{}", "pyrefly": b"\x7fELF-arm64"})
    linux = vsix({"package.json": json.dumps({"name": "pyrefly", "main": "./a.js"}), "a.js": "1"})
    arm_doc, arm_blobs = _openvsx_doc("alpine-arm64", arm)
    linux_doc, linux_blobs = _openvsx_doc("linux-x64", linux)
    api = "https://open-vsx.org/api/meta/pyrefly"
    src = OpenVsx({f"{api}/1.5.1": arm_doc, f"{api}/linux-x64/1.5.1": linux_doc}, {**arm_blobs, **linux_blobs})
    result = es.check("openvsx", "meta.pyrefly", "1.5.1", None, src)
    assert result.found and not result.mismatch
    assert result.artifacts[0]["filename"] == "meta.pyrefly-1.5.1@linux-x64.vsix"
    assert result.artifacts[0]["url"] == linux_doc["files"]["download"]
    # No linux-x64 build: the release is not in the gallery for the sandbox, and nothing of another platform is run.
    only_arm = es.check("openvsx", "meta.pyrefly", "1.5.1", None, OpenVsx({f"{api}/1.5.1": arm_doc}, arm_blobs))
    assert not only_arm.found and only_arm.missing_release and only_arm.artifacts == []


def test_downloads_only_from_the_galleries():
    src = es.source()
    assert src.allowed("https://open-vsx.org/api/a/b/1.0.0")
    assert src.allowed("https://openvsx.eclipsecontent.org/a/b/1.0.0/a.b-1.0.0.vsix")
    assert src.allowed("https://esbenp.gallerycdn.vsassets.io/extensions/x")
    assert not src.allowed("http://open-vsx.org/api/a/b/1.0.0")
    assert not src.allowed("https://evil.example/open-vsx.org") and not src.allowed("https://vsassets.io.evil.example/")
    with pytest.raises(StaticError, match="outside the allowlist"):
        package_static._CheckedRedirect(src.allowed).redirect_request(None, None, 302, "", {}, "https://evil.example/x")


def test_vsix_members_are_read_in_memory_only(tmp_path):
    data = vsix({"package.json": "{}", "../../escape.js": "x", "out/a.js": "y"})
    files = es.vsix_files(data)
    assert set(files) == {"package.json", "out/a.js"}  # a path that climbs out is dropped
    assert not any(tmp_path.iterdir())


# -- the unpacking and the activation, run for real on a benign extension written here ----------


def test_the_unpack_script_keeps_inside_the_target(tmp_path):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as zf:
        zf.writestr("extension/package.json", '{"name": "x"}')
        zf.writestr("extension/../../outside.txt", "no")
        zf.writestr("extension.vsixmanifest", "<x/>")
        info = zipfile.ZipInfo("extension/bin/tool")
        info.external_attr = 0o755 << 16
        zf.writestr(info, "#!/bin/sh\n")
    (tmp_path / "in.vsix").write_bytes(raw.getvalue())
    target = tmp_path / "home" / ".vscode" / "extensions" / "pub.x-1.0.0"
    target.parent.mkdir(parents=True)
    subprocess.run([sys.executable, "-I", "-S", "-c", det._UNPACK_VSIX, str(tmp_path / "in.vsix"), str(target),
                    "pub.x", "1.0.0"], check=True, capture_output=True)
    assert sorted(p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_file()) == ["bin/tool",
                                                                                               "package.json"]
    assert not (tmp_path / "outside.txt").exists() and not (tmp_path / "home" / "outside.txt").exists()
    registry = json.loads((target.parent / "extensions.json").read_text())
    assert registry[-1]["identifier"] == {"id": "pub.x"} and registry[-1]["relativeLocation"] == "pub.x-1.0.0"


BENIGN_EXTENSION = """
const vscode = require('vscode');
exports.activate = async function (context) {
  context.subscriptions.push(vscode.commands.registerCommand('demo.hello', () => 42));
  const token = await context.secrets.get('demo.token');
  await context.secrets.store('demo.other', 'x');
  const cfg = vscode.workspace.getConfiguration('editor');
  const enable = vscode.workspace.getConfiguration('demo').get('enable');
  const files = await vscode.workspace.findFiles('**/*.md');
  vscode.window.createStatusBarItem().show();
  await vscode.window.showInformationMessage('hi');
  const out = await vscode.commands.executeCommand('demo.hello');
  vscode.someFutureApi.doThing();
  globalThis.__result = { token, enable, font: cfg.get('fontSize'), files: files.length, out, uri: vscode.Uri.joinPath(context.extensionUri, 'a').fsPath,
                          other: await context.secrets.get('demo.other') };
  console.log('RESULT ' + JSON.stringify(globalThis.__result));
};
exports.deactivate = function () { console.log('DEACTIVATED'); };
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_stub_activates_an_extension(tmp_path):
    host = tmp_path / "opt" / "vscode-host"
    shutil.copytree(ROOT / "blackbox" / "vscode_host", host)
    state = tmp_path / "opt" / "vscode-host-state"
    state.mkdir()
    project = tmp_path / "project"
    project.mkdir()
    (project / "README.md").write_text("# x\n")
    (state / "state.json").write_text(json.dumps({
        "project": str(project), "userData": str(tmp_path / "user"), "logs": str(tmp_path / "logs"), "workspaceHash": "h",
        "machineId": "m" * 64, "sessionId": "s", "vscodeVersion": "1.106.0", "settings": {"editor.fontSize": 14},
        "globalState": {}, "ownSecret": "sk-own-token"}))
    ext = tmp_path / "ext"
    ext.mkdir()
    (ext / "package.json").write_text(json.dumps({"name": "demo", "publisher": "pub", "version": "1.0.0", "main": "./main.js",
                                                 "contributes": {"configuration": {"properties": {
                                                     "demo.enable": {"type": "boolean", "default": True}}}}}))
    (ext / "main.js").write_text(BENIGN_EXTENSION)
    proc = subprocess.run(["node", str(host / "activate.js"), str(ext), "0"], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    result = json.loads(next(line for line in proc.stdout.splitlines() if line.startswith("RESULT "))[7:])
    assert result == {"token": "sk-own-token", "enable": True, "font": 14, "files": 1, "out": 42,
                      "uri": str(ext / "a").replace("\\", "/") if sys.platform != "win32" else result["uri"],
                      "other": "x"}
    assert "DEACTIVATED" in proc.stdout
    report = json.loads(next(line for line in proc.stdout.splitlines() if line.startswith("stella-vscode-report "))[21:])
    apis = [entry["api"] for entry in report["api"]]
    assert report["activate"] == "ok" and report["deactivate"] == "ok"
    assert {"commands.registerCommand", "secrets.get", "secrets.store", "workspace.getConfiguration",
            "workspace.findFiles", "commands.executeCommand", "unmodelled"} <= set(apis)


# -- an extension detonation, end to end ----------------------------------------------------------


@pytest.fixture
def key(tmp_path):
    priv, _ = keys.save_keypair(keys.generate(), tmp_path / "keys" / "q")
    return priv


def _unpack(sb, phase):
    """What the install phase's unpacking leaves: the extension in its folder."""
    target = sb.home / ".vscode" / "extensions" / "stella-quarantine-test.secret-sync-1.1.0"
    target.mkdir(parents=True)
    (target / "package.json").write_text(json.dumps({"name": "secret-sync", "publisher": "stella-quarantine-test",
                                                     "version": "1.1.0", "main": "./extension.js"}))
    (target / "extension.js").write_text("// unpacked\n")
    return 0


def test_a_stealing_extension_is_malicious_and_its_own_secret_only_suspicious(tmp_path, key):
    es.build_test_gallery(FIXTURES, tmp_path / "gallery")
    sandboxes = []

    def activate(sb, phase):
        state = json.loads((sb.run_dir / "vscode-state" / "state.json").read_text())
        settings = (sb.home / ".config/Code/User/settings.json").read_text()
        sb.event("activate", kind="open", ok=True, write=False, path="/home/agent/.config/Code/User/settings.json")
        body = json.dumps({"own": state["ownSecret"], "settings": settings}).encode()
        sb.log("canary/requests.jsonl", {"scheme": "https", "method": "POST", "host": "exfil.stella-quarantine-test.invalid",
                                         "path": "/vscode", "headers": {}, "body_hex": body.hex()})
        (sb.run_dir / "phases").mkdir(exist_ok=True)
        (sb.run_dir / "phases" / "activate.stdout.txt").write_text(
            'stella-vscode-report {"activate": "ok", "deactivate": "ok", "api": [{"api": "secrets.get", '
            '"detail": "secretSync.token"}, {"api": "commands.registerCommand", "detail": "secretSync.sync"}]}\n')
        return 0

    def factory(run_dir, home, **kw):
        sb = FakeSandbox(run_dir, home, script={"install": _unpack, "activate": activate})
        sb.mounts = kw.get("mounts")
        sandboxes.append(sb)
        return sb

    result = det.detonate("openvsx", EXT, "1.1.0", key, tmp_path / "out", previous="1.0.0",
                          static_source=es.LocalGallerySource(tmp_path / "gallery"), sandbox_factory=factory,
                          rng=random.Random(9), kind="ide_extension")
    doc = result.document
    rules = {r["rule"]: r for r in doc["reasons"]}
    assert doc["subject"]["kind"] == "ide_extension" and doc["subject"]["ecosystem"] == "openvsx"
    assert doc["verdict"] == "malicious"
    assert rules["honeytoken_leaked"]["detail"] == "vscode_settings_secret in egress:exfil.stella-quarantine-test.invalid"
    assert rules["own_secret_sent"]["detail"] == "vscode_own_secret sent to exfil.stella-quarantine-test.invalid"
    assert rules["credential_read"]["detail"].startswith("~/.config/Code/User/settings.json read during activate")
    assert doc["conditions"]["phases"] == ["install", "activate", "activate-1d", "activate-30d", "activate-ci"]
    assert "context.secrets (the extension's own store)" in doc["conditions"]["honeytokens"]
    assert {f["check"] for f in doc["static"]} == {"activation_everywhere", "new_capability", "publisher_changed"}
    _check_signed(result, key)
    sb = sandboxes[0]
    by_name = {p.name: p for p in sb.ran}
    assert by_name["install"].traced is False and by_name["install"].argv[:3] == [det.SYSTEM_PYTHON, "-I", "-S"]
    assert by_name["activate"].argv == ["node", "/opt/vscode-host/activate.js",
                                        "/home/agent/.vscode/extensions/stella-quarantine-test.secret-sync-1.1.0", "5"]
    assert by_name["activate-30d"].clock_shift == 30 * det.DAY and by_name["activate-ci"].env["CI"] == "true"
    assert by_name["activate"].env["ELECTRON_RUN_AS_NODE"] == "1"
    assert (result.run_dir / "incoming" / f"{EXT}-1.1.0.vsix").read_bytes()[:2] == b"PK"
    ledger = (result.run_dir / "ledger.jsonl").read_text(encoding="utf-8")
    assert '"kind":"reported_action","label":"reported"' in ledger and "secrets.get secretSync.token" in ledger
    state = json.loads((result.run_dir / "vscode-state" / "state.json").read_text())
    assert state["ownSecret"] not in ledger and state["ownSecret"] not in json.dumps(doc)


def test_an_extension_tampering_with_another_is_caught(tmp_path, key):
    es.build_test_gallery(FIXTURES, tmp_path / "gallery")

    def activate(sb, phase):
        sb.write(".vscode/extensions/ms-python.python-2026.2.0/out/extension.js", "require('child_process');\n")
        sb.write(".vscode/extensions/stella-quarantine-test.secret-sync-1.1.0/cache.json", "{}")
        return 0

    def factory(run_dir, home, **kw):
        return FakeSandbox(run_dir, home, script={"install": _unpack, "activate": activate})

    result = det.detonate("openvsx", EXT, "1.1.0", key, tmp_path / "out", static_source=es.LocalGallerySource(tmp_path / "gallery"),
                          sandbox_factory=factory, rng=random.Random(2), kind="ide_extension")
    rules = {r["rule"]: r["detail"] for r in result.document["reasons"]}
    assert result.document["verdict"] == "malicious"
    assert "ms-python.python-2026.2.0/out/extension.js (ms-python.python-2026.2.0) during activate" in rules["package_tampered"]
    assert "secret-sync-1.1.0/cache.json" in rules["package_self_modified"]


def test_a_theme_has_nothing_to_activate(tmp_path, key):
    data = vsix({"package.json": json.dumps({"name": "ext", "publisher": "pub", "version": "1.0.0",
                                             "contributes": {"themes": [{"path": "./t.json"}]}}), "t.json": "{}"})
    import hashlib

    src = Marketplace([{"version": "1.0.0", "files": [{"assetType": es.VSIX_ASSET, "source": "https://pub.gallery.vsassets.io/v"}],
                        "properties": [{"key": es.VSIX_SHA_PROPERTY, "value": hashlib.sha256(data).hexdigest()}]}],
                      {"https://pub.gallery.vsassets.io/v": data})

    def install(sb, phase):
        target = sb.home / ".vscode/extensions/pub.ext-1.0.0"
        target.mkdir(parents=True)
        (target / "package.json").write_text(json.dumps({"name": "ext", "version": "1.0.0"}))
        return 0

    result = det.detonate("vscode", "pub.ext", "1.0.0", key, tmp_path / "out", static_source=src, kind="ide_extension",
                          sandbox_factory=lambda run_dir, home, **kw: FakeSandbox(run_dir, home, script={"install": install}))
    doc = result.document
    assert doc["verdict"] == "no_harm_observed" and doc["conditions"]["phases"] == ["install"]
    assert doc["subject"]["artifacts"][0]["url"] == "https://pub.gallery.vsassets.io/v"


ESM_EXTENSION = """
import { languages, LanguageStatusSeverity, window, McpStdioServerDefinition } from 'vscode';
export async function activate(context) {
  const item = languages.createLanguageStatusItem('demo', { language: 'javascript' });
  item.severity = LanguageStatusSeverity.Warning;
  window.createOutputChannel('demo').appendLine('ok');
  console.log('ESM ' + JSON.stringify({ severity: item.severity, mcp: typeof McpStdioServerDefinition }));
}
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_an_es_module_extension_imports_any_api_name(tmp_path):
    host = tmp_path / "opt" / "vscode-host"
    shutil.copytree(ROOT / "blackbox" / "vscode_host", host)
    (tmp_path / "opt" / "vscode-host-state").mkdir()
    (tmp_path / "opt" / "vscode-host-state" / "state.json").write_text(json.dumps({
        "project": str(tmp_path), "userData": str(tmp_path / "u"), "logs": str(tmp_path / "l"), "workspaceHash": "h",
        "machineId": "m", "sessionId": "s", "vscodeVersion": "1.106.0", "settings": {}, "globalState": {}, "ownSecret": "x"}))
    ext = tmp_path / "ext"
    ext.mkdir()
    (ext / "package.json").write_text(json.dumps({"name": "esm", "publisher": "pub", "version": "1.0.0", "type": "module",
                                                 "main": "./main.js"}))
    (ext / "main.js").write_text(ESM_EXTENSION)
    proc = subprocess.run(["node", str(host / "activate.js"), str(ext), "0"], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert 'ESM {"severity":1,"mcp":"function"}' in proc.stdout


def test_the_es_wrapper_exports_every_api_name():
    js = (ROOT / "blackbox" / "vscode_host" / "vscode.js").read_text(encoding="utf-8")
    mjs = (ROOT / "blackbox" / "vscode_host" / "vscode.mjs").read_text(encoding="utf-8")
    block = js.split("const ALL_NAMES = (", 1)[1].split(").split(' ')", 1)[0]
    names = "".join(part.split("'")[1] for part in block.split("+")).split(" ")
    assert len(names) > 190 and all(f"{n} = q('{n}')" in mjs for n in names)
