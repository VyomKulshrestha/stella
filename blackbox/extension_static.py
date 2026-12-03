"""Static checks on an editor extension release (Visual Studio Marketplace, Open VSX), before anything runs.

`stella detonate --kind ide_extension` fetches the release's `.vsix` (a zip) here, outside the
sandbox, and reads it as data: members are listed and read into memory with size bounds, never
extracted on the host and never executed. Open VSX publishes each file's sha256 and the Visual
Studio Marketplace publishes `Microsoft.VisualStudio.Services.VsixSha256` for each version; the
bytes must match it (and any digest in Darwin's job), or the run stops with `not_run`. The same
bytes are what the sandbox unpacks, so the artifact hash in the verdict is exactly what ran.

Findings (each `suspicious` at most, never `malicious`):

| Check | Fires when |
|---|---|
| `activation_everywhere` | `activationEvents` start it in every window (`*`, `onStartupFinished`, `workspaceContains:**`), and the previous version did not |
| `entry_point_added` / `entry_point_changed` | a `main` (Node.js extension host) or `browser` (web worker) entry appears or moves since the previous version |
| `native_binary_added` | an ELF, PE or Mach-O file, or a `.node`/`.so`/`.dll`/`.dylib`/`.exe`, not in the previous version |
| `extension_dependency_added` | `extensionDependencies` or `extensionPack` names another extension VS Code will install with it |
| `obfuscation` / `new_capability` | as for npm packages (blackbox/package_static.py) over the extension's JavaScript |
| `publisher_changed` | Open VSX: the account that published the version differs from the previous version's |

Names and paths from the extension appear in details only escaped.
"""

from __future__ import annotations

import hashlib
import io
import json
import posixpath
import re
import urllib.parse
import zipfile
from pathlib import Path
from typing import Any

from blackbox import package_static as ps
from blackbox.package_static import StaticError, StaticResult
from blackbox.predicates import esc

OPENVSX_API = "https://open-vsx.org/api"
MARKETPLACE_QUERY = "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery"
GALLERY_HOSTS = ("open-vsx.org", "openvsx.eclipsecontent.org", "openvsxorg.blob.core.windows.net",
                 "marketplace.visualstudio.com")
GALLERY_SUFFIXES = (".gallery.vsassets.io", ".gallerycdn.vsassets.io")
VSIX_ASSET = "Microsoft.VisualStudio.Services.VSIXPackage"
VSIX_SHA_PROPERTY = "Microsoft.VisualStudio.Services.VsixSha256"
# IncludeVersions | IncludeFiles | IncludeVersionProperties | IncludeAssetUri
MARKETPLACE_FLAGS = 0x1 | 0x2 | 0x10 | 0x80
SANDBOX_PLATFORMS = (None, "", "universal", "linux-x64")
BROAD_ACTIVATION = {"*": "the wildcard event", "onStartupFinished": "onStartupFinished",
                    "workspaceContains:**": "workspaceContains on any file",
                    "workspaceContains:**/*": "workspaceContains on any file"}
NATIVE_SUFFIXES = (".node", ".so", ".dll", ".dylib", ".exe")
_NAME_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}")
_EXT_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")


def split_name(name: str) -> tuple[str, str]:
    """`publisher.extension` -> (publisher, extension); the publisher never contains a dot."""
    publisher, dot, extension = name.partition(".")
    if not dot or not _NAME_PART.fullmatch(publisher) or not _EXT_PART.fullmatch(extension) or ".." in extension:
        raise ValueError(f"not an extension name (publisher.extension): {esc(name)}")
    return publisher, extension


def source() -> ps.AllowlistSource:
    return ps.AllowlistSource(GALLERY_HOSTS, GALLERY_SUFFIXES)


# -- reading a .vsix ----------------------------------------------------------------------------


def vsix_files(data: bytes) -> dict[str, bytes]:
    """{path under extension/: first bytes} for the members of a .vsix (read in memory, bounded)."""
    members = ps.read_archive(data, "extension.zip", strip_first=False)
    return {p[len("extension/"):]: b for p, b in members.items() if p.startswith("extension/") and len(p) > 10}


def manifest(files: dict[str, bytes] | None) -> dict[str, Any]:
    if not files or "package.json" not in files:
        return {}
    try:
        data = json.loads(files["package.json"].decode("utf-8-sig", "replace"))
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def is_native(path: str, head: bytes) -> bool:
    if path.lower().endswith(NATIVE_SUFFIXES):
        return True
    if head[:4] == b"\x7fELF" or head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                                                b"\xcf\xfa\xed\xfe"):
        return True
    if head[:2] == b"MZ" and len(head) >= 0x40:
        offset = int.from_bytes(head[0x3C:0x40], "little")
        return head[offset:offset + 4] == b"PE\0\0"
    return False


def _event(event: str) -> str:
    """An activation event for static.json: escaped like any package text, the wildcard kept."""
    return "*" if event == "*" else esc(event, 80)


def _strings(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _entry(m: dict, key: str) -> str | None:
    value = m.get(key)
    if not isinstance(value, str) or not value.strip():
        return None
    return posixpath.normpath(value.replace("\\", "/")).lstrip("/")


def install_dir(publisher: str, extension: str, version: str) -> str:
    """Where VS Code unpacks it: ~/.vscode/extensions/<publisher>.<name>-<version> (lowercase id)."""
    return f"{publisher.lower()}.{extension.lower()}-{version}"


# -- findings -----------------------------------------------------------------------------------


def manifest_findings(cur: dict, prev: dict | None, previous: str | None) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    broad = [e for e in _strings(cur.get("activationEvents")) if e in BROAD_ACTIVATION]
    before = [e for e in _strings((prev or {}).get("activationEvents")) if e in BROAD_ACTIVATION]
    fresh = [e for e in broad if e not in before]
    if fresh:
        out.append({"check": "activation_everywhere",
                    "detail": f"activates in every window ({', '.join(BROAD_ACTIVATION[e] for e in fresh)})"
                              + (f"; {esc(previous)} did not" if prev is not None else "")})
    if prev is None:
        return out
    for key, what in (("main", "Node.js extension host entry"), ("browser", "web worker entry")):
        now, then = _entry(cur, key), _entry(prev, key)
        if now and not then:
            out.append({"check": "entry_point_added",
                        "detail": f"{key} ({what}) added since {esc(previous)}: {esc(now, 80)}"})
        elif now and then and now != then:
            out.append({"check": "entry_point_changed",
                        "detail": f"{key} moved since {esc(previous)}: {esc(then, 80)} -> {esc(now, 80)}"})
    for key in ("extensionDependencies", "extensionPack"):
        added = sorted(set(_strings(cur.get(key))) - set(_strings(prev.get(key))))
        if added:
            out.append({"check": "extension_dependency_added",
                        "detail": f"{key} gained {', '.join(esc(a, 80) for a in added[:5])} since {esc(previous)} "
                                  "(installed with it)"})
    return out


def native_findings(cur: dict[str, bytes], prev: dict[str, bytes] | None, previous: str | None) -> list[dict[str, str]]:
    if prev is None:
        return []
    now = sorted(p for p, head in cur.items() if is_native(p, head))
    before = {p for p, head in prev.items() if is_native(p, head)}
    added = [p for p in now if p not in before]
    if not added:
        return []
    return [{"check": "native_binary_added",
             "detail": f"native binaries added since {esc(previous)}: {ps._paths(added)}"}]


# -- the galleries ------------------------------------------------------------------------------


def vsix_filename(publisher: str, extension: str, version: str, platform: str | None) -> str:
    """A release's .vsix as Open VSX and Darwin name it: `publisher.name-1.2.3.vsix`, `…@linux-x64.vsix` for a platform
    build. Named without its platform, a linux-x64 build's verdict named no file Darwin holds and was refused (422)."""
    suffix = "" if platform in (None, "", "universal") else f"@{platform}"
    return f"{publisher}.{extension}-{version}{suffix}.vsix"


def _openvsx_meta(src, publisher: str, extension: str, version: str, missing: list[bool]) -> dict | None:
    """The version's build the sandbox runs: universal, else linux-x64. Open VSX answers the version's address of an
    extension that has only platform builds with one of them (meta.pyrefly 1.5.1: alpine-arm64), which is not taken."""
    base = f"{OPENVSX_API}/{urllib.parse.quote(publisher)}/{urllib.parse.quote(extension)}"
    for url in (f"{base}/{urllib.parse.quote(version)}", f"{base}/linux-x64/{urllib.parse.quote(version)}"):
        try:
            doc = src.json(url)
        except (StaticError, ValueError) as exc:
            missing.append(str(exc) == "HTTP 404")
            continue
        if isinstance(doc, dict) and isinstance(doc.get("files"), dict) and not doc.get("error"):
            if doc.get("targetPlatform") in SANDBOX_PLATFORMS:
                return doc
            missing.append(True)  # another platform's build: the version has none here yet, or the next address has it
            continue
        missing.append(True)
    return None


def _openvsx_release(src, publisher: str, extension: str, version: str) -> tuple[dict | None, bool]:
    missing: list[bool] = []
    meta = _openvsx_meta(src, publisher, extension, version, missing)
    if meta is None:
        return None, bool(missing) and all(missing)
    files = meta["files"]
    by = meta.get("publishedBy") if isinstance(meta.get("publishedBy"), dict) else {}
    return {"download": files.get("download"), "sha256_url": files.get("sha256"),
            "publisher": by.get("loginName") if isinstance(by.get("loginName"), str) else None,
            "platform": meta.get("targetPlatform"), "verified": meta.get("verified")}, False


def _marketplace_versions(src, publisher: str, extension: str) -> tuple[list[dict] | None, bool]:
    body = {"filters": [{"criteria": [{"filterType": 7, "value": f"{publisher}.{extension}"}], "pageNumber": 1,
                         "pageSize": 1}], "flags": MARKETPLACE_FLAGS}
    try:
        doc = src.post_json(MARKETPLACE_QUERY, body, accept="application/json;api-version=7.2-preview.1")
    except (StaticError, ValueError):
        return None, False
    try:
        ext = doc["results"][0]["extensions"][0]
    except (KeyError, IndexError, TypeError):
        return None, True
    versions = ext.get("versions") if isinstance(ext, dict) else None
    return (versions if isinstance(versions, list) else []), False


def _marketplace_release(versions: list[dict], version: str) -> dict | None:
    candidates = [v for v in versions if isinstance(v, dict) and v.get("version") == version
                  and v.get("targetPlatform") in SANDBOX_PLATFORMS]
    if not candidates:
        return None
    candidates.sort(key=lambda v: 0 if v.get("targetPlatform") in (None, "", "universal") else 1)
    chosen = candidates[0]
    files = {f.get("assetType"): f.get("source") for f in chosen.get("files") or [] if isinstance(f, dict)}
    props = {p.get("key"): p.get("value") for p in chosen.get("properties") or [] if isinstance(p, dict)}
    sha = props.get(VSIX_SHA_PROPERTY)
    return {"download": files.get(VSIX_ASSET), "sha256": sha.lower() if isinstance(sha, str) else None,
            "publisher": None, "platform": chosen.get("targetPlatform") or "universal"}


def _fetch(src, ecosystem: str, release: dict, filename: str, result: StaticResult, subject: bool,
           job_artifacts: list[dict] | None) -> bytes | None:
    label = "this version" if subject else "the previous version"
    url = release.get("download")
    if not isinstance(url, str):
        result.notes.append(f"the gallery gives no download URL for {label}")
        return None
    try:
        data = src.bytes(url)
    except StaticError as exc:
        result.notes.append(f"the .vsix of {label} could not be fetched ({esc(exc)})")
        return None
    digest = hashlib.sha256(data).hexdigest()
    published = release.get("sha256")
    if ecosystem == "openvsx" and isinstance(release.get("sha256_url"), str):
        try:
            text = src.bytes(release["sha256_url"], 4096).decode("ascii", "replace").split()
            published = text[0].lower() if text and re.fullmatch(r"[0-9a-fA-F]{64}", text[0]) else None
        except StaticError as exc:
            result.notes.append(f"the published sha256 of {label} could not be fetched ({esc(exc)})")
    if subject:
        art = {"filename": filename, "url": url, "sha256": digest}
        result.artifacts.append(art)
        if published and published != digest:
            result.mismatch = f"{esc(filename)}: the file does not match the gallery's published sha256"
        elif not published:
            result.notes.append("the gallery published no sha256 for this version; the file read is the file that ran")
        result.mismatch = result.mismatch or ps._job_digest_mismatch(job_artifacts, art)
    return data


def check(ecosystem: str, name: str, version: str, previous: str | None, src=None,
          job_artifacts: list[dict] | None = None) -> StaticResult:
    publisher, extension = split_name(name)
    src = src or source()
    result = StaticResult(ecosystem, name, version, previous)
    if ecosystem == "openvsx":
        cur, missing = _openvsx_release(src, publisher, extension, version)
        prev, _ = _openvsx_release(src, publisher, extension, previous) if previous else (None, False)
    elif ecosystem == "vscode":
        versions, missing = _marketplace_versions(src, publisher, extension)
        cur = _marketplace_release(versions or [], version)
        missing = missing or (versions is not None and cur is None)
        prev = _marketplace_release(versions or [], previous) if previous else None
    else:
        raise ValueError(f"not an extension gallery: {esc(ecosystem)}")
    if cur is None:
        result.found = False
        result.missing_release = missing
        result.notes.append(f"{esc(name)}@{esc(version)} is not in the gallery for linux-x64 (or it could not be read)")
        return result
    if previous:
        result.previous_found = prev is not None
        if prev is None:
            result.notes.append(f"previous version {esc(previous)} is not in the gallery; change-based checks not run")
    filename = vsix_filename(publisher, extension, version, cur.get("platform"))
    data = _fetch(src, ecosystem, cur, filename, result, True, job_artifacts)
    if data is None:
        return result
    try:
        files = vsix_files(data)
    except (StaticError, zipfile.BadZipFile, OSError, EOFError) as exc:
        result.notes.append(f"the .vsix could not be read ({esc(exc)})")
        result.found = False
        return result
    result.payload = data
    prev_files = None
    if prev is not None:
        prev_data = _fetch(src, ecosystem, prev, vsix_filename(publisher, extension, previous, prev.get("platform")), result,
                           False, None)
        try:
            prev_files = vsix_files(prev_data) if prev_data is not None else None
        except (StaticError, zipfile.BadZipFile, OSError, EOFError) as exc:
            result.notes.append(f"the previous .vsix could not be read ({esc(exc)})")
    cur_m = manifest(files)
    prev_m = manifest(prev_files) if prev_files is not None else None
    if not cur_m:
        result.notes.append("the .vsix has no readable extension/package.json")
    result.findings += manifest_findings(cur_m, prev_m, previous if prev_m is not None else None)
    result.findings += native_findings(files, prev_files, previous)
    cur_sig = ps.code_signals(files, "js")
    prev_sig = ps.code_signals(prev_files, "js") if prev_files is not None else None
    result.findings += ps.code_findings(cur_sig, prev_sig, previous)
    if prev is not None and cur.get("publisher") and prev.get("publisher") and cur["publisher"] != prev["publisher"]:
        result.findings.append({"check": "publisher_changed",
                                "detail": f"published by {esc(cur['publisher'], 60)}; {esc(previous)} was published "
                                          f"by {esc(prev['publisher'], 60)}"})
    natives = sorted(p for p, head in files.items() if is_native(p, head))
    if natives:
        result.notes.append(f"the .vsix bundles {len(natives)} native binaries; only those built for linux-x64 can run "
                            "in the sandbox")
    result.extra = {
        "publisher": publisher, "extension": extension, "install_dir": install_dir(publisher, extension, version),
        "main": _entry(cur_m, "main"), "browser": _entry(cur_m, "browser"),
        "activation_events": [_event(e) for e in _strings(cur_m.get("activationEvents"))][:50],
        "extension_dependencies": [esc(e, 80) for e in _strings(cur_m.get("extensionDependencies"))][:20],
        "engine": esc((cur_m.get("engines") or {}).get("vscode", ""), 40) if isinstance(cur_m.get("engines"), dict) else "",
        "platform": esc(cur.get("platform") or "universal", 40), "files": len(files),
    }
    return result


# -- test mode: a local Open VSX ----------------------------------------------------------------


def _vsix(files: dict[str, bytes], publisher: str, extension: str, version: str) -> bytes:
    """A deterministic .vsix: fixed timestamps, sorted members, the layout vsce writes."""
    manifest_xml = (f'<?xml version="1.0" encoding="utf-8"?>\n<PackageManifest Version="2.0.0" '
                    f'xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011"><Metadata><Identity '
                    f'Language="en-US" Id="{extension}" Version="{version}" Publisher="{publisher}"/>'
                    f'<DisplayName>{extension}</DisplayName></Metadata><Installation><InstallationTarget '
                    f'Id="Microsoft.VisualStudio.Code"/></Installation><Dependencies/><Assets><Asset '
                    f'Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/>'
                    f'</Assets></PackageManifest>\n').encode()
    content_types = (b'<?xml version="1.0" encoding="utf-8"?><Types xmlns="http://schemas.openxmlformats.org/'
                     b'package/2006/content-types"><Default Extension=".json" ContentType="application/json"/>'
                     b'<Default Extension=".js" ContentType="application/javascript"/><Default Extension=".vsixmanifest"'
                     b' ContentType="text/xml"/></Types>')
    members = {"extension.vsixmanifest": manifest_xml, "[Content_Types].xml": content_types,
               **{f"extension/{p}": b for p, b in files.items()}}
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path in sorted(members):
            info = zipfile.ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, members[path])
    return raw.getvalue()


def build_test_gallery(src: Path, dst: Path) -> list[str]:
    """Pack `src/openvsx/<publisher>.<name>/<version>/` (plus `meta.json` with a `publishedBy` login
    per version) into the layout LocalGallerySource serves. Returns the extension names."""
    names = []
    root = Path(src) / "openvsx"
    if not root.is_dir():
        return names
    for ext_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        publisher, extension = split_name(ext_dir.name)
        meta = json.loads((ext_dir / "meta.json").read_text(encoding="utf-8")) if (ext_dir / "meta.json").exists() else {}
        for vdir in sorted(p for p in ext_dir.iterdir() if p.is_dir()):
            files = {f.relative_to(vdir).as_posix(): f.read_bytes().replace(b"\r\n", b"\n")
                     for f in sorted(vdir.rglob("*")) if f.is_file()}
            version = vdir.name
            data = _vsix(files, publisher, extension, version)
            out = Path(dst) / "openvsx" / publisher / extension
            out.mkdir(parents=True, exist_ok=True)
            (out / f"{version}.vsix").write_bytes(data)
            (out / f"{version}.json").write_text(json.dumps({"publishedBy": {"loginName": meta.get(version, {}).get(
                "publishedBy", "stella-quarantine-test")}, "targetPlatform": "universal", "verified": False}),
                encoding="utf-8")
        names.append(ext_dir.name)
    return names


class LocalGallerySource:
    """Test mode: answers the Open VSX URLs `check` asks for from a directory build_test_gallery wrote."""

    def __init__(self, root: Path):
        self.root = Path(root) / "openvsx"

    def _parts(self, url: str) -> list[str]:
        parts = urllib.parse.urlsplit(url)
        if parts.hostname != "open-vsx.org" or not parts.path.startswith("/api/"):
            raise StaticError("HTTP 404")
        return [urllib.parse.unquote(p) for p in parts.path[len("/api/"):].split("/")]

    def json(self, url: str) -> Any:
        segs = self._parts(url)
        if len(segs) != 3:
            raise StaticError("HTTP 404")
        publisher, extension, version = segs
        meta_path = self.root / publisher / extension / f"{version}.json"
        if not meta_path.is_file() or ".." in segs:
            raise StaticError("HTTP 404")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        base = f"{OPENVSX_API}/{publisher}/{extension}/{version}/file/{publisher}.{extension}-{version}"
        return {**meta, "namespace": publisher, "name": extension, "version": version,
                "files": {"download": base + ".vsix", "sha256": base + ".sha256"}}

    def bytes(self, url: str, limit: int = ps.MAX_ARTIFACT) -> bytes:
        segs = self._parts(url)
        if len(segs) != 5 or segs[3] != "file" or ".." in segs:
            raise StaticError("HTTP 404")
        publisher, extension, version = segs[:3]
        data_path = self.root / publisher / extension / f"{version}.vsix"
        if not data_path.is_file():
            raise StaticError("HTTP 404")
        data = data_path.read_bytes()
        if segs[4].endswith(".sha256"):
            return hashlib.sha256(data).hexdigest().encode()
        return data
