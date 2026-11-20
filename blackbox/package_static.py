"""Static checks on a package release, before anything runs.

`stella detonate` fetches the release's registry metadata and artifacts here, outside the sandbox,
and reads them as data: archives are listed and their members read into memory with size bounds,
never extracted to disk and never executed. Compared with the previous version it reports:

- an install script or build step added (npm `preinstall`/`install`/`postinstall`, a new
  `binding.gyp`; PyPI: no installable wheel any more, a setup.py `cmdclass`, a new `.pth` file);
- obfuscation: decoded data passed straight to `eval`/`Function`/`exec`, a long encoded blob that is
  decoded and executed in the same file, obfuscator-style identifiers;
- new use of process spawning or network modules;
- a publisher or maintainer change (npm `_npmUser`/`maintainers`; PyPI attestation publisher and
  declared maintainer contacts);
- provenance present on the previous version but missing on this one (npm `dist.attestations`,
  PyPI's integrity API).

Each finding is a `static` finding: it can make a verdict `suspicious`, never `malicious` by itself.
Details are Stella's own words; names and paths from the package appear only escaped.

Every regular expression here runs over untrusted text and is linear in its input: single
character-class runs consumed once by `finditer`, no nested or overlapping adjacent quantifiers.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from blackbox import python_versions
from blackbox.predicates import esc

REGISTRY_HOSTS = ("registry.npmjs.org", "pypi.org", "files.pythonhosted.org")
MAX_METADATA = 96 * 1024 * 1024
MAX_ARTIFACT = 200 * 1024 * 1024
MAX_MEMBERS = 20_000
MAX_MEMBER_SIZE = 256 * 1024 * 1024
MAX_DECLARED_TOTAL = 1024 * 1024 * 1024
MAX_SCAN_FILE = 1024 * 1024
MAX_SCAN_FILES = 4_000
LONG_BLOB = 1_000
OBFUSCATOR_IDS = 100

NPM_LIFECYCLE = ("preinstall", "install", "postinstall")
JS_EXT = (".js", ".cjs", ".mjs", ".jsx")
PY_EXT = (".py",)


class StaticError(RuntimeError):
    pass


# -- sources ------------------------------------------------------------------------------------


class HttpSource:
    """Fetches from the public registries only (an artifact URL on any other host is not fetched)."""

    def __init__(self, timeout: float = 60.0):
        self.timeout = timeout

    def _get(self, url: str, limit: int, accept: str = "*/*") -> bytes:
        host = urllib.parse.urlsplit(url).hostname or ""
        if urllib.parse.urlsplit(url).scheme != "https" or host not in REGISTRY_HOSTS:
            raise StaticError(f"not a registry URL: {esc(url)}")
        req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "stella-quarantine"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = resp.read(limit + 1)
        except urllib.error.HTTPError as exc:
            raise StaticError(f"HTTP {exc.code}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise StaticError(f"{type(exc).__name__}") from exc
        if len(data) > limit:
            raise StaticError("larger than the inspection limit")
        return data

    def json(self, url: str) -> Any:
        return json.loads(self._get(url, MAX_METADATA, "application/json"))

    def bytes(self, url: str, limit: int = MAX_ARTIFACT) -> bytes:
        return self._get(url, limit)


class _CheckedRedirect(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to a host the source allows (an artifact URL is only ever fetched from
    its gallery and the gallery's own storage)."""

    def __init__(self, allowed):
        super().__init__()
        self.allowed = allowed

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self.allowed(newurl):
            raise StaticError(f"redirected to a host outside the allowlist: {esc(urllib.parse.urlsplit(newurl).hostname)}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class AllowlistSource:
    """HTTPS GETs (and the Marketplace's query POST) to named hosts or host suffixes only, redirects
    included. Responses are bounded; an artifact is read as data and never executed here."""

    def __init__(self, hosts: tuple[str, ...], suffixes: tuple[str, ...] = (), timeout: float = 60.0):
        self.hosts, self.suffixes, self.timeout = hosts, suffixes, timeout
        self.opener = urllib.request.build_opener(_CheckedRedirect(self.allowed))

    def allowed(self, url: str) -> bool:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
        return parts.scheme == "https" and (host in self.hosts or any(host.endswith(s) for s in self.suffixes))

    def _open(self, req: urllib.request.Request, limit: int) -> bytes:
        if not self.allowed(req.full_url):
            raise StaticError(f"not an allowed URL: {esc(req.full_url)}")
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                data = resp.read(limit + 1)
                encoding = (resp.headers.get("Content-Encoding") or "").lower()
        except urllib.error.HTTPError as exc:
            raise StaticError(f"HTTP {exc.code}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise StaticError(f"{type(exc).__name__}") from exc
        if len(data) > limit:
            raise StaticError("larger than the inspection limit")
        if encoding == "gzip":
            import gzip
            import zlib

            try:
                data = gzip.GzipFile(fileobj=io.BytesIO(data)).read(limit + 1)
            except (OSError, EOFError, zlib.error) as exc:
                raise StaticError("a gzip-encoded answer could not be decoded") from exc
            if len(data) > limit:
                raise StaticError("larger than the inspection limit")
        return data

    def json(self, url: str) -> Any:
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "stella-quarantine"})
        return json.loads(self._open(req, MAX_METADATA))

    def post_json(self, url: str, body: dict, accept: str = "application/json") -> Any:
        req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST", headers={
            "Accept": accept, "Content-Type": "application/json", "User-Agent": "stella-quarantine"})
        return json.loads(self._open(req, MAX_METADATA))

    def bytes(self, url: str, limit: int = MAX_ARTIFACT) -> bytes:
        req = urllib.request.Request(url, headers={"Accept": "*/*", "Accept-Encoding": "identity",
                                                   "User-Agent": "stella-quarantine"})
        return self._open(req, limit)

    def post(self, url: str, body: bytes, headers: dict[str, str], limit: int = MAX_ARTIFACT) -> bytes:
        """A raw POST (git's smart-HTTP protocol); the answer as bytes."""
        req = urllib.request.Request(url, data=body, method="POST", headers={"Accept-Encoding": "identity", **headers})
        return self._open(req, limit)


class LocalNpmSource:
    """Test mode: the npm packages the gateway serves from a local directory."""

    def __init__(self, root: Path):
        from blackbox.registry_gateway import LocalNpm

        self.local = LocalNpm(Path(root))

    def _path(self, url: str) -> Path:
        parts = urllib.parse.urlsplit(url)
        if parts.hostname != "registry.npmjs.org":
            raise StaticError("test mode serves npm only")
        found = self.local.lookup(parts.path)
        if found is None or not found.is_file():
            raise StaticError("HTTP 404")
        return found

    def json(self, url: str) -> Any:
        return json.loads(self._path(url).read_bytes())

    def bytes(self, url: str, limit: int = MAX_ARTIFACT) -> bytes:
        return self._path(url).read_bytes()


# -- archives -----------------------------------------------------------------------------------


def _member_path(name: str, strip_first: bool) -> str | None:
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]
    if strip_first:
        parts = parts[1:]
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


def read_archive(data: bytes, filename: str, strip_first: bool) -> dict[str, bytes]:
    """{member path: first MAX_SCAN_FILE bytes} for the regular files of a .tgz/.tar.gz/.zip/.whl."""
    out: dict[str, bytes] = {}
    lowered = filename.lower()
    if lowered.endswith((".zip", ".whl")):
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            declared = 0
            for i, info in enumerate(zf.infolist()):
                if i >= MAX_MEMBERS or info.is_dir():
                    continue
                declared += info.file_size
                if info.file_size > MAX_MEMBER_SIZE or declared > MAX_DECLARED_TOTAL:
                    raise StaticError("archive too large to inspect")
                path = _member_path(info.filename, strip_first)
                if path is not None:
                    with zf.open(info) as fh:
                        out[path] = fh.read(MAX_SCAN_FILE)
        return out
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
        declared = 0
        for i, member in enumerate(tar):
            if i >= MAX_MEMBERS:
                break
            declared += member.size
            if member.size > MAX_MEMBER_SIZE or declared > MAX_DECLARED_TOTAL:
                raise StaticError("archive too large to inspect")
            if not member.isfile():
                continue
            path = _member_path(member.name, strip_first)
            fh = tar.extractfile(member)
            if path is not None and fh is not None:
                out[path] = fh.read(MAX_SCAN_FILE)
    return out


# -- code signals -------------------------------------------------------------------------------

_JS_MODULE = re.compile(r"""(?:require\s*\(\s*|from\s*|import\s*\(\s*|import\s+)["'](?:node:)?([A-Za-z0-9_./@-]+)["']""")
_JS_FETCH = re.compile(r"(?<![\w$.])(?:fetch|XMLHttpRequest|WebSocket)\s*\(")
_JS_SINK = re.compile(r"(?<![\w$.])(?:eval|Function)\s*\(|\bvm\.(?:runInThisContext|runInNewContext|runInContext|compileFunction)\b|\bnew\s+vm\.Script\b")
_JS_DECODE = ("atob(", "Buffer.from(", "base64", "fromCharCode(", "unescape(", "decodeURIComponent(")
_PY_IMPORT = re.compile(r"(?m)^[ \t]*(?:import|from)[ \t]+([A-Za-z_][A-Za-z0-9_.]*)(?:[ \t]+import[ \t]+([A-Za-z_][A-Za-z0-9_, \t]*))?")
_PY_DYN_IMPORT = re.compile(r"""(?:__import__|import_module)\(\s*["']([A-Za-z_][A-Za-z0-9_.]*)["']""")
_PY_SINK = re.compile(r"(?<![\w.])(?:exec|eval|compile)\s*\(")
_PY_DECODE = ("b64decode", "b32decode", "b85decode", "a85decode", "fromhex", "unhexlify", "decompress(",
              "marshal.loads", "codecs.decode", "rot13", "base64")
_PY_SPAWN_CALLS = ("os.system(", "os.popen(", "os.execv", "os.execl", "os.spawn", "os.posix_spawn", "pty.spawn(")
_ENCODED_RUN = re.compile(r"[A-Za-z0-9+/=_-]+")
_OBF_ID = re.compile(r"_0x[0-9a-fA-F]{4}")
_HEX_ESCAPE = re.compile(r"\\x[0-9a-fA-F]{2}")

JS_SPAWN_MODULES = {"child_process"}
JS_NET_MODULES = {"http", "https", "net", "dgram", "tls", "dns", "dns/promises", "http2", "undici", "node-fetch",
                  "axios", "got", "request", "ws", "cross-fetch", "isomorphic-fetch", "socket.io-client"}
PY_SPAWN_MODULES = {"subprocess", "pty"}
PY_NET_MODULES = {"socket", "requests", "httpx", "aiohttp", "urllib3", "ftplib", "smtplib", "telnetlib", "paramiko",
                  "websocket", "websockets", "pycurl"}


def _longest_encoded_run(text: str) -> int:
    return max((m.end() - m.start() for m in _ENCODED_RUN.finditer(text)), default=0)


def js_signals(text: str) -> dict[str, Any]:
    modules = {m.group(1) for m in _JS_MODULE.finditer(text)}
    spawn = bool(modules & JS_SPAWN_MODULES)
    network = bool(modules & JS_NET_MODULES) or _JS_FETCH.search(text) is not None
    return {"spawn": spawn, "network": network, "obfuscation": _obfuscation(text, _JS_SINK, _JS_DECODE)}


def py_signals(text: str) -> dict[str, Any]:
    spawn = any(call in text for call in _PY_SPAWN_CALLS)
    network = False
    modules = [(m.group(1), m.group(2) or "") for m in _PY_IMPORT.finditer(text)]
    modules += [(m.group(1), "") for m in _PY_DYN_IMPORT.finditer(text)]
    for module, names in modules:
        top = module.split(".")[0]
        if top in PY_SPAWN_MODULES:
            spawn = True
        if (top in PY_NET_MODULES or module.startswith(("urllib.request", "http.client"))
                or (module == "urllib" and "request" in names) or (module == "http" and "client" in names)):
            network = True
    return {"spawn": spawn, "network": network, "obfuscation": _obfuscation(text, _PY_SINK, _PY_DECODE)}


def _obfuscation(text: str, sink: re.Pattern, decode_tokens: tuple[str, ...]) -> str | None:
    has_sink = False
    for match in sink.finditer(text):
        has_sink = True
        window = "".join(text[match.end():match.end() + 160].split())[:120]
        if any(tok in window for tok in decode_tokens):
            return "decoded data passed straight to an eval/exec-style call"
    if len(_OBF_ID.findall(text)) >= OBFUSCATOR_IDS:
        return "obfuscator-style identifiers (_0x...)"
    if has_sink and any(tok in text for tok in decode_tokens):
        longest = _longest_encoded_run(text)
        if longest >= LONG_BLOB:
            return f"a {longest}-character encoded blob, decoded and executed in the same file"
        if len(_HEX_ESCAPE.findall(text)) >= 500:
            return "heavy \\x escaping, decoded and executed in the same file"
    return None


def code_signals(files: dict[str, bytes], lang: str) -> dict[str, Any]:
    """Per-file spawn/network/obfuscation signals over the code files of one artifact."""
    exts = JS_EXT if lang == "js" else PY_EXT
    reader = js_signals if lang == "js" else py_signals
    spawn: list[str] = []
    network: list[str] = []
    obfuscated: dict[str, str] = {}
    for count, path in enumerate(sorted(p for p in files if p.lower().endswith(exts))):
        if count >= MAX_SCAN_FILES:
            break
        text = files[path].decode("utf-8", "replace")
        sig = reader(text)
        if sig["spawn"]:
            spawn.append(path)
        if sig["network"]:
            network.append(path)
        if sig["obfuscation"]:
            obfuscated[path] = sig["obfuscation"]
    return {"spawn": spawn, "network": network, "obfuscation": obfuscated}


def _paths(paths: list[str], n: int = 3) -> str:
    shown = ", ".join(esc(p, 80) for p in paths[:n])
    return shown + (f" and {len(paths) - n} more" if len(paths) > n else "")


def code_findings(cur: dict[str, Any], prev: dict[str, Any] | None, previous: str | None) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    prev_obf = (prev or {}).get("obfuscation", {})
    fresh = {p: why for p, why in cur["obfuscation"].items() if p not in prev_obf}
    if fresh:
        first = sorted(fresh)[0]
        out.append({"check": "obfuscation",
                    "detail": f"{fresh[first]} in {_paths(sorted(fresh))}"
                              + (f" (not seen in {esc(previous)})" if prev is not None else "")})
    if prev is not None:
        for cap, label in (("spawn", "process spawning"), ("network", "network module use")):
            if cur[cap] and not prev[cap]:
                out.append({"check": "new_capability",
                            "detail": f"{label} added since {esc(previous)}: {_paths(cur[cap])}"})
    return out


# -- results ------------------------------------------------------------------------------------


@dataclass
class StaticResult:
    ecosystem: str
    name: str
    version: str
    previous: str | None
    found: bool = True
    # the registry answered and has no such release (as opposed to the metadata being unreachable)
    missing_release: bool = False
    previous_found: bool | None = None
    artifacts: list[dict[str, str]] = field(default_factory=list)
    findings: list[dict[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    mismatch: str | None = None
    other_files: int = 0
    # editor extensions and agent skills: the artifact's bytes (copied into the sandbox, so what ran
    # is exactly what was read and hashed) and what the checks learned about its layout
    payload: bytes | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"ecosystem": self.ecosystem, "name": self.name, "version": self.version, "previous": self.previous,
                "found": self.found, "missing_release": self.missing_release, "previous_found": self.previous_found,
                "artifacts": self.artifacts, "findings": self.findings, "notes": self.notes,
                "mismatch": self.mismatch, "other_files": self.other_files, "extra": self.extra}


def _filename(url: str) -> str:
    return urllib.parse.unquote(urllib.parse.urlsplit(url).path.rsplit("/", 1)[-1])


def _job_digest_mismatch(job_artifacts: list[dict] | None, art: dict[str, str]) -> str | None:
    for job in job_artifacts or []:
        if job.get("filename") != art["filename"]:
            continue
        if job.get("sha256") and job["sha256"].lower() != art["sha256"]:
            return f"{esc(art['filename'])}: the job names sha256 {esc(job['sha256'], 64)}, the registry served {art['sha256']}"
        if job.get("integrity") and art.get("integrity") and job["integrity"] != art["integrity"]:
            return f"{esc(art['filename'])}: the job's integrity value differs from the registry's"
    return None


def _sri_ok(integrity: str | None, data: bytes) -> bool | None:
    if not integrity:
        return None
    for part in integrity.split():
        algo, _, value = part.partition("-")
        if algo in ("sha512", "sha384", "sha256", "sha1"):
            try:
                return base64.b64decode(value) == hashlib.new(algo, data).digest()
            except (ValueError, TypeError):
                return False
    return None


# -- npm ----------------------------------------------------------------------------------------


def check_npm(source, name: str, version: str, previous: str | None,
              job_artifacts: list[dict] | None = None) -> StaticResult:
    result = StaticResult("npm", name, version, previous)
    try:
        doc = source.json(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}")
    except (StaticError, ValueError) as exc:
        result.found = False
        result.missing_release = str(exc) == "HTTP 404"
        result.notes.append(f"npm metadata for {esc(name)} could not be read ({esc(exc)}); static checks not run")
        return result
    versions = doc.get("versions") if isinstance(doc, dict) else None
    versions = versions if isinstance(versions, dict) else {}
    cur = versions.get(version)
    if not isinstance(cur, dict):
        result.found = False
        result.missing_release = True
        result.notes.append(f"{esc(name)}@{esc(version)} is not in the registry's metadata")
        return result
    engines = cur.get("engines") if isinstance(cur.get("engines"), dict) else {}
    if isinstance(engines.get("node"), str):
        result.extra["engines_node"] = engines["node"][:256]  # which Node.js runs it (detonate.choose_node)
    prev = versions.get(previous) if previous else None
    if previous:
        result.previous_found = isinstance(prev, dict)
        if not result.previous_found:
            result.notes.append(f"previous version {esc(previous)} is not in the registry's metadata; "
                                "change-based static checks not run")
            prev = None
    cur_files = _npm_files(source, cur, result, subject=True, job_artifacts=job_artifacts)
    prev_files = _npm_files(source, prev, result, subject=False) if prev else None
    if cur_files is None:
        return result
    cur_manifest = _manifest(cur_files) or cur
    prev_manifest = (_manifest(prev_files) or prev) if prev_files is not None else None
    if prev_manifest is not None:
        result.findings += _npm_script_findings(cur_manifest, prev_manifest, cur_files, prev_files or {}, previous)
    cur_sig = code_signals(cur_files, "js")
    prev_sig = code_signals(prev_files, "js") if prev_files is not None else None
    result.findings += code_findings(cur_sig, prev_sig, previous)
    if prev is not None:
        result.findings += _npm_publisher_findings(cur, prev, previous)
        if (prev.get("dist") or {}).get("attestations") and not (cur.get("dist") or {}).get("attestations"):
            result.findings.append({"check": "provenance_missing",
                                    "detail": f"{esc(previous)} was published with provenance attestations; "
                                              f"{esc(version)} has none"})
    return result


def _npm_files(source, meta: dict | None, result: StaticResult, subject: bool,
               job_artifacts: list[dict] | None = None) -> dict[str, bytes] | None:
    if not isinstance(meta, dict):
        return None
    dist = meta.get("dist") if isinstance(meta.get("dist"), dict) else {}
    url = dist.get("tarball")
    label = "this version" if subject else "the previous version"
    if not isinstance(url, str):
        result.notes.append(f"no tarball URL for {label}")
        return None
    try:
        data = source.bytes(url)
    except StaticError as exc:
        result.notes.append(f"the tarball of {label} could not be fetched ({esc(exc)})")
        return None
    integrity = dist.get("integrity") if isinstance(dist.get("integrity"), str) else None
    ok = _sri_ok(integrity, data)
    if subject:
        art = {"filename": _filename(url), "url": url, "sha256": hashlib.sha256(data).hexdigest()}
        if integrity:
            art["integrity"] = integrity
        result.artifacts.append(art)
        if ok is False:
            result.mismatch = f"{esc(art['filename'])}: the tarball does not match the registry's integrity value"
        result.mismatch = result.mismatch or _job_digest_mismatch(job_artifacts, art)
    try:
        return read_archive(data, _filename(url) or "package.tgz", strip_first=True)
    except (StaticError, tarfile.TarError, zipfile.BadZipFile, OSError, EOFError) as exc:
        result.notes.append(f"the tarball of {label} could not be read ({esc(exc)})")
        return None


def _manifest(files: dict[str, bytes] | None) -> dict | None:
    if not files or "package.json" not in files:
        return None
    try:
        data = json.loads(files["package.json"].decode("utf-8", "replace"))
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _scripts(manifest: dict) -> dict[str, str]:
    scripts = manifest.get("scripts")
    return {k: v for k, v in scripts.items() if isinstance(v, str)} if isinstance(scripts, dict) else {}


def _npm_script_findings(cur: dict, prev: dict, cur_files: dict, prev_files: dict, previous: str | None) -> list[dict]:
    out = []
    now, before = _scripts(cur), _scripts(prev)
    for hook in NPM_LIFECYCLE:
        if hook in now and hook not in before:
            out.append({"check": "install_script_added", "detail": f"scripts.{hook} added (absent in {esc(previous)})"})
        elif hook in now and now[hook] != before[hook]:
            out.append({"check": "install_script_changed", "detail": f"scripts.{hook} changed since {esc(previous)}"})
    if "binding.gyp" in cur_files and "binding.gyp" not in prev_files:
        out.append({"check": "build_step_added",
                    "detail": f"binding.gyp added since {esc(previous)}: npm compiles native code at install"})
    return out


def _npm_user(meta: dict) -> str | None:
    user = meta.get("_npmUser")
    if isinstance(user, dict) and isinstance(user.get("name"), str):
        return user["name"]
    return None


def _npm_maintainers(meta: dict) -> set[str]:
    people = meta.get("maintainers")
    if not isinstance(people, list):
        return set()
    return {p["name"] for p in people if isinstance(p, dict) and isinstance(p.get("name"), str)}


def _npm_publisher_findings(cur: dict, prev: dict, previous: str | None) -> list[dict]:
    out = []
    now, before = _npm_user(cur), _npm_user(prev)
    if now and before and now != before:
        out.append({"check": "publisher_changed",
                    "detail": f"published by {esc(now, 60)}; {esc(previous)} was published by {esc(before, 60)}"})
    added = sorted(_npm_maintainers(cur) - _npm_maintainers(prev))
    if added and _npm_maintainers(prev):
        out.append({"check": "maintainer_added",
                    "detail": f"maintainers added since {esc(previous)}: {', '.join(esc(a, 60) for a in added[:5])}"})
    return out


# -- PyPI ---------------------------------------------------------------------------------------


_WHEEL = re.compile(r"(?P<dist>[^-]+)-(?P<ver>[^-]+)(?:-(?P<build>\d[^-]*))?-(?P<py>[^-]+)-(?P<abi>[^-]+)-(?P<plat>[^-]+)\.whl")


def _small_number(text: str) -> int | None:
    return int(text) if text.isascii() and text.isdigit() and len(text) <= 3 else None


def wheel_fits_sandbox(filename: str, minor: str = python_versions.DEFAULT_MINOR) -> bool:
    """Would pip in the sandbox (CPython `minor`, glibc, x86_64) install this wheel? The Python tags
    pip accepts there: py3, py3N and cp3N-abi3 for N up to the minor, and cp3<minor> with its own ABI
    (not the free-threaded one) or none."""
    m = _WHEEL.fullmatch(filename)
    major, _, mine = minor.partition(".")
    own = _small_number(mine)
    if not m or major != "3" or own is None:
        return False
    pys, abis, plats = m["py"].split("."), m["abi"].split("."), m["plat"].split(".")

    def py_ok(tag: str) -> bool:
        if tag == "py3":
            return True
        n = _small_number(tag[3:]) if tag.startswith(("py3", "cp3")) else None
        if n is None or n > own:
            return False
        if tag.startswith("py3"):
            return True
        return "abi3" in abis or (n == own and any(a in (f"cp3{own}", "none") for a in abis))

    plat_ok = any(p == "any" or (p.endswith("x86_64") and ("manylinux" in p or p.startswith("linux"))) for p in plats)
    return plat_ok and any(py_ok(p) for p in pys)


def _choose_pypi_files(files: list[dict], minor: str = python_versions.DEFAULT_MINOR) -> list[dict]:
    """The sdist and the wheel pip would most likely install in the sandbox on CPython `minor`."""
    sdists = [f for f in files if f.get("packagetype") == "sdist"]
    wheels = [f for f in files if f.get("packagetype") == "bdist_wheel"
              and wheel_fits_sandbox(str(f.get("filename")), minor)]
    wheels.sort(key=lambda f: (0 if "none-any" in str(f.get("filename")) else 1, str(f.get("filename"))))
    return sdists[:1] + wheels[:1]


MAX_WHEEL_NAMES = 1000


def wheel_names(release: dict | None) -> list[str]:
    """The release's wheel filenames (which CPython minors it ships wheels for)."""
    files = release.get("urls") if isinstance(release, dict) else None
    return [f["filename"] for f in files or [] if isinstance(f, dict) and f.get("packagetype") == "bdist_wheel"
            and isinstance(f.get("filename"), str)][:MAX_WHEEL_NAMES]


def wheel_minors(wheels: list[str], minors) -> set[str]:
    """The minors among `minors` that one of the wheels fits."""
    return {m for m in minors if any(wheel_fits_sandbox(w, m) for w in wheels)}


def requires_python(release: dict) -> tuple[str | None, str | None, str | None]:
    """(the release's Requires-Python as PyPI's JSON gives it, where it was read, a note). Each file
    carries its own (pip reads it from the index to pick a file); when they agree, that value; when they
    differ, the release's own (its first upload's). Cut one past the specifier bound, so a longer one
    reads as too long rather than as a shorter one."""
    cut = python_versions.MAX_SPECIFIER + 1
    files = [f for f in (release.get("urls") or []) if isinstance(f, dict)]
    values = sorted({f["requires_python"].strip()[:cut] for f in files
                     if isinstance(f.get("requires_python"), str) and f["requires_python"].strip()})
    info = release.get("info") if isinstance(release.get("info"), dict) else {}
    own = info.get("requires_python") if isinstance(info.get("requires_python"), str) else None
    own = own.strip()[:cut] if own and own.strip() else None
    if len(values) == 1:
        return values[0], "pypi_files", None
    if len(values) > 1:
        chosen = own or values[0]
        return chosen, "pypi_release", (f"the release's files declare {len(values)} different requires-python values; "
                                        f"{python_versions.spec_words(chosen)} was used")
    return (own, "pypi_release", None) if own else (None, None, None)


def metadata_requires_python(files: dict[str, bytes]) -> str | None:
    """Requires-Python from the core metadata the release's files carry (an sdist's PKG-INFO, a
    wheel's .dist-info/METADATA), for a release whose PyPI JSON has none: the headers only, which end
    at the first empty line, read line by line."""
    sources = [files["PKG-INFO"]] if "PKG-INFO" in files else []
    sources += [data for path, data in sorted(files.items())
                if path.count("/") == 1 and path.endswith("/METADATA") and path.split("/")[0].endswith(".dist-info")]
    for data in sources:
        for line in data[:65536].decode("utf-8", "replace").splitlines():
            if not line.strip():
                break
            key, sep, value = line.partition(":")
            if sep and key.strip().lower() == "requires-python" and value.strip():
                return value.strip()[:python_versions.MAX_SPECIFIER + 1]
    return None


def python_for(spec: str | None, wheels: list[str], pythons: dict[str, str] | None = None) -> str:
    """The minor the static checks read the release's files for: the one a detonation picks on an
    image with `pythons` (blackbox/python_versions.py)."""
    pythons = pythons or python_versions.IMAGE_PYTHON
    return python_versions.choose(spec, pythons, wheel_minors(wheels, pythons)).minor


def _pypi_release(source, name: str, version: str, missing: list[bool] | None = None) -> dict | None:
    try:
        doc = source.json(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json")
    except (StaticError, ValueError) as exc:
        if missing is not None:
            missing.append(str(exc) == "HTTP 404")
        return None
    return doc if isinstance(doc, dict) else None


def _pypi_files(source, release: dict, result: StaticResult, subject: bool,
                job_artifacts: list[dict] | None = None, minor: str = python_versions.DEFAULT_MINOR,
                cache: dict[str, bytes] | None = None) -> tuple[dict[str, bytes], list[dict]]:
    files = [f for f in (release.get("urls") or []) if isinstance(f, dict)]
    chosen = _choose_pypi_files(files, minor)
    if subject:
        result.other_files = len(files) - len(chosen)
    merged: dict[str, bytes] = {}
    label = "this version" if subject else "the previous version"
    for f in chosen:
        url, filename = f.get("url"), f.get("filename")
        want = (f.get("digests") or {}).get("sha256")
        if not isinstance(url, str) or not isinstance(filename, str):
            continue
        if isinstance(f.get("size"), int) and f["size"] > MAX_ARTIFACT:
            result.notes.append(f"{esc(filename)} of {label} is too large to inspect")
            continue
        try:
            data = cache[url] if cache is not None and url in cache else source.bytes(url)
        except StaticError as exc:
            result.notes.append(f"{esc(filename)} of {label} could not be fetched ({esc(exc)})")
            continue
        if cache is not None:
            cache[url] = data
        digest = hashlib.sha256(data).hexdigest()
        if subject:
            art = {"filename": filename, "url": url, "sha256": digest}
            result.artifacts.append(art)
            if want and want != digest:
                result.mismatch = f"{esc(filename)}: the file does not match the registry's sha256"
            result.mismatch = result.mismatch or _job_digest_mismatch(job_artifacts, art)
        try:
            members = read_archive(data, filename, strip_first=not filename.endswith(".whl"))
        except (StaticError, tarfile.TarError, zipfile.BadZipFile, OSError, EOFError) as exc:
            result.notes.append(f"{esc(filename)} of {label} could not be read ({esc(exc)})")
            continue
        for path, content in members.items():
            merged.setdefault(path, content)
    return merged, chosen


def _provenance_publishers(source, name: str, version: str, files: list[dict]) -> tuple[bool, set[str]]:
    present, publishers = False, set()
    for f in files:
        filename = f.get("filename")
        if not isinstance(filename, str):
            continue
        url = (f"https://pypi.org/integrity/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/"
               f"{urllib.parse.quote(filename)}/provenance")
        try:
            doc = source.json(url)
        except (StaticError, ValueError):
            continue
        for bundle in (doc.get("attestation_bundles") or []) if isinstance(doc, dict) else []:
            pub = bundle.get("publisher") if isinstance(bundle, dict) else None
            if isinstance(pub, dict):
                present = True
                publishers.add(":".join(str(pub.get(k, "")) for k in ("kind", "repository", "workflow")))
    return present, publishers


def _declared_contacts(release: dict) -> set[str]:
    info = release.get("info") if isinstance(release.get("info"), dict) else {}
    out = set()
    for key in ("author_email", "maintainer_email"):
        value = info.get(key)
        if isinstance(value, str):
            out.update(part.strip().lower() for part in value.split(",") if part.strip())
    return out


def check_pypi(source, name: str, version: str, previous: str | None,
               job_artifacts: list[dict] | None = None, pythons: dict[str, str] | None = None) -> StaticResult:
    """The release's files and metadata, read as data. Which wheel is read depends on the CPython the
    release will run on, chosen from its Requires-Python (`extra["python"]`; the detonation chooses
    again among the minors the image lists)."""
    result = StaticResult("pypi", name, version, previous)
    missing: list[bool] = []
    cur = _pypi_release(source, name, version, missing)
    if cur is None:
        result.found = False
        result.missing_release = any(missing)
        result.notes.append(f"{esc(name)}=={esc(version)} is not in PyPI's metadata (or it could not be read)")
        return result
    prev = _pypi_release(source, name, previous) if previous else None
    if previous:
        result.previous_found = prev is not None
        if prev is None:
            result.notes.append(f"previous version {esc(previous)} is not in PyPI's metadata; "
                                "change-based static checks not run")
    spec, spec_from, spec_note = requires_python(cur)
    wheels = wheel_names(cur)
    minor = python_for(spec, wheels, pythons)
    cache: dict[str, bytes] = {}
    mark = (len(result.artifacts), len(result.notes), result.mismatch, result.other_files)
    cur_files, cur_chosen = _pypi_files(source, cur, result, True, job_artifacts, minor, cache)
    if spec is None:
        declared = metadata_requires_python(cur_files)
        if declared:
            spec, spec_from = declared, "metadata"
            again = python_for(spec, wheels, pythons)
            files = [f for f in cur.get("urls") or [] if isinstance(f, dict)]
            if [f.get("filename") for f in _choose_pypi_files(files, again)] != [f.get("filename") for f in cur_chosen]:
                # pip would install another wheel on that minor: read that one instead
                del result.artifacts[mark[0]:], result.notes[mark[1]:]
                result.mismatch, result.other_files = mark[2], mark[3]
                cur_files, cur_chosen = _pypi_files(source, cur, result, True, job_artifacts, again, cache)
            minor = again
    if spec_note:
        result.notes.append(spec_note)
    result.extra["python"] = {"requires_python": spec, "from": spec_from, "minor": minor, "wheels": wheels}
    prev_files, prev_chosen = (_pypi_files(source, prev, result, False, minor=minor, cache=cache)
                               if prev else ({}, []))
    if not cur_chosen:
        result.notes.append(f"no sdist and no wheel for CPython {minor} on linux/x86_64 in this release")
    if result.other_files:
        result.notes.append(f"{result.other_files} other file(s) of this release (other platforms or Python "
                            "versions) were neither inspected nor run")
    if prev is not None:
        cur_wheel = any(wheel_fits_sandbox(str(f.get("filename")), minor)
                        for f in cur.get("urls") or [] if isinstance(f, dict))
        prev_wheel = any(wheel_fits_sandbox(str(f.get("filename")), minor)
                         for f in prev.get("urls") or [] if isinstance(f, dict))
        if prev_wheel and not cur_wheel:
            result.findings.append({"check": "build_step_added",
                                    "detail": f"{esc(previous)} shipped an installable wheel; {esc(version)} must be "
                                              "built from source, which runs its build code at install"})
        if "setup.py" in cur_files and b"cmdclass" in cur_files["setup.py"] and b"cmdclass" not in prev_files.get("setup.py", b""):
            result.findings.append({"check": "install_script_added",
                                    "detail": f"setup.py defines custom commands (cmdclass), absent in {esc(previous)}"})
        new_pth = sorted(p for p in cur_files if p.endswith(".pth") and "/" not in p and p not in prev_files)
        if new_pth:
            result.findings.append({"check": "install_script_added",
                                    "detail": f".pth file added since {esc(previous)} (runs at every interpreter "
                                              f"start): {_paths(new_pth)}"})
    cur_sig = code_signals(cur_files, "py")
    prev_sig = code_signals(prev_files, "py") if prev else None
    result.findings += code_findings(cur_sig, prev_sig, previous)
    if prev is not None:
        cur_has, cur_pubs = _provenance_publishers(source, name, version, cur_chosen)
        prev_has, prev_pubs = _provenance_publishers(source, name, previous, prev_chosen)
        if prev_has and not cur_has:
            result.findings.append({"check": "provenance_missing",
                                    "detail": f"{esc(previous)} has publish attestations on PyPI; {esc(version)} has none"})
        elif cur_pubs and prev_pubs and not (cur_pubs & prev_pubs):
            result.findings.append({"check": "publisher_changed",
                                    "detail": f"attested publisher {esc(sorted(cur_pubs)[0], 80)}; {esc(previous)} was "
                                              f"attested by {esc(sorted(prev_pubs)[0], 80)}"})
        added = sorted(_declared_contacts(cur) - _declared_contacts(prev))
        if added and _declared_contacts(prev):
            result.findings.append({"check": "maintainer_changed",
                                    "detail": f"declared author/maintainer contacts added since {esc(previous)}: "
                                              f"{', '.join(esc(a, 60) for a in added[:3])}"})
    return result


def check(ecosystem: str, name: str, version: str, previous: str | None, source=None,
          job_artifacts: list[dict] | None = None) -> StaticResult:
    source = source or HttpSource()
    if ecosystem == "npm":
        return check_npm(source, name, version, previous, job_artifacts)
    if ecosystem == "pypi":
        return check_pypi(source, name, version, previous, job_artifacts)
    raise ValueError(f"unsupported ecosystem {ecosystem!r}")
