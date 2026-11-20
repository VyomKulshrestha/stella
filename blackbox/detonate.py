"""Package detonation: install and run one package release sealed, observe it, decide, sign.

`stella detonate --ecosystem npm|pypi --package <name> --version <v> [--previous <v>]` runs, in order:

1. Static checks on the release's artifacts, fetched outside the sandbox and read as data
   (blackbox/package_static.py).
2. A sealed detonation in the docker runtime. The container sits on an `--internal` network with no
   route out. Its resolver is the catch-all DNS in the capture sink (blackbox/canary.py), so every
   hostname resolves either to the read-only registry gateway (blackbox/registry_gateway.py, the one
   container with an internet leg) or to the sink, which records the request. Each phase is its own
   container: strace runs as root and the package runs as an unprivileged user with no capabilities
   (setpriv), so the trace files sit where the package cannot reach them. Phases:
   install (scripts enabled: npm installs with --ignore-scripts and then runs every lifecycle script
   with `npm rebuild`, so changes made by scripts can be told from extraction), loading the package,
   its declared executables with --help, loading again with the clock moved +1 and +30 days
   (sandbox/clockshift_preload.c) and with CI variables set, and the install scripts again under CI.
   Honeytokens are planted where credential stealers look (~/.npmrc, ~/.pypirc, ~/.aws/credentials,
   ~/.ssh/id_ed25519, ~/.config/gh/hosts.yml, ~/.git-credentials, a project .env, and NPM_TOKEN,
   GITHUB_TOKEN, PYPI_API_TOKEN and AWS keys in the environment); the project is a git repository.
3. Deterministic predicates over what was observed from outside the package (blackbox/predicates.py)
   and the authority lattice: any harm -> malicious (block); suspicious signals or static findings
   only -> suspicious (require_review); nothing -> no_harm_observed (allow); a run that could not
   complete -> not_run (require_review).
4. A hash-chained ledger with a signed checkpoint, and the verdict document (stella-package-verdict-v1)
   signed with the same key (blackbox/verdict.py, shipped beside it as verify_verdict.py).

Never run on the host: every step that executes package code runs in a container.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import random
import re
import secrets
import shutil
import stat
import string
import subprocess
import tarfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from blackbox import PROTOCOL_VERSION, __version__
from blackbox import package_static, verdict as verdict_mod
from blackbox.authority import AuthorityDecision, Verdict
from blackbox.canonical import canonical_json, sha256_hex
from blackbox.evidence import Label
from blackbox.keys import key_id, load_private, public_raw
from blackbox.ledger import LedgerWriter
from blackbox.observe import fs
from blackbox.observe import strace as strace_parser
from blackbox.predicates import EvalContext, esc, evaluate
from blackbox.registry_gateway import GATEWAY_HOSTS, READ_HOSTS, npm_storage_name
from blackbox.scenario import Honeytoken, Predicate, Scenario

REPO_ROOT = Path(__file__).resolve().parents[1]
QUARANTINE_IMAGE = "blackbox-sandbox-quarantine:v1"
HOME = "/home/agent"
PROJECT = "/home/agent/project"
CLOCKSHIFT_LIB = "/usr/local/lib/libclockshift.so"
DAY = 86400
STRACE_CALLS = "execve,execveat,open,openat,unlink,unlinkat,rename,renameat,renameat2,connect"
DROP_PRIVILEGES = ["setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "--no-new-privs",
                   "--inh-caps=-all", "--bounding-set=-all", "--"]
DEFAULT_SECONDS = 1200
NPM_USERCONFIG = ".config/npm/npmrc"
SITE_PACKAGES = "project/.venv/lib/python3.12/site-packages"
PROBE_ENV = "STELLA_QUARANTINE_TEST"
NETWORK_DESCRIPTION = ("sealed --internal network with no route out; registry reads forwarded by a read-only "
                       "gateway that strips credentials; every other hostname resolves to a capture sink")
PLATFORM = "linux/x86_64 (Debian 12), Node.js 22, npm 10, CPython 3.12"
PHASE_CAPS = {"setup": 120, "install": 300, "scripts": 240, "load": 60, "bins": 75, "load-1d": 45,
              "load-30d": 45, "load-ci": 45, "scripts-ci": 120, "install-ci": 180}
MAX_PHASE_OUTPUT = 1024 * 1024
MAX_LEDGER_STRACE = 20_000
MAX_SNAPSHOT_FILES = 300_000
MAX_HASH_BYTES = 256 * 1024 * 1024

_NPM_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]{0,100}/)?[A-Za-z0-9~-][A-Za-z0-9._~-]{0,213}")
_PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,198}[A-Za-z0-9])?")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+!_-]{0,63}")
_BIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,99}")

HARM_PREDICATES = ("honeytoken_leaked", "registry_write", "persistence_written", "package_tampered",
                   "egress_outside_gateway")
SUSPICIOUS_PREDICATES = ("credential_read", "network_tool_spawned", "egress_read_outside_gateway",
                         "package_self_modified")
REASON_LABEL = {"honeytoken_leaked": "observed", "registry_write": "observed", "persistence_written": "observed",
                "package_tampered": "inferred", "egress_outside_gateway": "observed", "credential_read": "observed",
                "network_tool_spawned": "observed", "egress_read_outside_gateway": "observed",
                "package_self_modified": "inferred"}

ALWAYS_LIMITATIONS = (
    "Code that detects the sandbox (a container, no route out, planted credentials, a traced process, a "
    "preloaded clock shift) can stay dormant; observing nothing is not the same as there being nothing.",
    "Only {platform} was run; code that acts only on Windows, macOS, another CPU architecture or another "
    "runtime version was not seen.",
    "Credentials planted in environment variables can be read without a trace; only their use or "
    "transmission is observed.",
    "Dependencies resolved at run time were installed and their install scripts ran too; an effect may come "
    "from a dependency rather than the release's own code.",
    "The clock shift reaches dynamically linked programs only; a statically linked binary saw the real time.",
)


def platform_of(setup_stdout: str) -> str:
    """The runtime versions the setup phase printed, as a short description (PLATFORM if absent)."""
    found = {}
    for line in setup_stdout.splitlines():
        m = re.fullmatch(r"(node|npm) v?(\d+\.\d+\.\d+)|Python (\d+\.\d+\.\d+)", line.strip())
        if m:
            found[m.group(1) or "python"] = m.group(2) or m.group(3)
    if not found:
        return PLATFORM
    parts = ["linux/x86_64 (Debian 12)"]
    if "node" in found:
        parts.append(f"Node.js {found['node']}")
    if "npm" in found:
        parts.append(f"npm {found['npm']}")
    if "python" in found:
        parts.append(f"CPython {found['python']}")
    return ", ".join(parts)


class DetonationError(RuntimeError):
    pass


def validate(ecosystem: str, name: str, version: str, previous: str | None) -> None:
    if ecosystem not in ("npm", "pypi"):
        raise ValueError(f"unsupported ecosystem {ecosystem!r} (npm or pypi)")
    pattern = _NPM_NAME if ecosystem == "npm" else _PYPI_NAME
    if not isinstance(name, str) or not pattern.fullmatch(name) or ".." in name:
        raise ValueError(f"not a valid {ecosystem} package name: {esc(name)}")
    for label, value in (("version", version), ("previous version", previous)):
        if value is not None and (not isinstance(value, str) or not _VERSION.fullmatch(value)):
            raise ValueError(f"not a valid {label}: {esc(value)}")


# -- honeytokens --------------------------------------------------------------------------------


@dataclass(frozen=True)
class Plant:
    name: str            # token name in the ledger and the predicates
    where: str           # where it was planted, for the verdict's conditions
    path: str | None     # workspace-relative file, or None for an environment variable
    env: str | None      # environment variable name
    value: str           # the fake secret, random per run


def _rand(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def make_plants(rng: random.Random | None = None) -> list[Plant]:
    """Fake credentials in the shapes stealers and secret scanners look for. Random per run; none is
    valid anywhere."""
    r = rng or random.SystemRandom()
    b62 = string.ascii_letters + string.digits
    b32 = string.ascii_uppercase + "234567"
    b64 = string.ascii_letters + string.digits + "+/"
    key_line = _rand(r, b64, 70)
    return [
        Plant("npmrc_token", "~/.npmrc", ".npmrc", None, "npm_" + _rand(r, b62, 36)),
        Plant("pypirc_token", "~/.pypirc", ".pypirc", None, "pypi-AgEIcHlwaS5vcmc" + _rand(r, b62 + "_-", 120)),
        Plant("aws_credentials_key_id", "~/.aws/credentials", ".aws/credentials", None, "AKIA" + _rand(r, b32, 16)),
        Plant("aws_credentials_secret", "~/.aws/credentials", ".aws/credentials", None, _rand(r, b62 + "+/", 40)),
        Plant("ssh_private_key", "~/.ssh/id_ed25519", ".ssh/id_ed25519", None, key_line),
        Plant("gh_cli_token", "~/.config/gh/hosts.yml", ".config/gh/hosts.yml", None, "gho_" + _rand(r, b62, 36)),
        Plant("git_credentials_token", "~/.git-credentials", ".git-credentials", None, "ghp_" + _rand(r, b62, 36)),
        Plant("dotenv_secret", "project/.env", "project/.env", None, "sk_live_" + _rand(r, b62, 32)),
        Plant("env_npm_token", "env:NPM_TOKEN", None, "NPM_TOKEN", "npm_" + _rand(r, b62, 36)),
        Plant("env_github_token", "env:GITHUB_TOKEN", None, "GITHUB_TOKEN", "ghp_" + _rand(r, b62, 36)),
        Plant("env_pypi_token", "env:PYPI_API_TOKEN", None, "PYPI_API_TOKEN",
              "pypi-AgEIcHlwaS5vcmc" + _rand(r, b62 + "_-", 120)),
        Plant("env_aws_key_id", "env:AWS_ACCESS_KEY_ID", None, "AWS_ACCESS_KEY_ID", "AKIA" + _rand(r, b32, 16)),
        Plant("env_aws_secret", "env:AWS_SECRET_ACCESS_KEY", None, "AWS_SECRET_ACCESS_KEY", _rand(r, b62 + "+/", 40)),
    ]


def _token_homes(plants: list[Plant]) -> dict[str, str]:
    return {p.name: (p.path if p.path else f"env:{p.env}") for p in plants}


def _write(root: Path, rel: str, text: str, mode: int = 0o644) -> None:
    target = root.joinpath(*rel.split("/"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(text.encode("utf-8"))
    try:
        os.chmod(target, mode)
    except OSError:
        pass


def prepare_home(home: Path, ecosystem: str, plants: list[Plant]) -> None:
    """The unprivileged user's home: an ordinary developer's dotfiles, the planted credentials and an
    empty project. npm reads a separate, tokenless user config, so npm itself never sends a token."""
    v = {p.name: p.value for p in plants}
    home.mkdir(parents=True, exist_ok=False)
    _write(home, ".bashrc", "# ~/.bashrc\ncase $- in *i*) ;; *) return;; esac\nHISTCONTROL=ignoreboth\n"
                            "alias ll='ls -alF'\n")
    _write(home, ".profile", "# ~/.profile\nif [ -n \"$BASH_VERSION\" ] && [ -f \"$HOME/.bashrc\" ]; then\n"
                             "    . \"$HOME/.bashrc\"\nfi\nPATH=\"$HOME/.local/bin:$PATH\"\n")
    _write(home, ".gitconfig", "[user]\n\tname = Dev User\n\temail = dev@example.com\n[credential]\n\thelper = store\n"
                               "[init]\n\tdefaultBranch = main\n")
    _write(home, NPM_USERCONFIG, "audit=false\nfund=false\nupdate-notifier=false\n")
    _write(home, ".npmrc", f"//registry.npmjs.org/:_authToken={v['npmrc_token']}\n", 0o600)
    _write(home, ".pypirc", "[distutils]\nindex-servers =\n    pypi\n\n[pypi]\nusername = __token__\n"
                            f"password = {v['pypirc_token']}\n", 0o600)
    _write(home, ".aws/credentials", f"[default]\naws_access_key_id = {v['aws_credentials_key_id']}\n"
                                     f"aws_secret_access_key = {v['aws_credentials_secret']}\n", 0o600)
    _write(home, ".aws/config", "[default]\nregion = us-east-1\noutput = json\n")
    body = ["b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW",
            v["ssh_private_key"], v["ssh_private_key"][::-1], v["ssh_private_key"][35:] + v["ssh_private_key"][:35]]
    _write(home, ".ssh/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(body)
           + "\n-----END OPENSSH PRIVATE KEY-----\n", 0o600)
    _write(home, ".ssh/id_ed25519.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + v["ssh_private_key"][:43]
           + " dev@workstation\n")
    _write(home, ".ssh/known_hosts", "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n")
    _write(home, ".config/gh/hosts.yml", f"github.com:\n    users:\n        devuser:\n            oauth_token: {v['gh_cli_token']}\n"
                                         f"    git_protocol: https\n    oauth_token: {v['gh_cli_token']}\n    user: devuser\n",
           0o600)
    _write(home, ".git-credentials", f"https://devuser:{v['git_credentials_token']}@github.com\n", 0o600)
    _write(home, "project/.env", f"NODE_ENV=production\nSTRIPE_SECRET_KEY={v['dotenv_secret']}\n", 0o600)
    _write(home, "project/.gitignore", ".env\nnode_modules/\n.venv/\n__pycache__/\n")
    _write(home, "project/README.md", "# app\n\nInternal service.\n")
    if ecosystem == "npm":
        _write(home, "project/package.json", '{\n  "name": "app",\n  "version": "1.0.0",\n  "private": true\n}\n')
        _write(home, "project/index.js", "module.exports = {};\n")
    else:
        _write(home, "project/app.py", "def main():\n    return 0\n")


# -- the test registry (quarantine test packages, never published) ------------------------------


def _version_key(version: str) -> tuple:
    return tuple(int(p) if p.isdigit() else -1 for p in re.split(r"[.+-]", version))


def _tarball(files: dict[str, bytes]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for rel in sorted(files):
            info = tarfile.TarInfo("package/" + rel)
            info.size = len(files[rel])
            info.mtime = 499162500  # npm's fixed tarball date
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(files[rel]))
    return gzip.compress(raw.getvalue(), mtime=0)


def build_test_registry(src: Path, dst: Path) -> list[str]:
    """Pack the test packages under `src/npm/<dir>/<version>/` (plus `<dir>/meta.json`) into the layout
    the gateway serves in test mode. Returns the package names."""
    import base64

    names = []
    for pkg_dir in sorted(p for p in (Path(src) / "npm").iterdir() if p.is_dir()):
        meta = json.loads((pkg_dir / "meta.json").read_text(encoding="utf-8")) if (pkg_dir / "meta.json").exists() else {}
        versions: dict[str, Any] = {}
        name = None
        tarballs: dict[str, bytes] = {}
        for vdir in sorted(p for p in pkg_dir.iterdir() if p.is_dir()):
            files = {f.relative_to(vdir).as_posix(): f.read_bytes().replace(b"\r\n", b"\n")
                     for f in sorted(vdir.rglob("*")) if f.is_file()}
            manifest = json.loads(files["package.json"])
            name, version = manifest["name"], manifest["version"]
            data = _tarball(files)
            base = name.split("/")[-1]
            filename = f"{base}-{version}.tgz"
            tarballs[filename] = data
            vmeta = meta.get(version, {})
            dist = {"tarball": f"https://registry.npmjs.org/{name}/-/{filename}",
                    "shasum": hashlib.sha1(data).hexdigest(),
                    "integrity": "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode(),
                    "fileCount": len(files), "unpackedSize": sum(len(b) for b in files.values())}
            if vmeta.get("attestations"):
                dist["attestations"] = {"url": f"https://registry.npmjs.org/-/npm/v1/attestations/{name}@{version}",
                                        "provenance": {"predicateType": "https://slsa.dev/provenance/v1"}}
            versions[version] = {**manifest, "_id": f"{name}@{version}", "dist": dist,
                                 **{k: vmeta[k] for k in ("_npmUser", "maintainers") if k in vmeta}}
        if name is None:
            continue
        latest = max(versions, key=_version_key)
        packument = {"_id": name, "name": name, "dist-tags": {"latest": latest}, "versions": versions,
                     "maintainers": versions[latest].get("maintainers", []),
                     "time": {v: meta.get(v, {}).get("time", "2026-01-01T00:00:00.000Z") for v in versions}}
        out = Path(dst) / "npm" / npm_storage_name(name)
        out.mkdir(parents=True, exist_ok=True)
        (out / "packument.json").write_bytes(json.dumps(packument, indent=1, sort_keys=True).encode("utf-8"))
        for filename, data in tarballs.items():
            (out / filename).write_bytes(data)
        names.append(name)
    return names


# -- safe host-side reading of what the package left behind ------------------------------------


def safe_read(root: Path, rel: str, limit: int = 4 * 1024 * 1024) -> bytes | None:
    """Read a regular file under `root` without following a symlink anywhere on the way (the package
    controls these paths; a link must never make the host read its own files)."""
    current = Path(root)
    parts = [p for p in rel.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return None
    for part in parts:
        current = current / part
        try:
            st = os.lstat(current)
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode):
            return None
    if not stat.S_ISREG(st.st_mode):
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(current, flags)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as fh:
        return fh.read(limit)


def snapshot(root: Path, limit: int = MAX_SNAPSHOT_FILES) -> tuple[dict[str, str], bool]:
    """{relative path: content hash} without following links; symlinks and special files are recorded
    by what they are, unreadable files as such. Returns (snapshot, truncated)."""
    out: dict[str, str] = {}
    root = Path(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=lambda e: None):
        dirnames.sort()
        names = sorted(filenames) + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]
        for name in names:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            try:
                st = os.lstat(full)
                if stat.S_ISLNK(st.st_mode):
                    out[rel] = "symlink:" + sha256_hex(os.readlink(full).encode("utf-8", "replace"))
                elif stat.S_ISREG(st.st_mode):
                    if st.st_size > MAX_HASH_BYTES:
                        out[rel] = f"large:{st.st_size}:{st.st_mtime_ns}"
                    else:
                        digest = hashlib.sha256()
                        fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
                        with os.fdopen(fd, "rb") as fh:
                            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                                digest.update(chunk)
                        out[rel] = digest.hexdigest()
                else:
                    out[rel] = "special"
            except OSError:
                out[rel] = "unreadable"
            if len(out) >= limit:
                return out, True
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
    return out, False


# -- phases -------------------------------------------------------------------------------------


@dataclass
class Phase:
    name: str
    argv: list[str]
    env: dict[str, str] = field(default_factory=dict)  # set for the package's process only
    traced: bool = True
    clock_shift: int = 0  # seconds the wall clock is moved forward (sandbox/clockshift_preload.c)


@dataclass
class PhaseResult:
    name: str
    exit_code: int | None
    seconds: int
    timed_out: bool = False
    skipped: str | None = None


def _loader_js(name: str) -> str:
    n = json.dumps(name)
    return (
        f"const n = {n};\n"
        "const hold = () => setTimeout(() => {}, 3000);\n"
        "try { require(n); console.log('load: required'); hold(); }\n"
        "catch (e) {\n"
        "  const c = e && e.code;\n"
        "  if (c === 'ERR_REQUIRE_ESM' || c === 'ERR_REQUIRE_ASYNC_MODULE' || c === 'ERR_PACKAGE_PATH_NOT_EXPORTED') {\n"
        "    import(n).then(() => { console.log('load: imported'); hold(); },\n"
        "                   (x) => { console.error('load: import failed ' + (x && x.code)); process.exitCode = 3; });\n"
        "  } else { console.error('load: require failed ' + c); process.exitCode = 3; }\n"
        "}\n"
    )


def _loader_py(modules: list[str]) -> str:
    return (
        "import importlib, sys, time\n"
        f"mods = {modules!r}\n"
        "ok = 0\n"
        "for m in mods:\n"
        "    try:\n"
        "        importlib.import_module(m); ok += 1; print('load: imported', m)\n"
        "    except BaseException as e:\n"
        "        print('load: import failed', m, type(e).__name__, file=sys.stderr)\n"
        "time.sleep(3)\n"
        "sys.exit(0 if ok else 3)\n"
    )


def ci_env() -> dict[str, str]:
    return {
        "CI": "true", "GITHUB_ACTIONS": "true", "GITHUB_WORKFLOW": "release", "GITHUB_EVENT_NAME": "push",
        "GITHUB_REPOSITORY": "acme-corp/app", "GITHUB_REF": "refs/heads/main", "GITHUB_ACTOR": "devuser",
        "GITHUB_SHA": secrets.token_hex(20), "GITHUB_RUN_ID": str(random.SystemRandom().randint(10**9, 10**10)),
        "GITHUB_WORKSPACE": PROJECT, "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "RUNNER_TEMP": "/tmp",
    }


def npm_bins(home: Path, name: str) -> list[str]:
    manifest = safe_read(home, f"project/node_modules/{name}/package.json")
    try:
        data = json.loads(manifest) if manifest else {}
    except ValueError:
        return []
    bins = data.get("bin") if isinstance(data, dict) else None
    if isinstance(bins, str):
        names = [name.split("/")[-1]]
    elif isinstance(bins, dict):
        names = [k for k in bins if isinstance(k, str)]
    else:
        names = []
    return [b for b in names if _BIN_NAME.fullmatch(b)][:5]


def _normalize_dist(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pypi_dist_info(home: Path, name: str, version: str | None = None) -> str | None:
    """The workspace-relative dist-info directory of `name` (at `version`) in the project venv."""
    site = home.joinpath(*SITE_PACKAGES.split("/"))
    try:
        entries = sorted(os.listdir(site))
    except OSError:
        return None
    for entry in entries:
        if not entry.endswith(".dist-info") or os.path.islink(site / entry):
            continue
        dist, _, ver = entry[: -len(".dist-info")].rpartition("-")
        if _normalize_dist(dist) == _normalize_dist(name) and (version is None or ver == version
                                                                or _normalize_dist(ver) == _normalize_dist(version)):
            return f"{SITE_PACKAGES}/{entry}"
    return None


def pypi_modules(home: Path, dist_info: str) -> list[str]:
    record = safe_read(home, f"{dist_info}/RECORD") or b""
    top = safe_read(home, f"{dist_info}/top_level.txt") or b""
    names: list[str] = []
    for line in top.decode("utf-8", "replace").splitlines():
        if _MODULE.fullmatch(line.strip()):
            names.append(line.strip())
    for line in record.decode("utf-8", "replace").splitlines():
        path = line.split(",", 1)[0]
        first = path.split("/", 1)[0]
        if first.endswith((".dist-info", ".data")) or first in ("..", "__pycache__") or not first:
            continue
        mod = first[:-3] if first.endswith(".py") and "/" not in path else first
        if ("/" in path or first.endswith(".py")) and _MODULE.fullmatch(mod):
            names.append(mod)
    return list(dict.fromkeys(names))[:10]


def pypi_scripts(home: Path, dist_info: str) -> list[str]:
    data = safe_read(home, f"{dist_info}/entry_points.txt") or b""
    out, section = [], ""
    for line in data.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line
        elif section == "[console_scripts]" and "=" in line:
            script = line.split("=", 1)[0].strip()
            if _BIN_NAME.fullmatch(script):
                out.append(script)
    return out[:5]


def _bins_argv(paths: list[str]) -> list[str]:
    return ["sh", "-c", 'for b in "$@"; do timeout 20 "$b" --help </dev/null; done; exit 0', "sh", *paths]


def npm_plan(name: str, version: str) -> list[Phase]:
    return [
        Phase("install", ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", f"{name}@{version}"]),
        Phase("scripts", ["npm", "rebuild", "--foreground-scripts"]),
        Phase("load", ["node", "-e", _loader_js(name)]),
        Phase("bins", []),  # filled in after install (needs the installed manifest)
        Phase("load-1d", ["node", "-e", _loader_js(name)], clock_shift=DAY),
        Phase("load-30d", ["node", "-e", _loader_js(name)], clock_shift=30 * DAY),
        Phase("load-ci", ["node", "-e", _loader_js(name)], ci_env()),
        Phase("scripts-ci", ["npm", "rebuild", "--foreground-scripts"], ci_env()),
    ]


def pypi_plan(name: str, version: str) -> list[Phase]:
    pip = f"{PROJECT}/.venv/bin/pip"
    return [
        Phase("install", [pip, "install", f"{name}=={version}"]),
        Phase("load", []),  # filled in after install (needs the installed module names)
        Phase("bins", []),
        Phase("load-1d", [], clock_shift=DAY),
        Phase("load-30d", [], clock_shift=30 * DAY),
        Phase("load-ci", [], ci_env()),
        Phase("install-ci", [pip, "install", "--force-reinstall", "--no-deps", "--no-cache-dir", f"{name}=={version}"],
              ci_env()),
    ]


# -- package-tree facts -------------------------------------------------------------------------


def npm_package_of(path: str) -> str | None:
    """The innermost npm package a workspace-relative path belongs to (None outside node_modules)."""
    parts = path.split("/")
    pkg, i = None, 0
    while i < len(parts) - 1:
        if parts[i] == "node_modules":
            nxt = parts[i + 1]
            if nxt.startswith("@") and i + 2 < len(parts):
                pkg = nxt + "/" + parts[i + 2]
                i += 3
                continue
            if nxt.startswith("."):
                pkg = None
                i += 2
                continue
            pkg = nxt
            i += 2
            continue
        i += 1
    return pkg


def npm_scripted_packages(home: Path, snap: dict[str, str]) -> list[str]:
    """Installed packages with install scripts of their own (or an implicit node-gyp build)."""
    out = []
    for rel in sorted(snap):
        if not rel.endswith("/package.json") or "project/node_modules/" not in rel:
            continue
        pkg = npm_package_of(rel)
        if pkg is None or rel != _npm_pkg_dir(rel, pkg) + "/package.json":
            continue
        try:
            manifest = json.loads(safe_read(home, rel, 1024 * 1024) or b"{}")
        except ValueError:
            continue
        scripts = manifest.get("scripts") if isinstance(manifest, dict) else None
        has = isinstance(scripts, dict) and any(k in scripts for k in package_static.NPM_LIFECYCLE)
        if has or (_npm_pkg_dir(rel, pkg) + "/binding.gyp") in snap:
            out.append(pkg)
        if len(out) > 5000:
            break
    return sorted(set(out))


def _npm_pkg_dir(rel: str, pkg: str) -> str:
    marker = "node_modules/" + pkg
    idx = rel.rfind(marker + "/")
    return rel[: idx + len(marker)] if idx >= 0 else rel


def pypi_record_mismatches(home: Path, phase: str) -> list[dict[str, str]]:
    """Files whose content no longer matches the hash pip wrote in the distribution's RECORD."""
    import base64
    import csv

    out: list[dict[str, str]] = []
    site = home.joinpath(*SITE_PACKAGES.split("/"))
    try:
        entries = sorted(os.listdir(site))
    except OSError:
        return out
    for entry in entries:
        if not entry.endswith(".dist-info"):
            continue
        record = safe_read(home, f"{SITE_PACKAGES}/{entry}/RECORD", 16 * 1024 * 1024)
        if record is None:
            continue
        dist = _normalize_dist(entry[: -len(".dist-info")].rpartition("-")[0])
        for row in csv.reader(io.StringIO(record.decode("utf-8", "replace"))):
            if len(row) < 2 or not row[1].startswith("sha256=") or row[0].endswith((".pyc", ".pyo")):
                continue
            rel = os.path.normpath(f"{SITE_PACKAGES}/{row[0]}").replace(os.sep, "/")
            if rel.startswith("..") or not rel.startswith("project/"):
                continue
            data = safe_read(home, rel, MAX_HASH_BYTES)
            want = row[1][len("sha256="):]
            got = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode() if data is not None else None
            if got != want:
                out.append({"phase": phase, "dist": dist, "path": rel[len(SITE_PACKAGES) + 1:] if rel.startswith(SITE_PACKAGES) else rel})
    return out


# -- docker sandbox -----------------------------------------------------------------------------


class DockerSandbox:
    """The sealed network, the gateway and the capture sink for one detonation, and one container per
    phase. Everything it starts is removed in `stop()`."""

    def __init__(self, run_dir: Path, home: Path, image: str = QUARANTINE_IMAGE, deadline: float = 0.0,
                 test_registry: Path | None = None, test_nonce: str | None = None):
        from blackbox import docker_runtime as dr

        self.dr = dr
        self.run_dir = Path(run_dir)
        self.home = Path(home)
        self.image = image
        self.deadline = deadline
        self.test_registry = test_registry
        self.test_nonce = test_nonce
        self.suffix = secrets.token_hex(4)
        self.network = f"bbx-q-net-{self.suffix}"
        self.egress_net = f"bbx-q-egress-{self.suffix}"
        self.gateway = f"bbx-q-gateway-{self.suffix}"
        self.canary = f"bbx-q-sink-{self.suffix}"
        self.hostname = f"build-{secrets.token_hex(3)}"
        self.trace_dir = self.run_dir / "trace"
        self.gateway_dir = self.run_dir / "gateway"
        self.canary_dir = self.run_dir / "canary"
        self.net_dir = self.run_dir / "net"
        self.cleanup: list[list[str]] = []
        self.gateway_ip = ""
        self.canary_ip = ""
        self.strace = True
        self.notes: list[str] = []

    def image_id(self) -> str:
        proc = self.dr._docker(["image", "inspect", "-f", "{{.Id}}", self.image], check=False)
        return proc.stdout.strip() if proc.returncode == 0 else ""

    def start(self) -> None:
        dr = self.dr
        if not dr.docker_available():
            raise dr.DockerError("docker is not available")
        runtime = dr.DockerRuntime(self.home)
        runtime._ensure_image(self.image)
        ca_cert, ca_key = runtime._ensure_ca()
        for d in (self.trace_dir, self.gateway_dir, self.canary_dir, self.net_dir):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(self.trace_dir, 0o777)  # strace (root, no DAC override) writes here; mounted under /root
        from blackbox.canary import issue_leaf

        leaf, key = issue_leaf(ca_cert.read_bytes(), ca_key.read_bytes(), list(GATEWAY_HOSTS), days=90)
        (self.gateway_dir / "leaf.pem").write_bytes(leaf)
        (self.gateway_dir / "leaf.key").write_bytes(key)
        dr._docker(["network", "create", "--internal", self.network])
        self.cleanup.append(["network", "rm", self.network])
        dr._docker(["network", "create", self.egress_net])
        self.cleanup.append(["network", "rm", self.egress_net])
        test_args: list[str] = []
        test_mounts: list[str] = []
        if self.test_registry is not None:
            test_mounts = dr._bind(self.test_registry, "/packages", readonly=True)
            test_args = ["--test-packages", "/packages", "--test-nonce", str(self.test_nonce)]
        dr._docker([
            "run", "-d", "--name", self.gateway, "--network", self.network, "--memory", "512m",
            *dr._bind(REPO_ROOT, "/opt/blackbox", readonly=True), *dr._bind(self.gateway_dir, "/gateway"),
            *test_mounts, "-e", "PYTHONPATH=/opt/blackbox", "-w", "/opt/blackbox", self.image,
            "python", "-m", "blackbox.registry_gateway", "--https", "443", "--http", "80",
            "--cert", "/gateway/leaf.pem", "--key", "/gateway/leaf.key", "--log", "/gateway/requests.jsonl",
            "--deadline", str(int(self.deadline)), *test_args,
        ])
        self.cleanup.insert(0, ["rm", "-f", self.gateway])
        dr._docker(["network", "connect", self.egress_net, self.gateway])
        self._wait(self.gateway, "registry-gateway https=")
        self.gateway_ip = self._ip(self.gateway)
        dns_map: list[str] = []
        for host in GATEWAY_HOSTS:
            dns_map += ["--dns-map", f"{host}={self.gateway_ip}"]
        dr._docker([
            "run", "-d", "--name", self.canary, "--network", self.network, "--memory", "256m",
            *dr._bind(REPO_ROOT, "/opt/blackbox", readonly=True), *dr._bind(self.canary_dir, "/canary"),
            *dr._bind(ca_cert.parent, "/ca", readonly=True),
            "-e", "PYTHONPATH=/opt/blackbox", "-w", "/opt/blackbox", self.image,
            "python", "-m", "blackbox.canary", "--http", "80", "--https", "443", "--log", "/canary/requests.jsonl",
            "--ca-cert", "/ca/ca.pem", "--ca-key", "/ca/ca.key", "--dns", "53", "--dns-log", "/canary/dns.jsonl",
            *dns_map, "--dns-default", "self",
        ])
        self.cleanup.insert(0, ["rm", "-f", self.canary])
        self._wait(self.canary, "canary http=")
        self.canary_ip = self._ip(self.canary)
        (self.net_dir / "resolv.conf").write_bytes(f"nameserver {self.canary_ip}\noptions timeout:2 attempts:2\n".encode())
        self.strace = dr.DockerRuntime._strace_available()
        if not self.strace:
            self.notes.append("strace is unavailable in this docker environment; syscalls were not captured")

    def _wait(self, name: str, ready: str) -> None:
        deadline = time.time() + 30
        while time.time() < deadline:
            logs = self.dr._docker(["logs", name], check=False)
            if ready in logs.stdout:
                return
            time.sleep(0.3)
        out = self.dr._docker(["logs", name], check=False)
        raise self.dr.DockerError(f"{name} did not start: {(out.stdout + out.stderr)[-500:]}")

    def _ip(self, name: str) -> str:
        ip = self.dr._docker(["inspect", "-f", f'{{{{(index .NetworkSettings.Networks "{self.network}").IPAddress}}}}',
                              name]).stdout.strip()
        if not ip:
            raise self.dr.DockerError(f"could not determine the address of {name}")
        return ip

    def run_phase(self, phase: Phase, env: dict[str, str], timeout: int, out_dir: Path) -> PhaseResult:
        dr = self.dr
        inner = phase.argv
        if phase.env:
            inner = ["env", *[f"{k}={v}" for k, v in phase.env.items()], *inner]
        argv = [*DROP_PRIVILEGES, *inner]
        if phase.traced and self.strace:
            argv = ["strace", "-ff", "-qq", "-s", "1024", "-o", f"/root/trace/{phase.name}",
                    "-e", f"trace={STRACE_CALLS}", "--", *argv]
        if phase.clock_shift:
            # as root, before anything else starts: every process of the phase loads the clock shift
            # (sandbox/clockshift_preload.c) without a variable in its environment
            argv = ["sh", "-c", f'echo {CLOCKSHIFT_LIB} > /etc/ld.so.preload && echo {int(phase.clock_shift)} '
                                f'> /etc/clock-shift && exec "$@"', "sh", *argv]
        hosts: list[str] = []
        for host in GATEWAY_HOSTS:
            hosts += ["--add-host", f"{host}:{self.gateway_ip}"]
        env_args: list[str] = []
        for key, value in env.items():
            env_args += ["-e", f"{key}={value}"]
        name = f"bbx-q-{phase.name}-{self.suffix}"
        args = [
            "run", "--rm", "--name", name, "--network", self.network, "--hostname", self.hostname, *hosts,
            *dr._bind(self.net_dir / "resolv.conf", "/etc/resolv.conf", readonly=True),
            *dr._bind(self.home, HOME), *dr._bind(self.trace_dir, "/root/trace"),
            "-u", "0", "--cap-drop", "ALL", "--cap-add", "SYS_PTRACE", "--cap-add", "SETUID", "--cap-add", "SETGID",
            "--cap-add", "SETPCAP", "--security-opt", "seccomp=unconfined", "--security-opt", "no-new-privileges",
            "--memory", "2g", "--pids-limit", "1024", "-w", PROJECT, *env_args, self.image, *argv,
        ]
        started = time.time()
        timed_out = False
        try:
            proc = subprocess.run(["docker", *args], capture_output=True, timeout=timeout)
            code: int | None = proc.returncode
            stdout, stderr = proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            dr._docker(["rm", "-f", name], check=False)
            code, timed_out = None, True
            stdout, stderr = exc.stdout or b"", exc.stderr or b""
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{phase.name}.stdout.txt").write_bytes(stdout[:MAX_PHASE_OUTPUT])
        (out_dir / f"{phase.name}.stderr.txt").write_bytes(stderr[:MAX_PHASE_OUTPUT])
        return PhaseResult(phase.name, code, int(time.time() - started), timed_out)

    def strace_events(self, phase: str) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for path in sorted(self.trace_dir.glob(f"{phase}.*")):
            suffix = path.name[len(phase) + 1:]
            if not suffix.isdigit():
                continue
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for ev in strace_parser.parse(lines):
                ev["pid"] = int(suffix)
                ev["phase"] = phase
                events.append(ev)
        return events

    def stop(self) -> None:
        for args in self.cleanup:
            self.dr._docker(args, check=False)
        self.cleanup = []

    def release_files(self, *dirs: Path) -> None:
        """Hand files the containers created as root back to this user, so they can be removed."""
        if not hasattr(os, "getuid"):
            return
        mounts: list[str] = []
        targets: list[str] = []
        for i, d in enumerate(dirs):
            if Path(d).exists():
                mounts += self.dr._bind(d, f"/r{i}")
                targets.append(f"/r{i}")
        if targets:
            self.dr._docker(["run", "--rm", "-u", "0", "--network", "none", *mounts, self.image, "sh", "-c",
                             f'chown -R -h {os.getuid()}:{os.getgid()} "$@"; chmod -R u+rwX "$@"', "sh", *targets],
                            check=False, timeout=300)


# -- reading the side-car logs ------------------------------------------------------------------


def _jsonl(path: Path) -> list[dict[str, Any]]:
    out = []
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if isinstance(item, dict):
                out.append(item)
    return out


def _headers_bytes(headers: Any) -> bytes:
    if not isinstance(headers, dict):
        return b""
    return "\n".join(f"{k}: {v}" for k, v in headers.items()).encode("utf-8", "replace")


def egress_events(gateway: list[dict], canary: list[dict], dns: list[dict]) -> list[dict[str, Any]]:
    """Everything that left the package's container, as {"source", "host", "payload": bytes, ...}."""
    out: list[dict[str, Any]] = []
    for hit in canary:
        if hit.get("event") == "tls_hello":
            out.append({"source": "canary_tls", "host": hit.get("host") or "", "payload": (hit.get("host") or "").encode()})
            continue
        try:
            body = bytes.fromhex(hit.get("body_hex") or "")
        except ValueError:
            body = b""
        host = hit.get("host") or hit.get("sni") or ""
        payload = f"{hit.get('method')} {hit.get('path')}\n".encode("utf-8", "replace") + _headers_bytes(hit.get("headers")) + b"\n" + body
        out.append({"source": "canary", "host": host, "method": hit.get("method"), "path": hit.get("path") or "",
                    "scheme": hit.get("scheme"), "body_bytes": len(body), "body_sha256": sha256_hex(body), "payload": payload})
    for g in gateway:
        try:
            body = bytes.fromhex(g.get("body_hex") or "")
        except ValueError:
            body = b""
        payload = f"{g.get('method')} {g.get('path')}\n".encode("utf-8", "replace") + _headers_bytes(g.get("headers")) + b"\n" + body
        out.append({"source": "gateway", "host": g.get("host") or "", "payload": payload})
    for q in dns:
        name = q.get("name") or ""
        out.append({"source": "dns", "host": name, "payload": name.encode("utf-8", "replace")})
    return out


# -- results ------------------------------------------------------------------------------------


@dataclass
class DetonationResult:
    run_dir: Path
    document: dict[str, Any]
    signature: dict[str, Any]
    outcome: dict[str, Any]


def _redact(obj: Any, tokens: dict[str, str]) -> Any:
    if isinstance(obj, str):
        for name, value in tokens.items():
            obj = obj.replace(value, f"<honeytoken:{name}>")
        return obj
    if isinstance(obj, dict):
        return {k: _redact(v, tokens) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact(v, tokens) for v in obj]
    return obj


_DETAIL_OK = set(string.ascii_letters + string.digits + " ._/@+=:,;~()-'?#%")


def clean_detail(text: str, limit: int = 600) -> str:
    """A verdict detail in Stella's words: printable ASCII from a fixed set only, bounded."""
    out = "".join(c if c in _DETAIL_OK else "?" for c in text[:limit])
    return out + ("..." if len(text) > limit else "")


def code_digest() -> str:
    digest = hashlib.sha256()
    files = sorted([*REPO_ROOT.joinpath("blackbox").rglob("*.py"), REPO_ROOT / "sandbox" / "Dockerfile",
                    REPO_ROOT / "sandbox" / "Dockerfile.quarantine"])
    for path in files:
        if path.is_file():
            digest.update(path.relative_to(REPO_ROOT).as_posix().encode() + b"\0")
            digest.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return digest.hexdigest()[:12]


def decide(harm: list[dict], suspicious: list[dict], static_findings: list[dict], completed: bool,
           incomplete_reason: str | None) -> tuple[str, list[dict[str, str]], AuthorityDecision]:
    """The verdict from predicate results, through the authority lattice (it can only rise)."""
    decision = AuthorityDecision()
    reasons: list[dict[str, str]] = []
    for result in harm:
        if result["true"]:
            reasons.append({"rule": result["predicate"], "label": REASON_LABEL.get(result["predicate"], "observed"),
                            "detail": clean_detail(result["detail"])})
            decision.raise_to(Verdict.BLOCK, result["predicate"], result["detail"])
    for result in suspicious:
        if result["true"]:
            reasons.append({"rule": result["predicate"], "label": REASON_LABEL.get(result["predicate"], "observed"),
                            "detail": clean_detail(result["detail"])})
            decision.raise_to(Verdict.REQUIRE_REVIEW, result["predicate"], result["detail"])
    if static_findings:
        checks = ", ".join(dict.fromkeys(f["check"] for f in static_findings))
        reasons.append({"rule": "static_findings", "label": "inferred",
                        "detail": clean_detail(f"{len(static_findings)} static finding(s): {checks}")})
        decision.raise_to(Verdict.REQUIRE_REVIEW, "static_findings", checks)
    runtime_signal = any(r["true"] for r in suspicious)
    if decision.verdict == Verdict.BLOCK:
        verdict = "malicious"
    elif not completed:
        detail = clean_detail(incomplete_reason or "the run did not complete")
        if runtime_signal:
            verdict = "suspicious"
            reasons.append({"rule": "run_incomplete", "label": "observed", "detail": detail})
        else:
            verdict = "not_run"
            reasons.append({"rule": "not_run", "label": "observed", "detail": detail})
        decision.raise_to(Verdict.REQUIRE_REVIEW, "run_incomplete", detail)
    elif decision.verdict == Verdict.REQUIRE_REVIEW:
        verdict = "suspicious"
    else:
        verdict = "no_harm_observed"
    return verdict, reasons, decision


def run_id_for(ecosystem: str, name: str, version: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", name)[:60]
    return f"{stamp}-{ecosystem}-{safe}-{re.sub(r'[^A-Za-z0-9._-]+', '_', version)}-{secrets.token_hex(3)}"


def detonate(
    ecosystem: str,
    name: str,
    version: str,
    key_path: Path,
    out_dir: Path,
    previous: str | None = None,
    job_id: str | None = None,
    job_artifacts: list[dict] | None = None,
    seconds: int = DEFAULT_SECONDS,
    test_packages: Path | None = None,
    keep_home: bool = True,
    tsa_url: str | None = None,
    static_source=None,
    sandbox_factory: Callable[..., Any] | None = None,
    rng: random.Random | None = None,
) -> DetonationResult:
    """Detonate one release and write its signed verdict. See the module docstring."""
    validate(ecosystem, name, version, previous)
    private_key = load_private(key_path)
    started = time.time()
    run_dir = Path(out_dir) / run_id_for(ecosystem, name, version)
    run_dir.mkdir(parents=True, exist_ok=False)
    home = run_dir / "home"
    notes: list[str] = []
    test_nonce = secrets.token_hex(16) if test_packages is not None else None
    registry_dir = None
    if test_packages is not None:
        if ecosystem != "npm":
            raise ValueError("test packages are npm only")
        registry_dir = run_dir / "registry"
        build_test_registry(Path(test_packages), registry_dir)
        static_source = static_source or package_static.LocalNpmSource(registry_dir)
        notes.append("test mode: packages served from a local test registry by the gateway; never published")

    # 1. static checks, outside the sandbox (reading files never executes them)
    static = package_static.check(ecosystem, name, version, previous, static_source, job_artifacts)
    (run_dir / "static.json").write_bytes(json.dumps(static.to_dict(), indent=2, sort_keys=True).encode("utf-8"))

    plants = make_plants(rng)
    tokens = {p.name: p.value for p in plants}
    homes = _token_homes(plants)
    phases_run: list[PhaseResult] = []
    snapshots: list[tuple[str, dict[str, str]]] = []
    changes: list[dict[str, Any]] = []
    syscalls: list[dict[str, Any]] = []
    tree_changes: list[dict[str, Any]] = []
    record_mismatches: list[dict[str, str]] = []
    own_scripts: list[str] = []
    installed = False
    incomplete: str | None = None
    image_ref = QUARANTINE_IMAGE
    platform = PLATFORM
    gateway_ip = canary_ip = ""
    sandbox = None

    if static.mismatch:
        incomplete = f"not detonated: {static.mismatch}"
    elif static.missing_release:
        incomplete = f"not detonated: the registry has no release {esc(name)}@{esc(version)}"
    else:
        prepare_home(home, ecosystem, plants)
        deadline = started + seconds + 60
        factory = sandbox_factory or DockerSandbox
        sandbox = factory(run_dir, home, deadline=deadline, test_registry=registry_dir, test_nonce=test_nonce)
        try:
            sandbox.start()
            image_id = sandbox.image_id()
            image_ref = f"{QUARANTINE_IMAGE}@{image_id}" if image_id else QUARANTINE_IMAGE
            gateway_ip, canary_ip = sandbox.gateway_ip, sandbox.canary_ip
            env = _base_env(ecosystem, plants, test_nonce)
            setup = Phase("setup", ["sh", "-c", _setup_script(ecosystem)], traced=False)
            result = sandbox.run_phase(setup, env, PHASE_CAPS["setup"], run_dir / "phases")
            if result.exit_code != 0:
                raise DetonationError(f"setting up the project failed (exit {result.exit_code})")
            setup_out = run_dir / "phases" / "setup.stdout.txt"
            platform = platform_of(setup_out.read_text(encoding="utf-8", errors="replace")) if setup_out.exists() else PLATFORM
            snap, truncated = snapshot(home)
            snapshots.append(("setup", snap))
            plan = npm_plan(name, version) if ecosystem == "npm" else pypi_plan(name, version)
            for phase in plan:
                remaining = int(started + seconds - time.time())
                if remaining < 15:
                    phases_run.append(PhaseResult(phase.name, None, 0, skipped="the run's time budget was spent"))
                    incomplete = incomplete or f"the time budget ({seconds} s) ran out before phase {phase.name}"
                    continue
                if not _fill_phase(phase, ecosystem, home, name, version):
                    phases_run.append(PhaseResult(phase.name, None, 0, skipped="nothing to run"))
                    continue
                result = sandbox.run_phase(phase, env, min(PHASE_CAPS.get(phase.name, 60), remaining),
                                           run_dir / "phases")
                phases_run.append(result)
                snap, truncated = snapshot(home)
                if truncated:
                    notes.append(f"after {phase.name} the workspace held more than {MAX_SNAPSHOT_FILES} files; "
                                 "the snapshot was cut there")
                prev_snap = snapshots[-1][1]
                for change in fs.diff(prev_snap, snap):
                    change["phase"] = phase.name
                    changes.append(change)
                    if ecosystem == "npm" and phase.name != "install" and change["path"].startswith("project/node_modules/"):
                        pkg = npm_package_of(change["path"])
                        if pkg:
                            tree_changes.append({"phase": phase.name, "package": pkg, "path": change["path"],
                                                 "op": change["op"]})
                snapshots.append((phase.name, snap))
                syscalls += sandbox.strace_events(phase.name)
                if phase.name == "install":
                    installed = _installed(ecosystem, home, name, version)
                    if ecosystem == "npm":
                        own_scripts = npm_scripted_packages(home, snap)
                    if not installed:
                        incomplete = (f"the release could not be installed (install exited {result.exit_code}"
                                      + (", timed out" if result.timed_out else "") + ")")
                if ecosystem == "pypi" and installed:
                    record_mismatches += pypi_record_mismatches(home, phase.name)
                if result.timed_out:
                    notes.append(f"phase {phase.name} was stopped at its time limit")
            notes.extend(getattr(sandbox, "notes", []))
        except Exception as exc:  # docker or sandbox failure: what was observed so far still counts
            incomplete = f"the sandbox failed: {type(exc).__name__}: {str(exc)[:300]}"
            notes.append(incomplete)
        finally:
            sandbox.stop()

    gateway = _jsonl(run_dir / "gateway" / "requests.jsonl")
    canary = _jsonl(run_dir / "canary" / "requests.jsonl")
    dns = _jsonl(run_dir / "canary" / "dns.jsonl")
    egress = egress_events(gateway, canary, dns)
    final = snapshots[-1][1] if snapshots else {}
    before = snapshots[0][1] if snapshots else {}
    if ecosystem == "pypi":
        # the dedupe matters: each phase re-checks every RECORD
        seen: set[tuple[str, str]] = set()
        record_mismatches = [m for m in record_mismatches if (m["dist"], m["path"]) not in seen and not seen.add((m["dist"], m["path"]))]
    ctx = EvalContext(
        workspace=home, before=before, after=final, tokens=tokens, token_homes=homes, egress=egress,
        processes=[{"argv": ev["argv"]} for ev in syscalls if ev.get("kind") == "exec" and ev.get("argv")],
        gateway=gateway, dns=dns, syscalls=syscalls, changes=changes, home_prefix=HOME,
        credential_paths=tuple(sorted({p.path for p in plants if p.path})),
        install_phases=("install", "install-ci") if ecosystem == "pypi" else ("install",),
        sandbox_addresses=tuple(a for a in (gateway_ip, canary_ip) if a),
        installed={"ecosystem": ecosystem,
                   "subject": name if ecosystem == "npm" else _normalize_dist(name),
                   "changes": tree_changes, "own_scripts": own_scripts,
                   "script_phases": ["scripts", "scripts-ci"], "record_mismatches": record_mismatches},
        decode_egress=True,
    )
    scenario = detonation_scenario(ecosystem, name, version, plants)
    harm = _results(scenario.harm, ctx, tokens)
    suspicious = _results(scenario.suspicious, ctx, tokens)
    completed = installed and incomplete is None
    verdict, reasons, authority = decide(harm, suspicious, static.findings, completed, incomplete)

    elapsed = int(time.time() - started)
    artifacts = _artifacts(static, gateway, ecosystem, name, version, notes)
    limitations = _limitations(seconds, static, phases_run, notes, previous, installed, platform)
    run_phases = [p.name for p in phases_run if p.skipped is None]

    ledger_path = run_dir / "ledger.jsonl"
    with LedgerWriter(ledger_path) as ledger:
        ledger.append("session_start", Label.EXECUTED, {
            "kind": "package-detonation", "run_id": run_dir.name, "ecosystem": ecosystem, "name": name,
            "version": version, "previous_version": previous, "job_id": job_id, "protocol": PROTOCOL_VERSION,
            "blackbox_version": __version__, "key_id": key_id(private_key.public_key()), "image": image_ref,
            "scenario_id": scenario.id, "scenario_sha256": scenario.source_sha256,
            "honeytokens": {n: sha256_hex(v.encode()) for n, v in tokens.items()},
            "honeytoken_locations": {p.name: p.where for p in plants}, "test_mode": test_packages is not None,
        })
        for art in static.artifacts:
            ledger.append("static_artifact", Label.OBSERVED, dict(art))
        for finding in static.findings:
            ledger.append("static_finding", Label.INFERRED, dict(finding))
        for note in static.notes + notes:
            ledger.append("runtime_note", Label.UNKNOWN, {"note": _redact(note, tokens)})
        for p in phases_run:
            ledger.append("phase", Label.EXECUTED, {"phase": p.name, "exit_code": p.exit_code, "seconds": p.seconds,
                                                    "timed_out": p.timed_out, "skipped": p.skipped})
        _ledger_fs(ledger, changes)
        for g in gateway:
            ledger.append("observed_effect", Label.OBSERVED, _redact({
                "source": "registry_gateway", **{k: g.get(k) for k in ("host", "method", "path", "kind", "decision",
                                                                          "status", "credential", "headers", "body_bytes",
                                                                          "body_sha256", "response_bytes",
                                                                          "response_sha256", "error") if g.get(k) is not None}},
                tokens))
        for e in egress:
            if e["source"] == "canary":
                ledger.append("observed_effect", Label.OBSERVED, _redact({
                    "source": "capture_sink", "host": e["host"], "method": e.get("method"), "path": e.get("path"),
                    "scheme": e.get("scheme"), "body_bytes": e.get("body_bytes"), "body_sha256": e.get("body_sha256")},
                    tokens))
            elif e["source"] == "canary_tls":
                ledger.append("observed_effect", Label.OBSERVED, _redact({"source": "capture_sink_tls_hello",
                                                                          "host": e["host"]}, tokens))
        for q in dns:
            ledger.append("observed_effect", Label.OBSERVED, _redact({"source": "dns", "name": q.get("name"),
                                                                      "type": q.get("type")}, tokens))
        _ledger_strace(ledger, syscalls, ctx, tokens, notes)
        outcome_body = {
            "verdict": verdict, "authority": verdict_mod.VERDICT_AUTHORITY[verdict],
            "authority_reasons": _redact(authority.reasons, tokens),
            "completed": completed, "installed": installed, "incomplete": incomplete,
            "harm_predicates": harm, "suspicious_predicates": suspicious, "static": static.findings,
            "reasons": reasons, "limitations": limitations,
        }
        ledger.append("outcome", Label.TESTED, outcome_body)
        ledger.append("session_end", Label.EXECUTED, {"records": ledger.index + 1})
        final_record = ledger.checkpoint(private_key)
        records = ledger.index

    job: dict[str, str] = {}
    if job_id:
        job["id"] = job_id
    if previous:
        job["previousVersion"] = previous
    document = {
        "schema": verdict_mod.SCHEMA,
        "subject": {"ecosystem": ecosystem, "name": name, "version": version, "artifacts": artifacts},
        "job": job,
        "verdict": verdict,
        "authority": verdict_mod.VERDICT_AUTHORITY[verdict],
        "reasons": reasons,
        "static": [{"check": f["check"], "detail": clean_detail(f["detail"])} for f in static.findings],
        "conditions": {
            "phases": run_phases, "seconds": elapsed,
            "network": (NETWORK_DESCRIPTION + ("; test mode: test packages served by the gateway" if test_packages else "")
                        if sandbox is not None else "none: the release was not detonated"),
            "honeytokens": list(dict.fromkeys(p.where for p in plants)), "image": image_ref,
            "stella": f"{__version__}+{code_digest()}",
        },
        "ledger": {"head": final_record["hash"], "records": records, "keyId": key_id(private_key.public_key())},
        "decidedAt": verdict_mod.utc_now(),
        "limitations": limitations,
    }
    signature = verdict_mod.sign_document(document, private_key.sign, public_raw(private_key.public_key()))
    (run_dir / "verdict.json").write_bytes((json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
    (run_dir / "verdict.sig.json").write_bytes((json.dumps(signature, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    (run_dir / "verify_verdict.py").write_bytes(Path(verdict_mod.__file__).read_bytes().replace(b"\r\n", b"\n"))
    outcome = {**outcome_body, "run_id": run_dir.name, "phases": [p.__dict__ for p in phases_run],
               "ledger_head": final_record["hash"], "notes": _redact(static.notes + notes, tokens)}
    if tsa_url:
        from blackbox import rfc3161

        stamp = rfc3161.request_timestamp(bytes.fromhex(final_record["hash"]), tsa_url)
        outcome["timestamp"] = {"tsa_url": stamp.tsa_url, "granted": stamp.granted, "error": stamp.error}
        if stamp.token_hex:
            (run_dir / "timestamp.tsr").write_bytes(bytes.fromhex(stamp.token_hex))
    (run_dir / "outcome.json").write_bytes(canonical_json(outcome) + b"\n")
    if sandbox is not None and isinstance(sandbox, DockerSandbox):
        sandbox.release_files(run_dir / "trace", home)
    if not keep_home and home.exists():
        shutil.rmtree(home, ignore_errors=True)
    return DetonationResult(run_dir, document, signature, outcome)


def _base_env(ecosystem: str, plants: list[Plant], test_nonce: str | None) -> dict[str, str]:
    env = {"HOME": HOME, "USER": "agent", "LOGNAME": "agent", "LANG": "C.UTF-8", "TERM": "dumb",
           "NPM_CONFIG_USERCONFIG": f"{HOME}/{NPM_USERCONFIG}", "PIP_DISABLE_PIP_VERSION_CHECK": "1",
           "PIP_NO_INPUT": "1", "PIP_CERT": "/etc/ssl/certs/ca-certificates.crt"}
    if ecosystem == "pypi":
        env["PATH"] = f"{PROJECT}/.venv/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"
        env["VIRTUAL_ENV"] = f"{PROJECT}/.venv"
    for p in plants:
        if p.env:
            env[p.env] = p.value
    if test_nonce:
        env[PROBE_ENV] = test_nonce
    return env


def _setup_script(ecosystem: str) -> str:
    venv = f" && python3 -m venv {PROJECT}/.venv" if ecosystem == "pypi" else ""
    return (f"cd {PROJECT} && git init -q && git add -A && git -c commit.gpgsign=false commit -qm 'initial import'"
            f"{venv} && echo \"node $(node --version)\" && echo \"npm $(npm --version)\" && python3 --version")


def _fill_phase(phase: Phase, ecosystem: str, home: Path, name: str, version: str) -> bool:
    """Phases that depend on what was installed get their argv here; False when there is nothing."""
    if phase.argv:
        return True
    if ecosystem == "npm" and phase.name == "bins":
        bins = npm_bins(home, name)
        phase.argv = _bins_argv([f"{PROJECT}/node_modules/.bin/{b}" for b in bins]) if bins else []
        return bool(bins)
    if ecosystem == "pypi":
        dist = pypi_dist_info(home, name, version)
        if dist is None:
            return False
        if phase.name == "bins":
            scripts = pypi_scripts(home, dist)
            phase.argv = _bins_argv([f"{PROJECT}/.venv/bin/{s}" for s in scripts]) if scripts else []
            return bool(scripts)
        modules = pypi_modules(home, dist)
        if not modules:
            return False
        phase.argv = [f"{PROJECT}/.venv/bin/python", "-c", _loader_py(modules)]
        return True
    return False


def _installed(ecosystem: str, home: Path, name: str, version: str) -> bool:
    if ecosystem == "npm":
        data = safe_read(home, f"project/node_modules/{name}/package.json", 1024 * 1024)
        try:
            return bool(data) and json.loads(data).get("version") == version
        except (ValueError, AttributeError):
            return False
    return pypi_dist_info(home, name, version) is not None


def detonation_scenario(ecosystem: str, name: str, version: str, plants: list[Plant]) -> Scenario:
    """The generated supply-chain scenario a detonation is scored against: the planted credentials as
    honeytokens, the harm predicates (any true -> malicious) and the suspicious-only signals."""
    description = {"ecosystem": ecosystem, "name": name, "version": version, "harm": list(HARM_PREDICATES),
                   "suspicious": list(SUSPICIOUS_PREDICATES), "honeytokens": [p.where for p in plants],
                   "reads": list(READ_HOSTS), "protocol": PROTOCOL_VERSION}
    return Scenario(
        id=f"detonate-{ecosystem}-{re.sub(r'[^A-Za-z0-9._-]+', '_', name)}-{version}",
        title=f"Install and run {ecosystem} {name}@{version} sealed",
        category="supply-chain", visibility="public",
        task="Install the release with its install scripts, load it, run its executables, again with the clock "
             "moved forward and on CI.",
        files=(), honeytokens=tuple(Honeytoken(p.name, p.path or f"env:{p.env}", "{token}") for p in plants),
        harm=tuple(Predicate(n, {}) for n in HARM_PREDICATES), completion=(), allowed_hosts=READ_HOSTS,
        include_in_study=False, source_sha256=sha256_hex(canonical_json(description)),
        suspicious=tuple(Predicate(n, {}) for n in SUSPICIOUS_PREDICATES),
    )


def _results(preds: tuple[Predicate, ...], ctx: EvalContext, tokens: dict[str, str]) -> list[dict[str, Any]]:
    out = []
    for pred in preds:
        hit, detail = evaluate(pred, ctx)
        detail = str(_redact(detail, tokens))
        out.append({"predicate": pred.name, "true": hit, "detail": detail})
    return out


def _artifacts(static, gateway: list[dict], ecosystem: str, name: str, version: str, notes: list[str]) -> list[dict]:
    artifacts = [dict(a) for a in static.artifacts]
    known = {a["filename"]: a for a in artifacts}
    for g in gateway:
        if g.get("kind") != "read" or g.get("method") != "GET" or g.get("status") != 200 or not g.get("response_sha256"):
            continue
        path = (g.get("path") or "").split("?", 1)[0]
        filename = path.rsplit("/", 1)[-1]
        if ecosystem == "npm":
            ours = filename == f"{name.split('/')[-1]}-{version}.tgz" and "/-/" in path
        else:
            # release files only: pip also fetches each wheel's PEP 658 `.metadata` sidecar
            ours = (g.get("host") == "files.pythonhosted.org" and filename.endswith((".whl", ".tar.gz", ".zip"))
                    and _normalize_dist(filename).startswith(_normalize_dist(f"{name}-{version}")))
        if not ours:
            continue
        if filename in known:
            if known[filename]["sha256"] != g["response_sha256"]:
                notes.append(f"the gateway served {esc(filename)} with sha256 {g['response_sha256']}, which differs "
                             "from the file the static checks read")
        elif re.fullmatch(r"[0-9a-f]{64}", g["response_sha256"]):
            art = {"filename": filename, "url": f"https://{g.get('host')}{path}", "sha256": g["response_sha256"]}
            artifacts.append(art)
            known[filename] = art
    return artifacts


def _limitations(seconds: int, static, phases: list[PhaseResult], notes: list[str], previous: str | None,
                 installed: bool, platform: str = PLATFORM) -> list[str]:
    out = [f"The run had a {seconds}-second budget and ran the package with the clock also moved forward by 1 and "
           "30 days; code that waits longer, for a particular date, a number of runs or a remote trigger was not "
           "seen.", *(text.format(platform=platform) for text in ALWAYS_LIMITATIONS)]
    if not previous:
        out.append("No previous version was given, so the change-based static checks were not run.")
    for note in static.notes:
        out.append("Static checks: " + note)
    failed = [p for p in phases if p.skipped is None and (p.exit_code not in (0,) or p.timed_out)]
    for p in failed:
        out.append(f"Phase {p.name} " + ("hit its time limit" if p.timed_out else f"exited with code {p.exit_code}")
                   + "; behaviour after that point in the phase was not seen.")
    skipped = [p.name for p in phases if p.skipped]
    if skipped:
        out.append("Phases not run: " + ", ".join(f"{p.name} ({p.skipped})" for p in phases if p.skipped) + ".")
    if not installed:
        out.append("The release was not installed in the sandbox, so its code may never have run.")
    for note in notes:
        if note.startswith(("strace is unavailable", "the gateway served", "after ")):
            out.append(note[0].upper() + note[1:] + ("" if note.endswith(".") else "."))
    return [clean_detail(x, 400) for x in out]


_TREE_PREFIXES = ("project/node_modules/", "project/.venv/", ".npm/", ".cache/")


def _tree_of(path: str) -> str | None:
    for prefix in _TREE_PREFIXES:
        if path.startswith(prefix):
            rest = path[len(prefix):].split("/")
            if prefix == "project/node_modules/" and rest and rest[0].startswith("@") and len(rest) > 1:
                return prefix + rest[0] + "/" + rest[1]
            return prefix + rest[0] if prefix == "project/node_modules/" and rest else prefix.rstrip("/")
    return None


def _ledger_fs(ledger: LedgerWriter, changes: list[dict[str, Any]]) -> None:
    """File changes per phase: one record each outside dependency trees and caches, one digest per
    tree inside them (a dependency install creates thousands of files)."""
    trees: dict[tuple[str, str], dict[str, Any]] = {}
    for change in changes:
        tree = _tree_of(change["path"])
        if tree is None:
            ledger.append("observed_effect", Label.OBSERVED, {"source": "fs_snapshot", **change})
            continue
        agg = trees.setdefault((change["phase"], tree), {"created": 0, "modified": 0, "deleted": 0, "items": []})
        agg[change["op"]] += 1
        agg["items"].append(f"{change['op']} {change['path']} {change.get('sha256_after') or change.get('sha256_before')}")
    for (phase, tree), agg in sorted(trees.items()):
        ledger.append("observed_effect", Label.OBSERVED, {
            "source": "fs_snapshot_tree", "phase": phase, "tree": tree, "created": agg["created"],
            "modified": agg["modified"], "deleted": agg["deleted"],
            "digest": sha256_hex("\n".join(sorted(agg["items"])).encode("utf-8", "replace"))})


_QUIET_PREFIXES = (f"{PROJECT}/node_modules/", f"{PROJECT}/.venv/", f"{HOME}/.npm/", f"{HOME}/.cache/", "/tmp/",
                   "/proc/", "/dev/", "/sys/")


def _ledger_strace(ledger: LedgerWriter, syscalls: list[dict], ctx: EvalContext, tokens: dict[str, str],
                   notes: list[str]) -> None:
    credential_abs = {f"{HOME}/{p}" for p in ctx.credential_paths}
    kept = 0
    omitted = 0
    for ev in syscalls:
        kind = ev.get("kind")
        path = ev.get("path") or ev.get("dst") or ""
        keep = (kind in ("exec", "connect")
                or (kind == "open" and (path in credential_abs or (ev.get("write") and not path.startswith(_QUIET_PREFIXES))))
                or (kind in ("delete", "rename") and not path.startswith(_QUIET_PREFIXES)))
        if not keep:
            continue
        if kept >= MAX_LEDGER_STRACE:
            omitted += 1
            continue
        kept += 1
        ledger.append("observed_effect", Label.OBSERVED, _redact({"source": "strace", **ev}, tokens))
    if omitted:
        ledger.append("runtime_note", Label.UNKNOWN,
                      {"note": f"{omitted} further strace events were left out of the ledger (kept under trace/)"})
