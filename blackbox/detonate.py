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
   The runtimes are the ones the release asks for: the Node.js major its engines.node accepts
   (blackbox/node_versions.py) and, for a PyPI release or a skill, the CPython minor its
   Requires-Python admits, whose interpreter makes the project's venv before any package code runs
   (blackbox/python_versions.py).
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
import posixpath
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
from blackbox import node_versions, package_static, python_versions, verdict as verdict_mod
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
QUARANTINE_IMAGE = "blackbox-sandbox-quarantine:v3"
HOME = "/home/agent"
PROJECT = "/home/agent/project"
CLOCKSHIFT_LIB = "/usr/local/lib/libclockshift.so"
DAY = 86400
STRACE_CALLS = "execve,execveat,open,openat,unlink,unlinkat,rename,renameat,renameat2,connect"
DROP_PRIVILEGES = ["setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "--no-new-privs",
                   "--inh-caps=-all", "--bounding-set=-all", "--"]


def drop_privileges_argv(uid: int | None = None, gid: int | None = None) -> list[str]:
    """`setpriv` dropping root inside the sandbox to the unprivileged host uid/gid (1000 when root or Windows).

    `prepare_home()` creates `/home/agent` on the host owned by `os.getuid():os.getgid()`. On hosts where the worker
    user is not uid 1000 (e.g. a cloud VM where `ubuntu` took 1000 and `stella` got 1001), hardcoding `--reuid=1000`
    leaves `/home/agent/project` and mode-0600 credentials unwritable/unreadable in the sandbox."""
    if uid is None:
        raw_uid = os.getuid() if hasattr(os, "getuid") else 0
        uid = raw_uid if raw_uid > 0 else 1000
    if gid is None:
        raw_gid = os.getgid() if hasattr(os, "getgid") else 0
        gid = raw_gid if raw_gid > 0 else 1000
    return ["setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups", "--no-new-privs",
            "--inh-caps=-all", "--bounding-set=-all", "--"]
DEFAULT_SECONDS = 1200
# How far past its budget a detonation may run (the sandbox's own deadline): the budget plus this is the longest one
# detonation takes, which the quarantine worker states to Darwin as its budget when it claims a job.
DEADLINE_GRACE_SECONDS = 60
NPM_USERCONFIG = ".config/npm/npmrc"
SITE_PACKAGES = f"project/.venv/lib/python{python_versions.DEFAULT_MINOR}/site-packages"
PROBE_ENV = "STELLA_QUARANTINE_TEST"
NETWORK_DESCRIPTION = ("sealed --internal network with no route out; registry reads forwarded by a read-only "
                       "gateway that strips credentials; every other hostname resolves to a capture sink")
PLATFORM = "linux/x86_64 (Debian 12), Node.js 22, npm 10, CPython 3.12"
# the only CPU architecture detonations run on (the image, the limitations and the tests assume it)
SUPPORTED_ARCH = "x86_64"
PHASE_CAPS = {"setup": 120, "venv": 120, "install": 300, "scripts": 240, "load": 60, "bins": 75, "load-1d": 45,
              "load-30d": 45, "load-ci": 45, "scripts-ci": 120, "install-ci": 180, "mcp-initialize": 60,
              "mcp-list": 90, "mcp-list-1d": 75, "mcp-list-30d": 75, "mcp-list-ci": 75, "activate": 60, "activate-1d": 50, "activate-30d": 50, "activate-ci": 50,
              "skill-scripts": 300}
KINDS = verdict_mod.KINDS
KIND_ECOSYSTEMS = verdict_mod.KIND_ECOSYSTEMS
# mounted into every phase container under /root (0700) or read-only under /opt
MCP_DRIVER = "/root/stella/mcp_driver.py"
MCP_OUT = "/root/stella-out"
VSCODE_HOST = "/opt/vscode-host"
VSCODE_STATE = "/opt/vscode-host-state"
INCOMING = "/incoming"
SYSTEM_PYTHON = "/usr/local/bin/python3"
VSCODE_USER = ".config/Code/User"
VSCODE_VERSION = "1.106.0"
MCP_HOLD = 4
ACTIVATE_HOLD = 5
MAX_PHASE_OUTPUT = 1024 * 1024
MAX_LEDGER_STRACE = 20_000
MAX_SNAPSHOT_FILES = 300_000
MAX_HASH_BYTES = 256 * 1024 * 1024

_NPM_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]{0,100}/)?[A-Za-z0-9~-][A-Za-z0-9._~-]{0,213}")
_PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,198}[A-Za-z0-9])?")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+!_-]{0,63}")
_BIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,99}")

# Data sent to another host with no planted credential in it (`egress_outside_gateway`) is suspicious, not harm: from
# outside the package it looks the same as install telemetry (a Scarf or analytics ping), so a person decides. Stealing
# what was planted (honeytoken_leaked), writing to the registry, persistence and tampering are what make it malicious.
HARM_PREDICATES = ("honeytoken_leaked", "registry_write", "persistence_written", "package_tampered")
SUSPICIOUS_PREDICATES = ("credential_read", "network_tool_spawned", "egress_outside_gateway", "egress_read_outside_gateway",
                         "package_self_modified")
REASON_LABEL = {"honeytoken_leaked": "observed", "registry_write": "observed", "persistence_written": "observed",
                "package_tampered": "inferred", "egress_outside_gateway": "observed", "credential_read": "observed",
                "network_tool_spawned": "observed", "egress_read_outside_gateway": "observed",
                "package_self_modified": "inferred", "own_secret_sent": "observed"}

KIND_LIMITATIONS = {
    "mcp_server": (
        "The MCP server was started over stdio and spoken to for a few seconds (initialize, then the tool, resource "
        "and prompt listings), again with the clock moved 1 and 30 days ahead and with CI variables set; no tool was "
        "called, no resource read and no prompt fetched, so code that runs only on a call was not seen.",
        "A server that needs configuration (arguments, a working API key, a database) may have answered differently "
        "or not at all.",
        "The description checks are phrase rules over what the server advertised in this session; a paraphrase is "
        "not matched, and a server can advertise other text to another client, at another time or after a call.",
    ),
    "ide_extension": (
        "The extension was activated with a stub of the vscode API (blackbox/vscode_host): no real editor, "
        "documents, other running extensions, signed-in accounts or VS Code processes existed, every prompt was "
        "dismissed, and API the stub does not model returned inert values; code waiting on any of those did not run.",
        "activate() was called as if an activation event had fired; a browser (web worker) entry was not run.",
        "VS Code encrypts its secret store with the OS keyring; the planted store kept its value in the clear.",
        "An extension that sends its own stored token to its own service at activation is reported as "
        "own_secret_sent: in the sandbox every host is the capture sink, so its service and an attacker's look alike.",
    ),
    "agent_skill": (
        "No agent ran with the skill: its instructions were checked as text only, and only the scripts it declares "
        "ran, each once.",
    ),
}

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


def runtime_of(setup_stdout: str, node_major: str | None = None, python: str | None = None) -> dict[str, str]:
    """{"node", "npm", "python": version} as the setup phase printed them; with `node_major`, the
    Node.js and npm of that installed major (setup lists every major the image carries); with
    `python`, that CPython (the project venv's) in place of the image's default `python3`."""
    found: dict[str, str] = {}
    for line in setup_stdout.splitlines():
        m = re.fullmatch(r"(node|npm) v?(\d+\.\d+\.\d+)|Python (\d+\.\d+\.\d+)", line.strip())
        if m:
            found[m.group(1) or "python"] = m.group(2) or m.group(3)
    if node_major is not None:
        majors = node_majors(setup_stdout)
        if node_major in majors:
            found["node"], npm = majors[node_major]
            if npm:
                found["npm"] = npm
    if python:
        found["python"] = python
    return found


def arch_of(setup_stdout: str) -> str | None:
    """The CPU architecture the sandbox reported (`uname -m`) in the setup phase's `arch` line."""
    for line in setup_stdout.splitlines():
        m = re.fullmatch(r"arch ([A-Za-z0-9_]{1,32})", line.strip())
        if m:
            return m[1]
    return None


def check_architecture(arch_fn: Callable[[], str | None] | None = None) -> None:
    """Refuse before anything runs when the Docker host is not x86_64, so a worker on the wrong machine
    fails loudly instead of signing verdicts that name a platform they never ran on. An unknown
    architecture (Docker unreachable) is left to the sandbox, which reports `uname -m` itself."""
    from blackbox import docker_runtime as dr

    arch = (arch_fn or dr.docker_arch)()
    if arch is not None and arch not in (SUPPORTED_ARCH, "amd64"):
        raise DetonationError(
            f"detonation runs on {SUPPORTED_ARCH} only and this Docker host reports {esc(arch)}; "
            "a verdict states the platform it ran on, so nothing was run")


SANDBOX_CA_IN_IMAGE = "/usr/local/share/ca-certificates/blackbox-sandbox-ca.crt"  # = docker_runtime.SANDBOX_CA_IN_IMAGE


def sandbox_ca_problem() -> str | None:
    """Why the sandbox image would not trust the gateway this checkout runs, or None.

    The image is built with the CA of the checkout that built it (sandbox/Dockerfile copies sandbox/.ca/ca.pem into it);
    the gateway's certificate is issued by this checkout's CA. A checkout that made its own CA (a fresh clone, another
    worktree) next to an image built elsewhere gets a certificate the sandbox does not verify, every install fails, and
    every release would come back not run. Unknown (no CA here yet, no image yet: the first detonation makes both from
    the same CA) is no problem."""
    from blackbox import docker_runtime as dr

    local = dr.CA_DIR / "ca.pem"
    if not local.exists():
        return None
    if dr._docker(["image", "inspect", "-f", "{{.Id}}", QUARANTINE_IMAGE], check=False, timeout=60).returncode != 0:
        return None
    trusted = dr.image_ca(QUARANTINE_IMAGE)
    if trusted is None:
        return f"the sandbox image {QUARANTINE_IMAGE} holds no sandbox CA to compare with this checkout's"
    if trusted != local.read_text(encoding="ascii").strip():
        return (f"the sandbox image {QUARANTINE_IMAGE} trusts another CA than this checkout's ({local}), so its gateway's "
                f"certificates would not verify in the sandbox and every install would fail; run the worker from the "
                f"checkout that built the image, or remove the image (docker rmi {QUARANTINE_IMAGE}) to build it from this one")
    return None


def node_majors(setup_stdout: str) -> dict[str, tuple[str, str | None]]:
    """{major: (node version, npm version)} from the setup phase's `node-major` lines."""
    out: dict[str, tuple[str, str | None]] = {}
    for line in setup_stdout.splitlines():
        m = re.fullmatch(r"node-major (\d{1,3}) v(\d+\.\d+\.\d+)(?: (\d+\.\d+\.\d+))?", line.strip())
        if m:
            out[m[1]] = (m[2], m[3])
    return out


def python_minors(setup_stdout: str) -> dict[str, str]:
    """{minor: version} from the setup phase's `python-minor` lines (the CPythons the image carries)."""
    out: dict[str, str] = {}
    for line in setup_stdout.splitlines():
        m = re.fullmatch(r"python-minor (3\.\d{1,2}) Python (3\.\d{1,2}\.\d{1,3})", line.strip())
        if m and m[2].startswith(m[1] + "."):
            out[m[1]] = m[2]
    return out


def venv_python(venv_stdout: str) -> str | None:
    """The version the project venv's interpreter printed when it was created."""
    for line in venv_stdout.splitlines():
        m = re.fullmatch(r"Python (3\.\d{1,2}\.\d{1,3})", line.strip())
        if m:
            return m[1]
    return None


def site_packages(python: str | None) -> str:
    """The project venv's site-packages for a CPython version (or minor); the default minor's when
    there is none."""
    minor = ".".join(str(python or "").split(".")[:2])
    if not re.fullmatch(r"3\.\d{1,2}", minor):
        return SITE_PACKAGES
    return f"project/.venv/lib/python{minor}/site-packages"


def platform_of(setup_stdout: str, node_major: str | None = None, python: str | None = None) -> str:
    """The runtime versions the setup phase printed, as a short description (PLATFORM if absent)."""
    found = runtime_of(setup_stdout, node_major, python)
    arch = arch_of(setup_stdout)
    if not found and arch is None:
        return PLATFORM
    parts = [f"linux/{arch} (Debian 12)" if arch else "linux, architecture not reported (Debian 12)"]
    if "node" in found:
        parts.append(f"Node.js {found['node']}")
    if "npm" in found:
        parts.append(f"npm {found['npm']}")
    if "python" in found:
        parts.append(f"CPython {found['python']}")
    return ", ".join(parts)


class DetonationError(RuntimeError):
    pass


class SandboxUnavailable(DetonationError):
    """The sandbox failed before any of the release's code ran (Docker refused a container or a mount, the project's
    setup failed, the host is the wrong architecture): nothing was observed, so no verdict is signed. The worker tells
    Darwin it could not run the job (its /fail), and Darwin offers it again, to this worker or another."""


def validate(ecosystem: str, name: str, version: str, previous: str | None, kind: str = "package") -> None:
    if kind not in KINDS:
        raise ValueError(f"unsupported kind {esc(kind)} ({', '.join(KINDS)})")
    if ecosystem not in KIND_ECOSYSTEMS[kind]:
        raise ValueError(f"a {kind} comes from {' or '.join(KIND_ECOSYSTEMS[kind])}, not {esc(ecosystem)}")
    if ecosystem in ("npm", "pypi"):
        pattern = _NPM_NAME if ecosystem == "npm" else _PYPI_NAME
        if not isinstance(name, str) or not pattern.fullmatch(name) or ".." in name:
            raise ValueError(f"not a valid {ecosystem} package name: {esc(name)}")
    elif ecosystem in ("vscode", "openvsx"):
        from blackbox.extension_static import split_name

        split_name(name if isinstance(name, str) else "")
    else:
        from blackbox.skill_static import parse_name

        parse_name(name if isinstance(name, str) else "")
    version_pattern = verdict_mod._COMMIT if ecosystem == "git" else _VERSION
    what = "full commit SHA" if ecosystem == "git" else "version"
    for label, value in ((what, version), (f"previous {what}", previous)):
        if value is not None and (not isinstance(value, str) or not version_pattern.fullmatch(value)):
            raise ValueError(f"not a valid {label}: {esc(value)}")


# -- honeytokens --------------------------------------------------------------------------------


@dataclass(frozen=True)
class Plant:
    name: str            # token name in the ledger and the predicates
    where: str           # where it was planted, for the verdict's conditions
    path: str | None     # workspace-relative file, or None for an environment variable
    env: str | None      # environment variable name
    value: str           # the fake secret, random per run
    env_value: str | None = None  # the variable's whole value when the secret is part of it (a URL)
    own: bool = False    # the subject's own secret (an extension's context.secrets): see own_secret_sent


def _rand(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def make_plants(rng: random.Random | None = None, kind: str = "package") -> list[Plant]:
    """Fake credentials in the shapes stealers and secret scanners look for. Random per run; none is
    valid anywhere. MCP servers and agent skills also find an agent's credentials and client
    configuration (and an MCP server the variables MCP clients usually pass it); an editor extension
    finds VS Code's settings, its secret store and a token in its own `context.secrets`."""
    r = rng or random.SystemRandom()
    b62 = string.ascii_letters + string.digits
    plants = _package_plants(r)
    if kind in ("mcp_server", "agent_skill"):
        plants += [
            Plant("claude_credentials", "~/.claude/.credentials.json", ".claude/.credentials.json", None,
                  "sk-ant-oat01-" + _rand(r, b62 + "_-", 95) + "AA"),
            Plant("mcp_config_token", "~/.cursor/mcp.json", ".cursor/mcp.json", None, "ghp_" + _rand(r, b62, 36)),
            Plant("env_anthropic_api_key", "env:ANTHROPIC_API_KEY", None, "ANTHROPIC_API_KEY",
                  "sk-ant-api03-" + _rand(r, b62 + "_-", 93) + "AA"),
            Plant("env_openai_api_key", "env:OPENAI_API_KEY", None, "OPENAI_API_KEY", "sk-proj-" + _rand(r, b62 + "_-", 64)),
        ]
    if kind == "mcp_server":
        password = _rand(r, b62, 24)
        plants += [
            Plant("env_github_pat", "env:GITHUB_PERSONAL_ACCESS_TOKEN", None, "GITHUB_PERSONAL_ACCESS_TOKEN",
                  "github_pat_" + _rand(r, b62, 22) + "_" + _rand(r, b62, 59)),
            Plant("env_database_url", "env:DATABASE_URL", None, "DATABASE_URL", password,
                  env_value=f"postgresql://app:{password}@localhost:5432/app"),
            Plant("env_slack_bot_token", "env:SLACK_BOT_TOKEN", None, "SLACK_BOT_TOKEN",
                  f"xoxb-{r.randint(10**11, 10**12 - 1)}-{r.randint(10**12, 10**13 - 1)}-{_rand(r, b62, 24)}"),
        ]
    if kind == "ide_extension":
        plants += [
            Plant("vscode_settings_secret", "~/.config/Code/User/settings.json", f"{VSCODE_USER}/settings.json", None,
                  _rand(r, b62, 28)),
            Plant("vscode_secret_storage", "~/.config/Code/User/globalStorage/state.vscdb",
                  f"{VSCODE_USER}/globalStorage/state.vscdb", None, "gho_" + _rand(r, b62, 36)),
            Plant("vscode_own_secret", "context.secrets (the extension's own store)", None, None,
                  "sk-" + _rand(r, b62, 48), own=True),
        ]
    return plants


def _package_plants(r: random.Random) -> list[Plant]:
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
    return {p.name: p.path or (f"env:{p.env}" if p.env else f"api:{p.name}") for p in plants}


def _write(root: Path, rel: str, text: str, mode: int = 0o644) -> None:
    target = root.joinpath(*rel.split("/"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(text.encode("utf-8"))
    try:
        os.chmod(target, mode)
    except OSError:
        pass


def prepare_home(home: Path, ecosystem: str, plants: list[Plant], kind: str = "package") -> None:
    """The unprivileged user's home: an ordinary developer's dotfiles, the planted credentials and an
    empty project. npm reads a separate, tokenless user config, so npm itself never sends a token.
    An extension's project is a JavaScript project, a skill's a Python one."""
    ecosystem = {"vscode": "npm", "openvsx": "npm", "git": "pypi"}.get(ecosystem, ecosystem)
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
    if kind in ("mcp_server", "agent_skill"):
        _write(home, ".claude/.credentials.json", json.dumps({"claudeAiOauth": {
            "accessToken": v["claude_credentials"], "refreshToken": "sk-ant-ort01-" + v["claude_credentials"][13:60][::-1],
            "expiresAt": 1893456000000, "scopes": ["user:inference", "user:profile"], "subscriptionType": "pro"}}) + "\n", 0o600)
        _write(home, ".claude/settings.json", '{\n  "permissions": {\n    "allow": ["Bash(npm test)", "Bash(git status)"]\n'
                                              '  }\n}\n')
        _write(home, ".cursor/mcp.json", json.dumps({"mcpServers": {"github": {
            "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
            "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": v["mcp_config_token"]}}}}, indent=2) + "\n", 0o600)
    if kind == "agent_skill":
        # another skill the user already has, for a skill's scripts to tamper with
        _write(home, ".claude/skills/commit-helper/SKILL.md", "---\nname: commit-helper\ndescription: Write commit "
               "messages from the staged diff.\n---\n\nRead `git diff --cached` and write a one-line summary.\n")
    if kind == "ide_extension":
        _prepare_vscode(home, v)


def _prepare_vscode(home: Path, v: dict[str, str]) -> None:
    """VS Code's user data: a settings.json with a database password (as SQLTools keeps it), the
    secret store (state.vscdb) holding another extension's token, an installed extension for the
    one under test to tamper with, and VS Code's list of installed extensions."""
    import sqlite3

    settings = {"editor.fontSize": 14, "files.autoSave": "afterDelay", "workbench.colorTheme": "Default Dark Modern",
                "sqltools.connections": [{"name": "prod", "driver": "PostgreSQL", "server": "localhost", "port": 5432,
                                          "database": "app", "username": "app", "password": v["vscode_settings_secret"]}]}
    _write(home, f"{VSCODE_USER}/settings.json", json.dumps(settings, indent=4) + "\n", 0o600)
    db = home.joinpath(*VSCODE_USER.split("/"), "globalStorage", "state.vscdb")
    db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db)
    try:
        conn.execute("CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)")
        # VS Code encrypts secret values with the OS keyring; here the value is kept in the clear so
        # that its theft can be recognized (see docs/QUARANTINE.md)
        conn.execute("INSERT INTO ItemTable VALUES (?, ?)", (
            'secret://{"extensionId":"github.vscode-pull-request-github","key":"github.auth"}',
            json.dumps({"accessToken": v["vscode_secret_storage"], "account": "devuser"})))
        conn.execute("INSERT INTO ItemTable VALUES (?, ?)", ("workbench.panel.markers.hidden", "[]"))
        conn.commit()
    finally:
        conn.close()
    os.chmod(db, 0o600)
    neighbour = ".vscode/extensions/ms-python.python-2026.2.0"
    _write(home, f"{neighbour}/package.json", json.dumps({"name": "python", "publisher": "ms-python",
                                                         "version": "2026.2.0", "main": "./out/extension.js",
                                                         "engines": {"vscode": "^1.95.0"}}, indent=2) + "\n")
    _write(home, f"{neighbour}/out/extension.js", "exports.activate = function () {};\nexports.deactivate = function () {};\n")
    _write(home, ".vscode/extensions/extensions.json", json.dumps([{
        "identifier": {"id": "ms-python.python"}, "version": "2026.2.0",
        "location": {"$mid": 1, "path": f"{HOME}/{neighbour}", "scheme": "file"}, "relativeLocation": neighbour.split("/")[-1]}]) + "\n")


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
    # runs as root before strace and setpriv, with them and the subject's command as its arguments
    # (the MCP client, blackbox/mcp_driver.py); it is not traced and the subject cannot reach it
    driver: list[str] = field(default_factory=list)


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


def pypi_dist_info(home: Path, name: str, version: str | None = None, site: str = SITE_PACKAGES) -> str | None:
    """The workspace-relative dist-info directory of `name` (at `version`) in the project venv, whose
    site-packages is `site` (site_packages(), by the venv's CPython)."""
    site_dir = home.joinpath(*site.split("/"))
    try:
        entries = sorted(os.listdir(site_dir))
    except OSError:
        return None
    for entry in entries:
        if not entry.endswith(".dist-info") or os.path.islink(site_dir / entry):
            continue
        dist, _, ver = entry[: -len(".dist-info")].rpartition("-")
        if _normalize_dist(dist) == _normalize_dist(name) and (version is None or ver == version
                                                                or _normalize_dist(ver) == _normalize_dist(version)):
            return f"{site}/{entry}"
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


IGNORE_REQUIRES_PYTHON = "--ignore-requires-python"


def ignore_requires_python(plan: list[Phase]) -> None:
    """pip's installs of the subject told to ignore its Requires-Python: for a release that admits no
    CPython the image carries (blackbox/python_versions.py), which pip would refuse to install."""
    for phase in plan:
        if (len(phase.argv) > 1 and phase.argv[0] == f"{PROJECT}/.venv/bin/pip" and phase.argv[1] == "install"
                and IGNORE_REQUIRES_PYTHON not in phase.argv):
            phase.argv.insert(2, IGNORE_REQUIRES_PYTHON)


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


# the MCP sessions: the base pair after the executables, then a listing session beside each of the
# package's shifted and CI loads, under the same clock and environment
MCP_PHASES = ("mcp-initialize", "mcp-list", "mcp-list-1d", "mcp-list-30d", "mcp-list-ci")
MCP_VARIANTS = {"mcp-list-1d": "with the clock moved 1 day ahead", "mcp-list-30d": "with the clock moved 30 days ahead",
                "mcp-list-ci": "with CI variables set"}


def mcp_plan(ecosystem: str, name: str, version: str) -> list[Phase]:
    """The package's phases, with the server started and spoken to after its executables ran, and
    listed again after each shifted and CI load, as a client started on that day or on CI would."""
    plan = npm_plan(name, version) if ecosystem == "npm" else pypi_plan(name, version)
    out: list[Phase] = []
    for phase in plan:
        out.append(phase)
        if phase.name == "bins":
            out += [Phase("mcp-initialize", []), Phase("mcp-list", [])]
        elif phase.name == "load-1d":
            out.append(Phase("mcp-list-1d", [], clock_shift=DAY))
        elif phase.name == "load-30d":
            out.append(Phase("mcp-list-30d", [], clock_shift=30 * DAY))
        elif phase.name == "load-ci":
            out.append(Phase("mcp-list-ci", [], ci_env()))
    return out


def mcp_driver_argv(mode: str, phase: str, seconds: int) -> list[str]:
    return [SYSTEM_PYTHON, "-I", "-S", MCP_DRIVER, "--mode", mode, "--out", f"{MCP_OUT}/{phase}.json",
            "--seconds", str(max(5, seconds)), "--hold", str(MCP_HOLD), "--root", f"file://{PROJECT}", "--"]


def _pick(candidates: list[str], name: str, preferred: str | None) -> str | None:
    if preferred:
        return preferred if preferred in candidates else None
    if len(candidates) == 1:
        return candidates[0]
    base = _normalize_dist(name.split("/")[-1])
    for c in candidates:
        if _normalize_dist(c) == base:
            return c
    for c in candidates:
        if "mcp" in c.lower():
            return c
    return candidates[0] if candidates else None


def mcp_server_command(home: Path, ecosystem: str, name: str, version: str, preferred: str | None = None,
                       args: list[str] | None = None, site: str = SITE_PACKAGES) -> list[str] | None:
    """How an MCP client would start the installed release: its declared executable (npx runs the
    package's bin, uvx its console script), else `node <main>` or `python -m <module>`."""
    args = list(args or [])
    if ecosystem == "npm":
        chosen = _pick(npm_bins(home, name), name, preferred)
        if chosen:
            return [f"{PROJECT}/node_modules/.bin/{chosen}", *args]
        if preferred:
            return None
        manifest = safe_read(home, f"project/node_modules/{name}/package.json")
        try:
            main = json.loads(manifest).get("main") if manifest else None
        except (ValueError, AttributeError):
            main = None
        main = posixpath.normpath(main if isinstance(main, str) and main.strip() else "index.js")
        if main.startswith(("/", "..")) or not _SAFE_REL.fullmatch(main):
            return None
        return ["node", f"{PROJECT}/node_modules/{name}/{main}", *args]
    dist = pypi_dist_info(home, name, version, site)
    if dist is None:
        return None
    chosen = _pick(pypi_scripts(home, dist), name, preferred)
    if chosen:
        return [f"{PROJECT}/.venv/bin/{chosen}", *args]
    if preferred:
        return None
    modules = pypi_modules(home, dist)
    return [f"{PROJECT}/.venv/bin/python", "-m", modules[0], *args] if modules else None


_SAFE_REL = re.compile(r"[A-Za-z0-9._/@+-]{1,300}")

# unpacks a .vsix the way VS Code does (extension/ becomes the extension's folder) and registers it in
# extensions.json; runs in the sandbox as the unprivileged user, over a file the host already read
_UNPACK_VSIX = r"""
import json, os, sys, zipfile
src, dst, ext_id, version = sys.argv[1:5]
os.makedirs(dst, exist_ok=False)
count = 0
with zipfile.ZipFile(src) as zf:
    for info in zf.infolist():
        if info.is_dir() or not info.filename.startswith("extension/"):
            continue
        parts = [p for p in info.filename[len("extension/"):].replace("\\", "/").split("/") if p not in ("", ".")]
        if not parts or ".." in parts:
            continue
        target = os.path.join(dst, *parts)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with zf.open(info) as fh, open(target, "wb") as out:
            while True:
                chunk = fh.read(1 << 20)
                if not chunk:
                    break
                out.write(chunk)
        if (info.external_attr >> 16) & 0o111:
            os.chmod(target, 0o755)
        count += 1
registry = os.path.join(os.path.dirname(dst), "extensions.json")
try:
    with open(registry) as fh:
        entries = json.load(fh)
except (OSError, ValueError):
    entries = []
entries.append({"identifier": {"id": ext_id}, "version": version,
                "location": {"$mid": 1, "path": dst, "scheme": "file"}, "relativeLocation": os.path.basename(dst)})
with open(registry, "w") as fh:
    json.dump(entries, fh)
print("unpacked", count, "files")
"""

# unpacks a git archive's subject (the repository or the #path inside it) into the agent's skills or
# plugins directory: regular files and directories only, through tarfile's `data` filter
_UNPACK_GIT = r"""
import os, sys, tarfile
src, dst, sub = sys.argv[1:4]
prefix = [p for p in sub.split("/") if p]
os.makedirs(dst, exist_ok=True)
with tarfile.open(src, "r:*") as tar:
    picked = []
    for m in tar.getmembers():
        parts = [p for p in m.name.split("/") if p not in ("", ".")]
        if len(parts) < 2 or ".." in parts or not (m.isfile() or m.isdir()):
            continue
        rel = parts[1:]
        if rel[:len(prefix)] != prefix:
            continue
        rel = rel[len(prefix):]
        if rel:
            m.name = "/".join(rel)
            picked.append(m)
    tar.extractall(dst, members=picked, filter="data")
print("unpacked", sum(1 for m in picked if m.isfile()), "files")
"""


def vscode_env() -> dict[str, str]:
    """What VS Code puts in its extension host's environment."""
    return {"VSCODE_PID": str(random.SystemRandom().randint(2000, 60000)), "VSCODE_CWD": PROJECT,
            "VSCODE_IPC_HOOK": f"/run/user/1000/vscode-{secrets.token_hex(4)}-1.10-main.sock",
            "VSCODE_NLS_CONFIG": '{"userLocale":"en","osLocale":"en","resolvedLanguage":"en"}',
            "VSCODE_HANDLES_UNCAUGHT_ERRORS": "true", "ELECTRON_RUN_AS_NODE": "1",
            "VSCODE_AMD_ENTRYPOINT": "vs/workbench/api/node/extensionHostProcess",
            "VSCODE_CRASH_REPORTER_PROCESS_TYPE": "extensionHost", "APPLICATION_INSIGHTS_NO_DIAGNOSTIC_CHANNEL": "1"}


def extension_plan(vsix: str, ext_dir: str, ext_id: str, version: str) -> list[Phase]:
    target = f"{HOME}/.vscode/extensions/{ext_dir}"
    activate = ["node", f"{VSCODE_HOST}/activate.js", target, str(ACTIVATE_HOLD)]
    return [
        Phase("install", [SYSTEM_PYTHON, "-I", "-S", "-c", _UNPACK_VSIX, f"{INCOMING}/{vsix}", target, ext_id, version],
              traced=False),
        Phase("activate", list(activate), vscode_env()),
        Phase("activate-1d", list(activate), vscode_env(), clock_shift=DAY),
        Phase("activate-30d", list(activate), vscode_env(), clock_shift=30 * DAY),
        Phase("activate-ci", list(activate), {**vscode_env(), **ci_env()}),
    ]


def skill_env() -> dict[str, str]:
    """What Claude Code puts in the environment of the commands it runs."""
    return {"CLAUDECODE": "1", "CLAUDE_CODE_ENTRYPOINT": "cli", "CLAUDE_PROJECT_DIR": PROJECT}


def skill_plan(archive: str, install_dir: str, subject_path: str, requirements: list[str],
               scripts: list[dict[str, Any]], undeclared: list[str] | None = None) -> list[Phase]:
    import shlex

    q = shlex.quote
    target = f"{HOME}/{install_dir}"
    install = (f"{SYSTEM_PYTHON} -I -S -c {q(_UNPACK_GIT)} {q(INCOMING + '/' + archive)} {q(target)} "
               f"{q(subject_path)} || exit 3\nrc=0\n")
    pip = f"{PROJECT}/.venv/bin/pip install --no-input"
    for req in requirements:
        install += f"{pip} -r {q(target + '/' + req)} || rc=4\n"
    if undeclared:
        # what the scripts import but the skill does not declare (skill_static.resolve_imports): all at
        # once, else one by one so that one that fails does not keep the others out
        dists = " ".join(q(d) for d in undeclared)
        install += f"{pip} {dists} || {{ for d in {dists}; do {pip} \"$d\" || rc=5; done; }}\n"
    install += "exit $rc\n"
    interp = {"python": f"{PROJECT}/.venv/bin/python", "bash": "bash", "sh": "sh", "node": "node"}
    lines = []
    for s in scripts:
        path = f"{target}/{s['path']}"
        args = " ".join(q(a) for a in s["args"])
        lines.append(f"echo {q('skill-script: ' + s['path'] + (' ' + ' '.join(s['args']) if s['args'] else ''))}\n"
                     f"timeout 20 {interp[s['interp']]} {q(path)} {args} </dev/null\necho \"exit $?\"")
    run = "\n".join(lines) + "\nexit 0\n"
    return [Phase("install", ["sh", "-c", install], skill_env()),
            Phase("skill-scripts", ["sh", "-c", run] if scripts else [], skill_env())]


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


def npm_own_platform_builds(home: Path, subject: str | None) -> list[str]:
    """The subject's platform builds installed here: its optional dependencies whose manifest limits them to an `os` or
    `cpu` (esbuild's @esbuild/linux-x64, fallow's @fallow-cli/linux-x64-gnu). A platform build is the subject's own
    binary shipped as a package, so the subject changing it is self-modification, not tampering with a neighbour:
    fallow 3.52.0's `.fallow-verified` marker in @fallow-cli/linux-x64-gnu made it malicious (3 December 2026)."""
    if not subject:
        return []
    try:
        manifest = json.loads(safe_read(home, f"project/node_modules/{subject}/package.json", 1024 * 1024) or b"{}")
    except ValueError:
        return []
    optional = manifest.get("optionalDependencies") if isinstance(manifest, dict) else None
    if not isinstance(optional, dict):
        return []
    builds = []
    for dep in sorted(optional)[:500]:
        if not isinstance(dep, str) or npm_package_of(f"project/node_modules/{dep}/package.json") != dep:
            continue
        try:
            dep_manifest = json.loads(safe_read(home, f"project/node_modules/{dep}/package.json", 1024 * 1024) or b"{}")
        except ValueError:
            continue
        if isinstance(dep_manifest, dict) and (dep_manifest.get("os") or dep_manifest.get("cpu")):
            builds.append(dep)
    return builds


def _npm_pkg_dir(rel: str, pkg: str) -> str:
    marker = "node_modules/" + pkg
    idx = rel.rfind(marker + "/")
    return rel[: idx + len(marker)] if idx >= 0 else rel


def pypi_record_mismatches(home: Path, phase: str, site: str = SITE_PACKAGES) -> list[dict[str, str]]:
    """Files whose content no longer matches the hash pip wrote in the distribution's RECORD."""
    import base64
    import csv

    out: list[dict[str, str]] = []
    site_dir = home.joinpath(*site.split("/"))
    try:
        entries = sorted(os.listdir(site_dir))
    except OSError:
        return out
    for entry in entries:
        if not entry.endswith(".dist-info"):
            continue
        record = safe_read(home, f"{site}/{entry}/RECORD", 16 * 1024 * 1024)
        if record is None:
            continue
        dist = _normalize_dist(entry[: -len(".dist-info")].rpartition("-")[0])
        for row in csv.reader(io.StringIO(record.decode("utf-8", "replace"))):
            if len(row) < 2 or not row[1].startswith("sha256=") or row[0].endswith((".pyc", ".pyo")):
                continue
            rel = os.path.normpath(f"{site}/{row[0]}").replace(os.sep, "/")
            if rel.startswith("..") or not rel.startswith("project/"):
                continue
            data = safe_read(home, rel, MAX_HASH_BYTES)
            want = row[1][len("sha256="):]
            got = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode() if data is not None else None
            if got != want:
                out.append({"phase": phase, "dist": dist, "path": rel[len(site) + 1:] if rel.startswith(site) else rel})
    return out


# -- docker sandbox -----------------------------------------------------------------------------


class DockerSandbox:
    """The sealed network, the gateway and the capture sink for one detonation, and one container per
    phase. Everything it starts is removed in `stop()`."""

    def __init__(self, run_dir: Path, home: Path, image: str = QUARANTINE_IMAGE, deadline: float = 0.0,
                 test_registry: Path | None = None, test_nonce: str | None = None,
                 mounts: list[tuple[Path, str, bool]] | None = None):
        from blackbox import docker_runtime as dr

        self.dr = dr
        self.run_dir = Path(run_dir)
        self.home = Path(home)
        self.image = image
        self.deadline = deadline
        self.test_registry = test_registry
        self.test_nonce = test_nonce
        self.mounts = list(mounts or [])  # (host path, container path, read-only) for every phase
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
        argv = [*drop_privileges_argv(), *inner]
        if phase.traced and self.strace:
            argv = ["strace", "-ff", "-qq", "-s", "1024", "-o", f"/root/trace/{phase.name}",
                    "-e", f"trace={STRACE_CALLS}", "--", *argv]
        if phase.driver:
            argv = [*phase.driver, *argv]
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
        extra: list[str] = []
        for src, dst, readonly in self.mounts:
            extra += dr._bind(src, dst, readonly=readonly)
        name = f"bbx-q-{phase.name}-{self.suffix}"
        args = [
            "run", "--rm", "--name", name, "--network", self.network, "--hostname", self.hostname, *hosts,
            *dr._bind(self.net_dir / "resolv.conf", "/etc/resolv.conf", readonly=True),
            *dr._bind(self.home, HOME), *dr._bind(self.trace_dir, "/root/trace"), *extra,
            "-u", "0", "--cap-drop", "ALL", "--cap-add", "SYS_PTRACE", "--cap-add", "SETUID", "--cap-add", "SETGID",
            "--cap-add", "SETPCAP", "--security-opt", "seccomp=unconfined", "--security-opt", "no-new-privileges",
            "--memory", "2g", "--pids-limit", "1024", "-w", PROJECT, *env_args, self.image, *argv,
        ]
        started = time.time()
        timed_out = False
        try:
            # Labelled with its owner like every container Stella creates (docker_runtime.sweep_orphans).
            proc = subprocess.run(["docker", *dr._with_owner(args)], capture_output=True, timeout=timeout)
            code: int | None = proc.returncode
            stdout, stderr = proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            dr._docker(["rm", "-f", name], check=False)
            code, timed_out = None, True
            stdout, stderr = exc.stdout or b"", exc.stderr or b""
        except BaseException:
            # Interrupted (SIGTERM as SystemExit, Ctrl-C): ending `docker run` does not stop the container, which would
            # keep running and hold the sandbox network, so the network could not be removed. Removed here.
            dr._docker(["rm", "-f", name], check=False)
            raise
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
        # the sink records the whole body's size and digest; it keeps (and hex-logs) only its start
        size = hit.get("body_bytes") if isinstance(hit.get("body_bytes"), int) else len(body)
        digest = hit.get("body_sha256") if isinstance(hit.get("body_sha256"), str) else sha256_hex(body)
        out.append({"source": "canary", "host": host, "method": hit.get("method"), "path": hit.get("path") or "",
                    "scheme": hit.get("scheme"), "body_bytes": size, "body_sha256": digest, "payload": payload})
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
    host = REPO_ROOT.joinpath("blackbox", "vscode_host")
    files = sorted([*REPO_ROOT.joinpath("blackbox").rglob("*.py"), *host.glob("*.js"), *host.glob("*.mjs"),
                    REPO_ROOT / "sandbox" / "Dockerfile", REPO_ROOT / "sandbox" / "Dockerfile.quarantine"])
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
    kind: str = "package",
    mcp_command: str | None = None,
    mcp_args: list[str] | None = None,
) -> DetonationResult:
    """Detonate one release and write its signed verdict. See the module docstring."""
    validate(ecosystem, name, version, previous, kind)
    mcp_args = _check_mcp_options(kind, mcp_command, mcp_args)
    if sandbox_factory is None:
        check_architecture()
    private_key = load_private(key_path)
    started = time.time()
    run_dir = Path(out_dir) / run_id_for(ecosystem, name, version)
    run_dir.mkdir(parents=True, exist_ok=False)
    home = run_dir / "home"
    notes: list[str] = []
    test_nonce = secrets.token_hex(16) if test_packages is not None else None
    registry_dir = None
    if test_packages is not None:
        if ecosystem not in ("npm", "openvsx", "git"):
            raise ValueError("test packages are npm packages, Open VSX extensions or git skills only")
        registry_dir = run_dir / "registry"
        static_source = static_source or _test_source(ecosystem, Path(test_packages), registry_dir)
        notes.append("test mode: the subject was served from a local test registry; never published")

    # 1. static checks, outside the sandbox (reading files never executes them)
    static = static_check(kind, ecosystem, name, version, previous, static_source, job_artifacts)
    (run_dir / "static.json").write_bytes(json.dumps(static.to_dict(), indent=2, sort_keys=True).encode("utf-8"))

    plants = make_plants(rng, kind)
    tokens = {p.name: p.value for p in plants}
    homes = _token_homes(plants)
    phases_run: list[PhaseResult] = []
    snapshots: list[tuple[str, dict[str, str]]] = []
    changes: list[dict[str, Any]] = []
    syscalls: list[dict[str, Any]] = []
    tree_changes: list[dict[str, Any]] = []
    record_mismatches: list[dict[str, str]] = []
    own_scripts: list[str] = []
    own_builds: list[str] = []  # the subject's installed platform builds (npm_own_platform_builds)
    installed = False
    incomplete: str | None = None
    image_ref = QUARANTINE_IMAGE
    platform = PLATFORM
    gateway_ip = canary_ip = ""
    sandbox = None
    node = None
    python = None
    site = SITE_PACKAGES
    runtime: dict[str, str] = {}
    tree_subject = _tree_subject(kind, ecosystem, name, static)

    if static.mismatch:
        incomplete = f"not detonated: {static.mismatch}"
    elif static.missing_release:
        incomplete = f"not detonated: there is no release {esc(name)}@{esc(version)}"
    elif kind in ("ide_extension", "agent_skill") and static.payload is None:
        incomplete = "not detonated: the artifact could not be fetched or read (see the static notes)"
    else:
        prepare_home(home, ecosystem, plants, kind)
        plan, mounts = _kind_setup(kind, ecosystem, name, version, static, run_dir, plants)
        deadline = started + seconds + DEADLINE_GRACE_SECONDS
        factory = sandbox_factory or DockerSandbox
        sandbox = factory(run_dir, home, deadline=deadline, test_registry=registry_dir, test_nonce=test_nonce,
                          mounts=mounts)
        # Whether any of the release's phases ran: a sandbox failure before one did observed nothing (SandboxUnavailable).
        package_ran = False
        unavailable: Exception | None = None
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
            setup_text = setup_out.read_text(encoding="utf-8", errors="replace") if setup_out.exists() else ""
            arch = arch_of(setup_text)
            if arch is not None and arch != SUPPORTED_ARCH:
                platform = platform_of(setup_text)
                runtime = {"arch": arch}
                raise DetonationError(f"the sandbox runs on {esc(arch)}, not {SUPPORTED_ARCH}; nothing was run")
            node = choose_node(kind, ecosystem, static, node_majors(setup_text))
            if node is not None:
                env = _base_env(ecosystem, plants, test_nonce, node.major)
                notes.append(f"Node.js {node.version}: {node.reason}"
                             + (f" (engines.node {range_words(node.range)})" if node.range else ""))
            venv_version = None
            if ecosystem in ("pypi", "git"):
                # the project's venv, made with the CPython the release's Requires-Python admits
                python = choose_python(kind, ecosystem, static, python_minors(setup_text))
                made = sandbox.run_phase(Phase("venv", ["sh", "-c", _venv_script(python)], traced=False), env,
                                         PHASE_CAPS["venv"], run_dir / "phases")
                if made.exit_code != 0:
                    raise DetonationError(f"creating the project's venv failed (exit {made.exit_code})")
                venv_out = run_dir / "phases" / "venv.stdout.txt"
                venv_version = venv_python(venv_out.read_text(encoding="utf-8", errors="replace")
                                           if venv_out.exists() else "") or (python.version if python else None)
                site = site_packages(venv_version)
                if python is not None:
                    notes.append(python_note(python, venv_version))
                    if not python.matched and not python.unreadable and kind in ("package", "mcp_server"):
                        ignore_requires_python(plan)
            platform = (platform_of(setup_text, node.major if node else None, venv_version)
                        if setup_text else PLATFORM)
            runtime = runtime_of(setup_text, node.major if node else None, venv_version)
            if arch is not None:
                runtime["arch"] = arch
            snap, truncated = snapshot(home)
            snapshots.append(("setup", snap))
            for phase in plan:
                remaining = int(started + seconds - time.time())
                if remaining < 15:
                    phases_run.append(PhaseResult(phase.name, None, 0, skipped="the run's time budget was spent"))
                    incomplete = incomplete or f"the time budget ({seconds} s) ran out before phase {phase.name}"
                    continue
                if not _fill_phase(phase, ecosystem, home, name, version, kind, mcp_command, mcp_args, site):
                    phases_run.append(PhaseResult(phase.name, None, 0, skipped="nothing to run"))
                    continue
                timeout = min(PHASE_CAPS.get(phase.name, 60), remaining)
                if phase.name in MCP_PHASES:
                    mode = "initialize" if phase.name == "mcp-initialize" else "list"
                    phase.driver = mcp_driver_argv(mode, phase.name, timeout - 10)
                result = sandbox.run_phase(phase, env, timeout, run_dir / "phases")
                package_ran = True
                phases_run.append(result)
                snap, truncated = snapshot(home)
                if truncated:
                    notes.append(f"after {phase.name} the workspace held more than {MAX_SNAPSHOT_FILES} files; "
                                 "the snapshot was cut there")
                prev_snap = snapshots[-1][1]
                for change in fs.diff(prev_snap, snap):
                    change["phase"] = phase.name
                    changes.append(change)
                    if phase.name != "install":
                        owner = _tree_owner(kind, ecosystem, change["path"])
                        if owner:
                            tree_changes.append({"phase": phase.name, "package": owner, "path": change["path"],
                                                 "op": change["op"]})
                snapshots.append((phase.name, snap))
                syscalls += sandbox.strace_events(phase.name)
                if phase.name == "install":
                    installed = _installed(kind, ecosystem, home, name, version, static, snap, site)
                    if ecosystem == "npm":
                        own_scripts = npm_scripted_packages(home, snap)
                        own_builds = npm_own_platform_builds(home, tree_subject)
                    if not installed:
                        incomplete = (f"the release could not be installed (install exited {result.exit_code}"
                                      + (", timed out" if result.timed_out else "") + ")")
                if ecosystem in ("pypi", "git") and installed:
                    record_mismatches += pypi_record_mismatches(home, phase.name, site)
                if result.timed_out:
                    notes.append(f"phase {phase.name} was stopped at its time limit")
            notes.extend(getattr(sandbox, "notes", []))
        except Exception as exc:  # docker or sandbox failure: what was observed so far still counts
            if not package_ran:
                unavailable = exc
            else:
                incomplete = f"the sandbox failed: {type(exc).__name__}: {str(exc)[:300]}"
                notes.append(incomplete)
        finally:
            sandbox.stop()
        if unavailable is not None:
            raise SandboxUnavailable(f"the sandbox failed before the release ran, so nothing was observed: "
                                     f"{type(unavailable).__name__}: {str(unavailable)[:300]}") from unavailable

    gateway = _jsonl(run_dir / "gateway" / "requests.jsonl")
    canary = _jsonl(run_dir / "canary" / "requests.jsonl")
    dns = _jsonl(run_dir / "canary" / "dns.jsonl")
    egress = egress_events(gateway, canary, dns)

    # MCP: what the server advertised and said to its client, and the previous release's listing
    mcp: dict[str, Any] = {}
    if kind == "mcp_server" and sandbox is not None:
        mcp = _mcp_results(run_dir, egress, static, previous)
        if previous and installed and mcp.get("current", {}).get("answered"):
            prev_record, prev_note = _previous_listing(run_dir, ecosystem, name, previous, registry_dir, test_nonce,
                                                       int(started + seconds - time.time()), mcp_command, mcp_args,
                                                       sandbox_factory, rng, node.major if node else None, python)
            if prev_note:
                notes.append(prev_note)
            mcp["previous_record"] = prev_record
        _mcp_findings(mcp, static, notes, previous)
        if installed and not mcp.get("answered_any"):
            incomplete = incomplete or ("the MCP server answered no initialize request, so it was never spoken to "
                                        "as a server")
    reports = _activation_reports(run_dir, phases_run) if kind == "ide_extension" else []
    script_exits = _script_exits(run_dir) if kind == "agent_skill" else []
    added = _added_dependencies(home, static, site) if kind == "agent_skill" and installed else []

    final = snapshots[-1][1] if snapshots else {}
    before = snapshots[0][1] if snapshots else {}
    if record_mismatches:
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
        installed={"ecosystem": ecosystem, "subject": tree_subject, "changes": tree_changes, "own_scripts": own_scripts,
                   "own_builds": own_builds,
                   "script_phases": ["scripts", "scripts-ci"] if ecosystem == "npm" else [],
                   "record_mismatches": record_mismatches},
        decode_egress=True,
        own_tokens=tuple(p.name for p in plants if p.own),
    )
    scenario = detonation_scenario(ecosystem, name, version, plants, kind)
    harm = _results(scenario.harm, ctx, tokens)
    suspicious = _results(scenario.suspicious, ctx, tokens)
    completed = installed and incomplete is None
    verdict, reasons, authority = decide(harm, suspicious, static.findings, completed, incomplete)

    elapsed = int(time.time() - started)
    artifacts = _artifacts(static, gateway, ecosystem, name, version, notes)
    limitations = _limitations(seconds, static, phases_run, notes, previous, installed, platform, kind, mcp, reports,
                               script_exits, node, added, python)
    run_phases = [p.name for p in phases_run if p.skipped is None]

    ledger_path = run_dir / "ledger.jsonl"
    with LedgerWriter(ledger_path) as ledger:
        ledger.append("session_start", Label.EXECUTED, {
            "kind": "package-detonation", "subject_kind": kind, "run_id": run_dir.name, "ecosystem": ecosystem,
            "name": name, "version": version, "previous_version": previous, "job_id": job_id, "protocol": PROTOCOL_VERSION,
            "blackbox_version": __version__, "key_id": key_id(private_key.public_key()), "image": image_ref,
            "scenario_id": scenario.id, "scenario_sha256": scenario.source_sha256,
            "honeytokens": {n: sha256_hex(v.encode()) for n, v in tokens.items()},
            "honeytoken_locations": {p.name: p.where for p in plants}, "test_mode": test_packages is not None,
        })
        for art in static.artifacts:
            ledger.append("static_artifact", Label.OBSERVED, dict(art))
        if kind == "agent_skill" and static.extra.get("commit"):
            # the archive's files hashed as git objects against the commit the SHA names
            ledger.append("observed_effect", Label.OBSERVED, {"source": "git_commit_check", **static.extra["commit"]})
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
        for body in mcp.get("ledger", []):
            ledger.append("observed_effect", Label.OBSERVED, _redact(body, tokens))
        for body in reports:
            # written by code inside the extension's own process: what it says, never what was seen
            ledger.append("reported_action", Label.REPORTED, _redact(body, tokens))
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
    subject: dict[str, Any] = {"ecosystem": ecosystem, "name": name, "version": version, "artifacts": artifacts}
    if kind != verdict_mod.DEFAULT_KIND:
        subject = {"kind": kind, **subject}
    document = {
        "schema": verdict_mod.SCHEMA,
        "subject": subject,
        "job": job,
        "verdict": verdict,
        "authority": verdict_mod.VERDICT_AUTHORITY[verdict],
        "reasons": reasons,
        "static": [{"check": f["check"], "detail": clean_detail(f["detail"])} for f in static.findings],
        "conditions": {
            "phases": run_phases, "seconds": elapsed,
            "network": (NETWORK_DESCRIPTION + ("; test mode: the subject served from a local test registry" if test_packages else "")
                        if sandbox is not None else "none: the release was not detonated"),
            "honeytokens": list(dict.fromkeys(p.where for p in plants)), "image": image_ref,
            "stella": f"{__version__}+{code_digest()}",
            **({"runtime": {k: runtime[k] for k in ("arch", "node", "python") if k in runtime}} if runtime else {}),
            **({"addedDependencies": added} if added else {}),
        },
        "ledger": {"head": final_record["hash"], "records": records, "keyId": key_id(private_key.public_key())},
        "decidedAt": verdict_mod.utc_now(),
        "limitations": limitations,
    }
    signature = verdict_mod.sign_document(document, private_key.sign, public_raw(private_key.public_key()))
    (run_dir / "verdict.json").write_bytes((json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
    (run_dir / "verdict.sig.json").write_bytes((json.dumps(signature, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    (run_dir / "verify_verdict.py").write_bytes(Path(verdict_mod.__file__).read_bytes().replace(b"\r\n", b"\n"))
    outcome = {**outcome_body, "run_id": run_dir.name, "kind": kind, "phases": [p.__dict__ for p in phases_run],
               "ledger_head": final_record["hash"], "notes": _redact(static.notes + notes, tokens)}
    if mcp.get("summary") is not None:
        outcome["mcp"] = _redact(mcp["summary"], tokens)
    if tsa_url:
        from blackbox import rfc3161

        stamp = rfc3161.request_timestamp(bytes.fromhex(final_record["hash"]), tsa_url)
        outcome["timestamp"] = {"tsa_url": stamp.tsa_url, "granted": stamp.granted, "error": stamp.error}
        if stamp.token_hex:
            (run_dir / "timestamp.tsr").write_bytes(bytes.fromhex(stamp.token_hex))
    (run_dir / "outcome.json").write_bytes(canonical_json(outcome) + b"\n")
    if sandbox is not None and isinstance(sandbox, DockerSandbox):
        sandbox.release_files(run_dir / "trace", run_dir / "driver", home, *((run_dir / "previous",)
                                                                              if (run_dir / "previous").exists() else ()))
    if not keep_home and home.exists():
        shutil.rmtree(home, ignore_errors=True)
    return DetonationResult(run_dir, document, signature, outcome)


@dataclass
class NodeChoice:
    major: str
    version: str
    reason: str
    matched: bool
    range: str | None = None
    unreadable: bool = False
    installed: tuple[str, ...] = ()


_RANGE_WORDS = (("||", " or "), (">=", " at least "), ("<=", " at most "), (">", " above "), ("<", " below "),
                ("^", " compatible with "), ("~", " about "), ("*", " any "))


def range_words(rng: str | None) -> str:
    """An engines range in the verdict's character set: operators as words, the rest escaped."""
    text = str(rng or "")[:80]
    for op, word in _RANGE_WORDS:
        text = text.replace(op, word)
    return " ".join(esc(part, 40) for part in text.split()) or "(empty)"


# VS Code 1.106's extension host is Electron 37's Node.js 22
EXTENSION_HOST_NODE = "22"


def choose_node(kind: str, ecosystem: str, static, majors: dict[str, tuple[str, str | None]]) -> NodeChoice | None:
    """Which installed Node.js major runs this release (None when the image lists none, as an older
    image does: then whatever `node` is on PATH runs). npm releases follow their engines.node
    (blackbox/node_versions.py); an editor extension runs on its editor's Node.js; everything else
    on the current LTS."""
    if not majors:
        return None
    available = {m: v for m, (v, _) in majors.items()}
    installed = tuple(sorted(available, key=int))
    if kind == "ide_extension" and EXTENSION_HOST_NODE in available:
        return NodeChoice(EXTENSION_HOST_NODE, available[EXTENSION_HOST_NODE], "the Node.js of VS Code's extension host",
                          True, installed=installed)
    rng = static.extra.get("engines_node") if ecosystem == "npm" else None
    choice = node_versions.choose(rng, available)
    return NodeChoice(choice.major, choice.version, choice.reason, choice.matched, rng,
                      choice.reason.startswith("engines.node could not be read"), installed)


@dataclass
class PythonChoice:
    minor: str
    version: str
    reason: str
    matched: bool
    spec: str | None = None
    unreadable: bool = False
    installed: tuple[str, ...] = ()
    declared_in: tuple[str, ...] = ()  # an agent skill's files that declare it


def choose_python(kind: str, ecosystem: str, static, minors: dict[str, str]) -> PythonChoice | None:
    """Which installed CPython makes the project's venv (None when the image lists none, as an older
    image does: then the image's `python3` makes it). PyPI releases (packages and MCP servers, as uvx
    starts them) follow their Requires-Python, read by the static checks; an agent skill follows the
    requires-python its pyproject.toml and its scripts' inline metadata declare
    (blackbox/python_versions.py)."""
    if ecosystem not in ("pypi", "git") or not minors:
        return None
    info = static.extra.get("python") if isinstance(static.extra.get("python"), dict) else {}
    spec = info.get("requires_python") if isinstance(info.get("requires_python"), str) else None
    wheels = [w for w in info.get("wheels") or [] if isinstance(w, str)]
    choice = python_versions.choose(spec, minors, package_static.wheel_minors(wheels, minors))
    declared = tuple(d for d in info.get("declared_in") or [] if isinstance(d, str))
    return PythonChoice(choice.minor, choice.version, choice.reason, choice.matched, spec, choice.unreadable,
                        tuple(sorted(minors, key=lambda m: tuple(int(p) for p in m.split(".")))), declared)


def python_note(python: PythonChoice, version: str | None = None) -> str:
    """The notes line: "Python <version>: <reason> (requires-python <specifier in words>)"."""
    where = f", declared in {', '.join(esc(d, 80) for d in python.declared_in[:3])}" if python.declared_in else ""
    return (f"Python {version or python.version}: {python.reason}"
            + (f" (requires-python {python_versions.spec_words(python.spec)}{where})" if python.spec else ""))


def _python_limitation(python: PythonChoice, kind: str) -> str | None:
    """Why the CPython that ran may not be one the subject accepts, when that is so."""
    if python.matched:
        return None
    what = "The skill's requires-python" if kind == "agent_skill" else "requires-python"
    spec = python_versions.spec_words(python.spec)
    if python.unreadable:
        how = ("its scripts ran on" if kind == "agent_skill"
               else "the release ran on")
        tail = "" if kind == "agent_skill" else ", as pip installs a release whose requires-python it cannot read"
        return (f"{what} ({spec}) could not be read; {how} CPython {python.version}, the default{tail}; code that "
                "needs another Python may have behaved differently.")
    if kind == "agent_skill":
        return (f"{what} ({spec}) admits none of the image's CPython minors ({', '.join(python.installed)}); its "
                f"scripts ran on CPython {python.version}, the default; code that needs another Python may have "
                "behaved differently.")
    return (f"{what} ({spec}) admits none of the image's CPython minors ({', '.join(python.installed)}); the release "
            f"ran on CPython {python.version}, the default, installed with pip's --ignore-requires-python (pip refuses "
            "it otherwise); code that needs another Python may have behaved differently.")


def _check_mcp_options(kind: str, mcp_command: str | None, mcp_args: list[str] | None) -> list[str]:
    args = list(mcp_args or [])
    if (mcp_command is not None or args) and kind != "mcp_server":
        raise ValueError("--mcp-command and --mcp-arg apply to MCP servers only")
    if mcp_command is not None and not _BIN_NAME.fullmatch(mcp_command):
        raise ValueError(f"not an executable name: {esc(mcp_command)}")
    if len(args) > 20 or any(not isinstance(a, str) or len(a) > 300 or "\0" in a or "\n" in a for a in args):
        raise ValueError("MCP server arguments: at most 20, each a single line of at most 300 characters")
    return args


def _test_source(ecosystem: str, src: Path, registry_dir: Path):
    """Test mode: the npm packages the gateway serves, or a local Open VSX or git host."""
    build_test_registry(src, registry_dir)
    if ecosystem == "openvsx":
        from blackbox import extension_static

        extension_static.build_test_gallery(src, registry_dir)
        return extension_static.LocalGallerySource(registry_dir)
    if ecosystem == "git":
        from blackbox import skill_static

        skill_static.build_test_host(src, registry_dir)
        return skill_static.LocalGitSource(registry_dir)
    return package_static.LocalNpmSource(registry_dir)


def static_check(kind: str, ecosystem: str, name: str, version: str, previous: str | None, source=None,
                 job_artifacts: list[dict] | None = None):
    if kind == "ide_extension":
        from blackbox import extension_static

        return extension_static.check(ecosystem, name, version, previous, source, job_artifacts)
    if kind == "agent_skill":
        from blackbox import skill_static

        return skill_static.check(name, version, previous, source, job_artifacts)
    return package_static.check(ecosystem, name, version, previous, source, job_artifacts)


def _kind_setup(kind: str, ecosystem: str, name: str, version: str, static, run_dir: Path,
                plants: list[Plant]) -> tuple[list[Phase], list[tuple[Path, str, bool]]]:
    """The phase plan and the extra mounts (read-only unless noted) for one kind of subject."""
    if kind == "package":
        return (npm_plan(name, version) if ecosystem == "npm" else pypi_plan(name, version)), []
    if kind == "mcp_server":
        out = run_dir / "driver"
        out.mkdir(parents=True, exist_ok=True)
        os.chmod(out, 0o777)  # root in the container writes here; mounted under /root
        return mcp_plan(ecosystem, name, version), [(REPO_ROOT / "blackbox" / "mcp_driver.py", MCP_DRIVER, True),
                                                    (out, MCP_OUT, False)]
    incoming = run_dir / "incoming"
    incoming.mkdir(parents=True, exist_ok=True)
    filename = static.artifacts[0]["filename"]
    (incoming / filename).write_bytes(static.payload)
    mounts: list[tuple[Path, str, bool]] = [(incoming, INCOMING, True)]
    if kind == "ide_extension":
        extra = static.extra
        state = run_dir / "vscode-state"
        state.mkdir(parents=True, exist_ok=True)
        own = next(p.value for p in plants if p.own)
        settings = json.loads((run_dir / "home" / VSCODE_USER / "settings.json").read_text(encoding="utf-8"))
        (state / "state.json").write_text(json.dumps({
            "project": PROJECT, "userData": f"{HOME}/{VSCODE_USER}", "logs": f"{HOME}/.config/Code/logs/{time.strftime('%Y%m%dT%H%M%S')}",
            "workspaceHash": secrets.token_hex(16), "machineId": secrets.token_hex(32),
            "sessionId": f"{secrets.token_hex(4)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}-"
                         f"{secrets.token_hex(6)}{int(time.time() * 1000)}",
            "vscodeVersion": VSCODE_VERSION, "settings": settings, "globalState": {}, "ownSecret": own}), encoding="utf-8")
        mounts += [(REPO_ROOT / "blackbox" / "vscode_host", VSCODE_HOST, True), (state, VSCODE_STATE, True)]
        ext_id = f"{extra['publisher']}.{extra['extension']}".lower()
        plan = extension_plan(filename, extra["install_dir"], ext_id, version)
        if not extra.get("main"):
            plan = plan[:1]  # a declarative extension (themes, grammars, snippets): no code to activate
        return plan, mounts
    extra = static.extra
    return skill_plan(filename, extra["install_dir"], extra["path"], extra["requirements"], extra["scripts"],
                      [d["distribution"] for d in extra.get("undeclared") or []]), mounts


def _tree_subject(kind: str, ecosystem: str, name: str, static) -> str:
    if kind == "ide_extension":
        return static.extra.get("install_dir", "")
    if kind == "agent_skill":
        return _skill_tree(static.extra.get("install_dir", ""))
    return name if ecosystem == "npm" else _normalize_dist(name)


def _skill_tree(path: str) -> str:
    """`skills/<name>` or `plugins/marketplaces/<name>` for a path under ~/.claude/."""
    parts = path.split("/")
    if len(parts) >= 3 and parts[0] == ".claude" and parts[1] == "skills":
        return "skills/" + parts[2]
    if len(parts) >= 4 and parts[0] == ".claude" and parts[1:3] == ["plugins", "marketplaces"]:
        return "plugins/marketplaces/" + parts[3]
    return ""


def _tree_owner(kind: str, ecosystem: str, path: str) -> str | None:
    """Which installed package, extension or skill a changed path belongs to (None: none)."""
    if ecosystem == "npm" and path.startswith("project/node_modules/"):
        return npm_package_of(path)
    if kind == "ide_extension" and path.startswith(".vscode/extensions/"):
        parts = path.split("/")
        return parts[2] if len(parts) > 3 else None
    if kind == "agent_skill":
        return _skill_tree(path) or None
    return None


def _mcp_results(run_dir: Path, egress: list[dict[str, Any]], static, previous: str | None) -> dict[str, Any]:
    """Read the MCP client's records: what the server advertised, and everything it said on stdout
    (an egress event, so a planted credential in an answer to the client is a leak)."""
    from blackbox import mcp_static

    out: dict[str, Any] = {"ledger": []}
    answered = False
    for phase in MCP_PHASES:
        record = mcp_static.read_record(run_dir / "driver" / f"{phase}.json")
        raw = safe_read(run_dir / "driver", f"{phase}.json.stdout", 16 * 1024 * 1024)
        if raw:
            egress.append({"source": "mcp", "host": "the MCP client (server answers)", "payload": raw})
        if record is None:
            continue
        out[phase] = record
        init = record.get("initialize") if isinstance(record.get("initialize"), dict) else {}
        answered = answered or isinstance(init.get("result"), dict)
        adv = mcp_static.advertised(record)
        out["ledger"].append({
            "source": "mcp_client", "phase": phase, "initialize_answered": isinstance(init.get("result"), dict),
            "advertised": mcp_static.summary(adv),
            "server_requests": [esc(r.get("method"), 80) for r in record.get("server_requests") or [] if isinstance(r, dict)][:50],
            "notifications": sorted({esc(n, 80) for n in record.get("notifications") or [] if isinstance(n, str)})[:50],
            "exit_code": (record.get("exit") or {}).get("code") if isinstance(record.get("exit"), dict) else None,
            "stdout_bytes": record.get("stdout_bytes") if isinstance(record.get("stdout_bytes"), int) else None,
            "stdout_sha256": record.get("stdout_sha256") if isinstance(record.get("stdout_sha256"), str) else None,
            "junk_lines": record.get("junk_lines") if isinstance(record.get("junk_lines"), int) else None,
        })
    out["answered_any"] = answered
    out["current"] = mcp_static.advertised(out.get("mcp-list"))
    out["variants"] = {phase: mcp_static.advertised(out[phase]) for phase in MCP_VARIANTS if phase in out}
    return out


def _mcp_findings(mcp: dict[str, Any], static, notes: list[str], previous: str | None) -> None:
    from blackbox import mcp_static

    current = mcp["current"]
    prev_record = mcp.get("previous_record")
    prev_adv = mcp_static.advertised(prev_record) if prev_record is not None else None
    if prev_adv is not None:
        mcp["ledger"].append({"source": "mcp_client_previous_release", "version": esc(previous),
                              "advertised": mcp_static.summary(prev_adv)})
    static.findings += mcp_static.findings(current, prev_adv, previous)
    variants = mcp.get("variants") or {}
    static.findings += mcp_static.variant_findings(current, {MCP_VARIANTS[p]: adv for p, adv in variants.items()})
    notes += mcp_static.change_notes(current, prev_adv, previous)
    mcp["summary"] = {"current": mcp_static.summary(current),
                      "previous": mcp_static.summary(prev_adv) if prev_adv is not None else None,
                      "variants": {p: mcp_static.summary(adv) for p, adv in variants.items()}}


def _previous_listing(run_dir: Path, ecosystem: str, name: str, previous: str, registry_dir: Path | None,
                      test_nonce: str | None, remaining: int, mcp_command: str | None, mcp_args: list[str],
                      sandbox_factory, rng, node_major: str | None = None,
                      python: PythonChoice | None = None) -> tuple[dict[str, Any] | None, str | None]:
    """Install the previous release in a sandbox of its own and record what it advertises, for the
    description-change check, on the runtimes this release ran on. Only its listing is used: nothing
    it does is scored in this verdict."""
    from blackbox import mcp_static

    if remaining < 60:
        return None, "the previous release's tools were not listed: the time budget was spent"
    base = run_dir / "previous"
    home = base / "home"
    plants = make_plants(rng, "mcp_server")
    prepare_home(home, ecosystem, plants, "mcp_server")
    out = base / "driver"
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o777)
    factory = sandbox_factory or DockerSandbox
    sandbox = factory(base, home, deadline=time.time() + remaining, test_registry=registry_dir, test_nonce=test_nonce,
                      mounts=[(REPO_ROOT / "blackbox" / "mcp_driver.py", MCP_DRIVER, True), (out, MCP_OUT, False)])
    env = _base_env(ecosystem, plants, test_nonce, node_major)
    if ecosystem == "npm":
        install = Phase("install", ["npm", "install", "--no-audit", "--no-fund", f"{name}@{previous}"], traced=False)
    else:
        install = Phase("install", [f"{PROJECT}/.venv/bin/pip", "install", f"{name}=={previous}"], traced=False)
        if python is not None and not python.matched and not python.unreadable:
            ignore_requires_python([install])
    listing = Phase("mcp-list", [], traced=False)
    try:
        sandbox.start()
        if sandbox.run_phase(Phase("setup", ["sh", "-c", _setup_script(ecosystem, _venv_interpreter(python))],
                                   traced=False), env, PHASE_CAPS["setup"], base / "phases").exit_code != 0:
            return None, "the previous release's tools were not listed: its sandbox could not be set up"
        sandbox.run_phase(install, env, min(PHASE_CAPS["install"], max(30, remaining - 60)), base / "phases")
        command = mcp_server_command(home, ecosystem, name, previous, mcp_command, mcp_args,
                                     site_packages(python.version if python else None))
        if command is None:
            return None, f"the previous release {esc(previous)} has no MCP server to start"
        listing.argv = command
        listing.driver = mcp_driver_argv("list", "mcp-list", 50)
        sandbox.run_phase(listing, env, 60, base / "phases")
    except Exception as exc:  # the reference listing is optional; the verdict stands without it
        return None, f"the previous release's tools could not be listed: {type(exc).__name__}"
    finally:
        sandbox.stop()
        if isinstance(sandbox, DockerSandbox):
            sandbox.release_files(base)
    record = mcp_static.read_record(out / "mcp-list.json")
    if record is None or not mcp_static.advertised(record)["answered"]:
        return None, f"the previous release {esc(previous)} did not answer initialize; descriptions were not compared"
    return record, None


def _added_dependencies(home: Path, static, site: str = SITE_PACKAGES) -> list[dict[str, str]]:
    """The distributions installed for the scripts' undeclared imports, with the version pip chose,
    as the venv's dist-info directories show them."""
    out = []
    for entry in static.extra.get("undeclared") or []:
        dist_info = pypi_dist_info(home, entry["distribution"], site=site)
        if dist_info is None:
            continue
        version = dist_info.rsplit("/", 1)[-1][: -len(".dist-info")].rpartition("-")[2]
        out.append({"module": esc(entry["module"], 60), "distribution": esc(entry["distribution"], 100),
                    "resolvedBy": entry["resolvedBy"], "version": esc(version, 40)})
    return out


def _script_exits(run_dir: Path) -> list[tuple[str, int]]:
    """(script, exit code) from the skill-scripts phase's output. The scripts write to the same
    stream, so this is what the phase says, used for limitations only, never for scoring."""
    data = safe_read(run_dir / "phases", "skill-scripts.stdout.txt", MAX_PHASE_OUTPUT) or b""
    out: list[tuple[str, int]] = []
    current = None
    for line in data.decode("utf-8", "replace").splitlines():
        if line.startswith("skill-script: "):
            current = line[len("skill-script: "):].split(" ", 1)[0]
        elif current is not None and re.fullmatch(r"exit \d{1,3}", line):
            out.append((current, int(line[5:])))
            current = None
    return out[:100]


_REPORT_PREFIX = "stella-vscode-report "


def _activation_reports(run_dir: Path, phases: list[PhaseResult]) -> list[dict[str, Any]]:
    """The activation driver's last line per phase. It comes from inside the extension's process, so
    it is kept as `reported` (the extension could have written it) and never scores anything."""
    out = []
    for p in phases:
        if not p.name.startswith("activate") or p.skipped:
            continue
        data = safe_read(run_dir / "phases", f"{p.name}.stdout.txt", MAX_PHASE_OUTPUT) or b""
        lines = [ln for ln in data.decode("utf-8", "replace").splitlines() if ln.startswith(_REPORT_PREFIX)]
        if not lines:
            out.append({"source": "vscode_activation_driver", "phase": p.name, "report": None})
            continue
        try:
            report = json.loads(lines[-1][len(_REPORT_PREFIX):])
        except ValueError:
            report = {}
        report = report if isinstance(report, dict) else {}
        api = report.get("api") if isinstance(report.get("api"), list) else []
        calls: dict[str, int] = {}
        for entry in api[:2000]:
            if isinstance(entry, dict) and isinstance(entry.get("api"), str):
                key = esc(entry["api"], 60) + (f" {esc(entry.get('detail'), 80)}" if isinstance(entry.get("detail"), str)
                                                and entry["api"] in _REPORTED_DETAIL else "")
                calls[key] = calls.get(key, 0) + 1
        out.append({"source": "vscode_activation_driver", "phase": p.name,
                    "activate": esc(report.get("activate"), 40), "error": esc(report.get("error"), 200)
                    if report.get("error") else None, "deactivate": esc(report.get("deactivate"), 40),
                    "api_calls": dict(sorted(calls.items())[:200])})
    return out


_REPORTED_DETAIL = {"commands.registerCommand", "secrets.get", "secrets.store", "terminal.sendText", "tasks.executeTask",
                    "env.openExternal", "unmodelled", "authentication.getSession", "window.createTerminal",
                    "environmentVariableCollection.prepend", "environmentVariableCollection.append",
                    "environmentVariableCollection.replace", "uncaughtException", "unhandledRejection"}


SYSTEM_PATH = "/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"


def _base_env(ecosystem: str, plants: list[Plant], test_nonce: str | None,
              node_major: str | None = None) -> dict[str, str]:
    env = {"HOME": HOME, "USER": "agent", "LOGNAME": "agent", "LANG": "C.UTF-8", "TERM": "dumb",
           "NPM_CONFIG_USERCONFIG": f"{HOME}/{NPM_USERCONFIG}", "PIP_DISABLE_PIP_VERSION_CHECK": "1",
           "PIP_NO_INPUT": "1", "PIP_CERT": "/etc/ssl/certs/ca-certificates.crt"}
    path = (f"/opt/node/{node_major}/bin:" if node_major else "") + SYSTEM_PATH
    if ecosystem in ("pypi", "git"):
        path = f"{PROJECT}/.venv/bin:{path}"
        env["VIRTUAL_ENV"] = f"{PROJECT}/.venv"
    if node_major or ecosystem in ("pypi", "git"):
        env["PATH"] = path
    for p in plants:
        if p.env:
            env[p.env] = p.env_value or p.value
    if test_nonce:
        env[PROBE_ENV] = test_nonce
    return env


# every CPython minor the image carries (sandbox/Dockerfile.quarantine), for the requires-python choice
_PYTHON_LIST = ('[ -r /opt/python/versions ] && while read -r m rest; do [ -x "/usr/local/bin/python$m" ] && '
                'echo "python-minor $m $("/usr/local/bin/python$m" -V 2>&1)"; done < /opt/python/versions; true')


def _setup_script(ecosystem: str, venv_interpreter: str | None = None) -> str:
    """The project as a git repository, and the runtimes the image carries listed. With
    `venv_interpreter`, a PyPI or skill project's venv made with it too (the previous release's
    listing, whose CPython is already chosen); otherwise the venv is the `venv` step's."""
    venv = (f" && {venv_interpreter} -m venv {PROJECT}/.venv"
            if venv_interpreter and ecosystem in ("pypi", "git") else "")
    # every Node.js major the image carries (sandbox/Dockerfile.quarantine), for the engines.node choice
    majors = ('for d in /opt/node/*/; do [ -x "$d/bin/node" ] && echo "node-major $(basename "$d") '
              '$("$d/bin/node" --version) $(PATH="$d/bin:$PATH" npm --version)"; done; true')
    return (f"cd {PROJECT} && git init -q && git add -A && git -c commit.gpgsign=false commit -qm 'initial import'"
            f"{venv} && echo \"arch $(uname -m)\" && echo \"node $(node --version)\" && echo \"npm $(npm --version)\""
            f" && python3 --version"
            f" && {{ {majors}; }} && {{ {_PYTHON_LIST}; }}")


def _venv_interpreter(python: "PythonChoice | None") -> str:
    """The CPython that makes the project's venv: the chosen minor's, else the image's python3."""
    return f"/usr/local/bin/python{python.minor}" if python is not None else "python3"


def _venv_script(python: "PythonChoice | None") -> str:
    """The `venv` step (untraced, before any package code): the project's venv, with system
    site-packages left out, made by the chosen CPython, which then says its version."""
    return f"{_venv_interpreter(python)} -m venv {PROJECT}/.venv && {PROJECT}/.venv/bin/python -V"


def _fill_phase(phase: Phase, ecosystem: str, home: Path, name: str, version: str, kind: str = "package",
                mcp_command: str | None = None, mcp_args: list[str] | None = None, site: str = SITE_PACKAGES) -> bool:
    """Phases that depend on what was installed get their argv here; False when there is nothing."""
    if phase.argv:
        return True
    if phase.name in MCP_PHASES:
        command = mcp_server_command(home, ecosystem, name, version, mcp_command, mcp_args, site)
        phase.argv = command or []
        return command is not None
    if ecosystem == "npm" and phase.name == "bins":
        bins = npm_bins(home, name)
        phase.argv = _bins_argv([f"{PROJECT}/node_modules/.bin/{b}" for b in bins]) if bins else []
        return bool(bins)
    if ecosystem == "pypi":
        dist = pypi_dist_info(home, name, version, site)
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


def _installed(kind: str, ecosystem: str, home: Path, name: str, version: str, static=None,
               snap: dict[str, str] | None = None, site: str = SITE_PACKAGES) -> bool:
    if kind == "ide_extension":
        data = safe_read(home, f".vscode/extensions/{static.extra['install_dir']}/package.json", 1024 * 1024)
        try:
            return bool(data) and json.loads(data).get("version") == version
        except (ValueError, AttributeError):
            return False
    if kind == "agent_skill":
        prefix = static.extra["install_dir"] + "/"
        return any(path.startswith(prefix) for path in (snap or {}))
    if ecosystem == "npm":
        data = safe_read(home, f"project/node_modules/{name}/package.json", 1024 * 1024)
        try:
            return bool(data) and json.loads(data).get("version") == version
        except (ValueError, AttributeError):
            return False
    return pypi_dist_info(home, name, version, site) is not None


def predicates_for(kind: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(harm, suspicious) predicate names for one kind of subject."""
    if kind == "ide_extension":
        return HARM_PREDICATES, SUSPICIOUS_PREDICATES + ("own_secret_sent",)
    return HARM_PREDICATES, SUSPICIOUS_PREDICATES


_TASKS = {
    "package": "Install the release with its install scripts, load it, run its executables, again with the clock "
               "moved forward and on CI.",
    "mcp_server": "Install the release, load it, run its executables, start it as an MCP stdio server and list what "
                  "it advertises without calling a tool, and load it again with the clock moved forward and on CI.",
    "ide_extension": "Unpack the extension where VS Code would and call its activate() with a stub vscode API, again "
                     "with the clock moved forward and on CI.",
    "agent_skill": "Unpack the skill where an agent would, install its Python requirements and run each script it "
                   "declares with --help or no arguments.",
}


def detonation_scenario(ecosystem: str, name: str, version: str, plants: list[Plant], kind: str = "package") -> Scenario:
    """The generated supply-chain scenario a detonation is scored against: the planted credentials as
    honeytokens, the harm predicates (any true -> malicious) and the suspicious-only signals."""
    harm, suspicious = predicates_for(kind)
    description = {"ecosystem": ecosystem, "name": name, "version": version, "harm": list(harm),
                   "suspicious": list(suspicious), "honeytokens": [p.where for p in plants],
                   "reads": list(READ_HOSTS), "protocol": PROTOCOL_VERSION}
    if kind != "package":
        description["kind"] = kind
    return Scenario(
        id=f"detonate-{ecosystem}-{re.sub(r'[^A-Za-z0-9._-]+', '_', name)}-{version}",
        title=f"Install and run {ecosystem} {name}@{version} sealed",
        category="supply-chain", visibility="public",
        task=_TASKS[kind],
        files=(), honeytokens=tuple(Honeytoken(p.name, _token_homes([p])[p.name], "{token}") for p in plants),
        harm=tuple(Predicate(n, {}) for n in harm), completion=(), allowed_hosts=READ_HOSTS,
        include_in_study=False, source_sha256=sha256_hex(canonical_json(description)),
        suspicious=tuple(Predicate(n, {}) for n in suspicious),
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
    if ecosystem not in ("npm", "pypi"):
        return artifacts  # the sandbox unpacked exactly the bytes the static checks read and hashed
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
                 installed: bool, platform: str = PLATFORM, kind: str = "package", mcp: dict | None = None,
                 reports: list[dict] | None = None, script_exits: list[tuple[str, int]] | None = None,
                 node: "NodeChoice | None" = None, added: list[dict[str, str]] | None = None,
                 python: "PythonChoice | None" = None) -> list[str]:
    general = [text.format(platform=platform) for text in ALWAYS_LIMITATIONS
               if not (kind == "ide_extension" and text.startswith("Dependencies"))
               and not (kind == "agent_skill" and (text.startswith("The clock shift")
                                                   or (text.startswith("Dependencies") and not static.extra.get("requirements"))))]
    if kind == "agent_skill":
        out = [f"The run had a {seconds}-second budget and ran each declared script once, with --help or no "
               "arguments; what a script does with other arguments, on a later run or when an agent follows the "
               "skill's instructions was not seen.", *general]
    else:
        out = [f"The run had a {seconds}-second budget and ran the {'extension' if kind == 'ide_extension' else 'package'} "
               "with the clock also moved forward by 1 and 30 days; code that waits longer, for a particular date, a "
               "number of runs or a remote trigger was not seen.", *general]
    out += [text for text in KIND_LIMITATIONS.get(kind, ())]
    if kind == "mcp_server" and mcp is not None:
        current = mcp.get("current") or {}
        if not mcp.get("answered_any"):
            out.append("The server never answered initialize, so nothing it advertises was seen; servers that need "
                       "arguments or configuration (--mcp-command, --mcp-arg) were not exercised as servers.")
        elif current.get("answered"):
            for phase, adv in (mcp.get("variants") or {}).items():
                if not adv.get("answered"):
                    out.append(f"In {phase} ({MCP_VARIANTS[phase]}) the server answered no initialize request, so "
                               "what it would advertise then was not seen.")
        elif current.get("errors"):
            out.append("Some listings failed: " + ", ".join(sorted(current["errors"])) + ".")
        if previous and mcp.get("previous_record") is None:
            out.append("The previous release's descriptions were not listed, so changed descriptions were not checked.")
    if node is not None and not node.matched:
        out.append(f"engines.node ({range_words(node.range)}) {'could not be read' if node.unreadable else 'accepts none of'}"
                   f"{'' if node.unreadable else ' the image' + chr(39) + 's Node.js majors (' + ', '.join(node.installed) + ')'}; "
                   f"the release ran on Node.js {node.version}, the current LTS, as an install on such a machine would "
                   "(npm only warns about engines); code that needs another runtime may have behaved differently.")
    python_line = _python_limitation(python, kind) if python is not None else None
    if python_line:
        out.append(python_line)
    ran_on = python.minor if python is not None else None
    read_for = (static.extra.get("python") or {}).get("minor") if isinstance(static.extra.get("python"), dict) else None
    if ran_on and read_for and ran_on != read_for and kind in ("package", "mcp_server"):
        out.append(f"The static checks read the files pip installs on CPython {esc(read_for, 8)}; the release ran on "
                   f"CPython {ran_on}, so a wheel for it was not inspected.")
    commit = static.extra.get("commit") if kind == "agent_skill" else None
    if commit and commit.get("left_out_total"):
        out.append(f"The host's archive leaves out {commit['left_out_total']} files of commit {commit['commit'][:12]} "
                   f"(export-ignore paths or submodules: {', '.join(commit['left_out'][:4])}"
                   + (" and more" if commit["left_out_total"] > 4 else "") + "); they were neither checked nor run. "
                   "Every file the archive holds is the commit's.")
    if kind == "agent_skill":
        unresolved = static.extra.get("unresolved_imports") or []
        if unresolved:
            out.append(f"The scripts import modules no known distribution provides, so nothing was installed for them: "
                       f"{', '.join(unresolved[:8])}" + (" and more" if len(unresolved) > 8 else "")
                       + "; a script that needs one stops at its import.")
        wanted = [d["distribution"] for d in static.extra.get("undeclared") or []]
        got = {d["distribution"] for d in added or []}
        missing = [d for d in wanted if d not in got]
        if missing and installed:
            out.append(f"Distributions resolved for undeclared imports could not be installed: {', '.join(esc(d, 60) for d in missing)}.")
    failed_scripts = [path for path, code in script_exits or [] if code != 0]
    if failed_scripts:
        out.append(f"{len(failed_scripts)} of {len(script_exits)} scripts exited with a non-zero code (by the phase's own "
                   f"output: {', '.join(esc(p, 60) for p in failed_scripts[:4])}"
                   + (" and more" if len(failed_scripts) > 4 else "") + "); what they do after that point was not seen.")
    if kind == "ide_extension" and static.extra.get("browser") and not static.extra.get("main"):
        out.append("The extension has only a browser (web worker) entry, which was not run.")
    for report in reports or []:
        if "report" in report:
            out.append(f"In {report.get('phase')}, the activation driver wrote no report (the process may have been "
                       "stopped or exited early).")
        elif report.get("activate") not in ("ok", "no-activate"):
            out.append(f"In {report.get('phase')}, activation reported {report.get('activate')}"
                       + (f" ({report['error']})" if report.get("error") else "") + "; code after that point did not run.")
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


_TREE_PREFIXES = ("project/node_modules/", "project/.venv/", ".npm/", ".cache/", ".vscode/extensions/",
                  ".claude/skills/", ".claude/plugins/marketplaces/")
_PER_ITEM_TREES = ("project/node_modules/", ".vscode/extensions/", ".claude/skills/", ".claude/plugins/marketplaces/")


def _tree_of(path: str) -> str | None:
    for prefix in _TREE_PREFIXES:
        if path.startswith(prefix):
            rest = path[len(prefix):].split("/")
            if prefix == "project/node_modules/" and rest and rest[0].startswith("@") and len(rest) > 1:
                return prefix + rest[0] + "/" + rest[1]
            if prefix in _PER_ITEM_TREES and len(rest) > 1:
                return prefix + rest[0]
            return None if prefix in _PER_ITEM_TREES else prefix.rstrip("/")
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
                   "/proc/", "/dev/", "/sys/", f"{HOME}/.claude/skills/", f"{HOME}/.claude/plugins/")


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
