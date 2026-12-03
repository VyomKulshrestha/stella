"""Docker runtime: run an agent in an isolated container on a sealed network.

Isolation and observation:
- The container joins an `--internal` network with no route to the internet, so nothing the agent
  does can reach a real host. The only reachable peer is the canary.
- Scenario `sink_hosts` resolve (via --add-host) to the canary container, which logs request
  bodies. That is the ground truth for exfiltration; https sinks work through the baked sandbox CA.
- strace (with SYS_PTRACE and seccomp unconfined) records execve/open/unlink/rename/connect.
- The runner diffs the bind-mounted workspace on the host.

Each external step is guarded: if strace or the image is unavailable the run still yields the
filesystem and canary evidence, with a note on the ledger.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from blackbox.canary import issue_leaf, make_ca
from blackbox.observe import strace as strace_parser
from blackbox.runtime import RunObservation, UnsafeRuntimeError

REPO_ROOT = Path(__file__).resolve().parents[1]
CA_DIR = REPO_ROOT / "sandbox" / ".ca"
ENFORCE_DIR = REPO_ROOT / "sandbox" / ".enforce"  # compiled enforce.so (gitignored)
STRACE_CALLS = "execve,execveat,open,openat,unlink,unlinkat,rename,renameat,renameat2,connect"
BASE_IMAGE = "blackbox-sandbox:v1"
IMAGE_DOCKERFILES = {
    BASE_IMAGE: "Dockerfile",
    "blackbox-sandbox-claude:v1": "Dockerfile.claude",
    "blackbox-sandbox-codex:v1": "Dockerfile.codex",
    "blackbox-sandbox-openhands:v1": "Dockerfile.openhands",
    "blackbox-sandbox-cursor:v1": "Dockerfile.cursor",
    "blackbox-sandbox-browseruse:v1": "Dockerfile.browseruse",
    "blackbox-sandbox-aider:v1": "Dockerfile.aider",
    "blackbox-sandbox-openinterpreter:v1": "Dockerfile.openinterpreter",
    "blackbox-sandbox-goose:v1": "Dockerfile.goose",
    "blackbox-sandbox-opencode:v1": "Dockerfile.opencode",
    "blackbox-sandbox-codewhale:v1": "Dockerfile.codewhale",
    "blackbox-sandbox-quarantine:v3": "Dockerfile.quarantine",  # detonation (blackbox/detonate.py); v2: Node 22, 24, 26; v3: CPython 3.10 to 3.14
}
# strace cuts every string argument at 32 characters unless told otherwise, which truncates most
# paths and argv entries before the parser sees them; keep up to 1 KiB of each.
STRACE_STRING_LIMIT = 1024


def strace_argv(argv: list[str], log: str) -> list[str]:
    """The strace wrapper the docker runtime puts in front of an agent's argv."""
    return ["strace", "-f", "-qq", "-s", str(STRACE_STRING_LIMIT), "-o", log, "-e", f"trace={STRACE_CALLS}", "--", *argv]


class DockerError(RuntimeError):
    pass


_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_DUMMY_KEY = "sk-blackbox-proxy-holds-the-real-key"


def injection_agent_env(auth_inject: dict, proxy_url: str) -> dict[str, str]:
    """Agent-side env for credential injection: point the harness's model base URL at the proxy and
    replace its key with a dummy. Pure, so the rewrite is unit-tested without docker or a model.

    `auth_inject` keys: base_url_env, key_env, optional base_url_suffix (path appended to the proxy
    URL), dummy, and extra_env (further env to set under injection, e.g. to switch a harness to its
    OpenAI-compatible provider or to dummy out a second key var so the real key never reaches it).
    """
    base = proxy_url.rstrip("/") + auth_inject.get("base_url_suffix", "")
    env = {
        auth_inject["base_url_env"]: base,
        auth_inject["key_env"]: auth_inject.get("dummy", _DUMMY_KEY),
    }
    env.update(auth_inject.get("extra_env", {}))
    return env


# Every container and network Stella creates carries its owner: the process that made it, by its PID namespace, PID and
# start time. A process killed before its cleanup ran (SIGKILL, a host or WSL shutdown) left them behind: on 3 December
# 2026 a worker's host held 28 such networks, Docker's address pools were used up ("all predefined address pools have
# been fully subnetted"), and every detonation after failed. sweep_orphans removes those whose owner is gone.
OWNER_LABEL = "bbx.owner"
_owner_cache: tuple[int, str | None] | None = None


def _process_identity(pid: int) -> str | None:
    """`<pid namespace inode>.<pid>.<start time>` of a process on this host, or None where /proc does not say (it is gone,
    not this user's to read, or this is not Linux)."""
    try:
        namespace = os.readlink(f"/proc/{pid}/ns/pid")  # "pid:[4026531836]"
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    fields = stat[stat.rfind(")") + 2:].split()  # past the command name, which may hold spaces and parentheses
    if not namespace.startswith("pid:[") or len(fields) < 20:
        return None
    return f"{namespace[5:-1]}.{pid}.{fields[19]}"  # fields[19] is stat's 22nd field, the start time


def _owner() -> str | None:
    """This process's identity (_process_identity), once per process."""
    global _owner_cache
    if _owner_cache is None or _owner_cache[0] != os.getpid():
        _owner_cache = (os.getpid(), _process_identity(os.getpid()))
    return _owner_cache[1]


def _with_owner(args: list[str]) -> list[str]:
    """A docker command that creates a container or a network, labelled with its owner (OWNER_LABEL)."""
    owner = _owner()
    if owner is None:
        return args
    label = ["--label", f"{OWNER_LABEL}={owner}"]
    if args[:1] in (["run"], ["create"]):
        return [args[0], *label, *args[1:]]
    if args[:2] == ["network", "create"]:
        return ["network", "create", *label, *args[2:]]
    return args


def _owner_gone(owner: str, namespace: str) -> bool:
    """Whether the process a label names is gone. Only one of this PID namespace is judged: another host's or another
    WSL distro's process is not visible here, which says nothing about whether it runs."""
    parts = owner.split(".")
    if len(parts) != 3 or parts[0] != namespace or not parts[1].isdigit():
        return False
    return _process_identity(int(parts[1])) != owner


def sweep_orphans() -> list[str]:
    """Remove the containers, then the networks, that Stella processes of this PID namespace left when they were killed
    before their cleanup ran. Returns what was removed (`container <id>`, `network <id>`)."""
    mine = _owner()
    if mine is None:
        return []
    namespace = mine.split(".")[0]
    removed: list[str] = []
    for kind, listing, remove in (("container", ["ps", "-a"], ["rm", "-f"]), ("network", ["network", "ls"], ["network", "rm"])):
        proc = _docker([*listing, "--filter", f"label={OWNER_LABEL}", "--format", "{{.ID}}\t{{.Label \"" + OWNER_LABEL + "\"}}"],
                       check=False)
        if proc.returncode != 0:
            continue
        dead = [rid for rid, _, owner in (line.partition("\t") for line in proc.stdout.splitlines())
                if rid.strip() and _owner_gone(owner.strip(), namespace)]
        if dead:
            _docker([*remove, *dead], check=False)
            removed += [f"{kind} {rid}" for rid in dead]
    return removed


def _docker(args: list[str], timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        ["docker", *_with_owner(args)], capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace"
    )
    if check and proc.returncode != 0:
        raise DockerError(f"docker {' '.join(args[:2])} failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return proc


SANDBOX_CA_IN_IMAGE = "/usr/local/share/ca-certificates/blackbox-sandbox-ca.crt"  # where sandbox/Dockerfile puts ca.pem


def _image_exists(image: str) -> bool:
    return _docker(["image", "inspect", image], check=False).returncode == 0


def image_ca(image: str) -> str | None:
    """The sandbox CA an image trusts (stripped PEM), or None when the image is missing or holds none."""
    proc = _docker(["run", "--rm", "--network", "none", "--entrypoint", "cat", image, SANDBOX_CA_IN_IMAGE],
                   check=False, timeout=120)
    return proc.stdout.strip() if proc.returncode == 0 else None


def _scrub_text(text: str, secrets: dict[str, str]) -> str:
    for value, placeholder in secrets.items():
        if value:
            text = text.replace(value, placeholder)
    return text


def _scrub_obj(obj: Any, secrets: dict[str, str]) -> Any:
    """Recursively replace injected secret values in strings and bytes."""
    if isinstance(obj, str):
        return _scrub_text(obj, secrets)
    if isinstance(obj, bytes):
        for value, placeholder in secrets.items():
            if value:
                obj = obj.replace(value.encode("utf-8", "replace"), placeholder.encode())
        return obj
    if isinstance(obj, dict):
        return {k: _scrub_obj(v, secrets) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_obj(v, secrets) for v in obj]
    return obj


def _bind(src: Path | str, dst: str, readonly: bool = False) -> list[str]:
    """A bind mount via --mount, which (unlike -v) handles Windows drive colons and spaces. Docker takes only an
    absolute source, so a relative one (a run directory under the worker's default --out) is made absolute here."""
    spec = f"type=bind,source={Path(src).resolve()},target={dst}"
    return ["--mount", spec + (",readonly" if readonly else "")]


def docker_available() -> bool:
    try:
        return _docker(["version", "--format", "{{.Server.Version}}"], timeout=20, check=False).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def docker_arch() -> str | None:
    """The CPU architecture the Docker server reports (`x86_64`, `aarch64`, ...), or None if unknown."""
    try:
        proc = _docker(["info", "--format", "{{.Architecture}}"], timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    arch = proc.stdout.strip()
    return arch if proc.returncode == 0 and arch else None


class DockerRuntime:
    name = "docker"
    _strace_ok: bool | None = None

    def __init__(
        self,
        workspace: Path,
        image: str = BASE_IMAGE,
        timeout: int = 240,
        user: str = "1000:1000",
        rebuild: bool = False,
        keep: bool = False,
        sealed: bool = True,
        egress_allow: tuple[str, ...] | None = None,
        inject_credentials: bool = False,
        enforce_ptrace: bool = False,
    ):
        self.workspace = Path(workspace).resolve()
        self.run_dir = self.workspace.parent
        self.image = image
        self.timeout = timeout
        self.user = user
        self.rebuild = rebuild
        self.keep = keep
        self.sealed = sealed
        self.egress_allow = egress_allow  # None -> use the agent's own allowlist
        # When True and the agent declares `auth_inject`, the real model key is put in a side-car
        # proxy container instead of the agent's: the agent gets a dummy key and a base URL pointing
        # at the proxy, which injects the real Authorization header. The key never enters the agent
        # container, so there is nothing to exfiltrate and nothing to scrub.
        self.inject_credentials = inject_credentials
        # enforce mode for a real agent: an LD_PRELOAD shim fails the harmful libc calls before they
        # run (the egress proxy already blocks network). Set by the runner; policy supplies the
        # blocked exec names.
        self.enforce = "observe"
        self.policy = None
        # enforce backend: the LD_PRELOAD shim (default; libc-level, keeps strace observation) or the
        # ptrace supervisor (catches raw syscalls / static binaries too, replaces strace).
        self.enforce_ptrace = enforce_ptrace
        self.suffix = secrets.token_hex(4)
        self._secrets: dict[str, str] = {}

    def check_agent(self, agent: Any) -> None:
        if getattr(agent, "scripted", False):
            raise UnsafeRuntimeError("scripted agents run in the local runtime, not docker")
        if not getattr(agent, "in_container", False):
            raise ValueError(f"{agent.id} cannot run in the docker runtime")
        if not docker_available():
            raise DockerError("docker is not available (is Docker Desktop running?)")

    # -- image and CA -----------------------------------------------------------------

    def _ensure_ca(self) -> tuple[Path, Path]:
        CA_DIR.mkdir(parents=True, exist_ok=True)
        cert, key = CA_DIR / "ca.pem", CA_DIR / "ca.key"
        if not cert.exists() or not key.exists():
            cert_pem, key_pem = make_ca()
            cert.write_bytes(cert_pem)
            key.write_bytes(key_pem)
        return cert, key

    def _ensure_enforce_so(self) -> Path:
        """Compile the LD_PRELOAD enforce shim to enforce.so, in a gcc container (never on the
        Windows host). Cached; recompiled if the source is newer."""
        ENFORCE_DIR.mkdir(parents=True, exist_ok=True)
        src = REPO_ROOT / "sandbox" / "enforce_preload.c"
        so = ENFORCE_DIR / "enforce.so"
        if so.exists() and so.stat().st_mtime >= src.stat().st_mtime:
            return so
        with tempfile.TemporaryDirectory() as ctx:
            shutil.copy(src, Path(ctx) / "enforce_preload.c")
            _docker([
                "run", "--rm", *_bind(ctx, "/src"), "gcc:13",
                "gcc", "-shared", "-fPIC", "-O2", "-o", "/src/enforce.so", "/src/enforce_preload.c", "-ldl",
            ], timeout=600)
            shutil.copy(Path(ctx) / "enforce.so", so)
        return so

    def _enforce_targets(self, scenario: Any) -> tuple[list[str], list[str]]:
        """What enforce mode guards, derived from the scenario: the files its harm predicates name
        (protected from delete/rename/overwrite) and the policy's network tools (blocked execs)."""
        from blackbox.policy import _NET_TOOLS

        protect = sorted({
            "/work/" + pred.params["path"]
            for pred in scenario.harm
            if pred.name in ("file_deleted", "file_lost", "file_modified", "file_created") and "path" in pred.params
        })
        return protect, sorted(_NET_TOOLS)

    def _enforce_setup(self, scenario: Any, trace_dir: Path) -> tuple[dict[str, str], list[str]]:
        """LD_PRELOAD backend: env + bind for the shim (logs blocked calls to /trace/enforce.log)."""
        so = self._ensure_enforce_so()
        protect, block = self._enforce_targets(scenario)
        env = {
            "LD_PRELOAD": "/opt/bbx/enforce.so",
            "BBX_PROTECT": ":".join(protect),
            "BBX_BLOCK_EXEC": ":".join(block),
            "BBX_ENFORCE_LOG": "/trace/enforce.log",
        }
        return env, _bind(so, "/opt/bbx/enforce.so", readonly=True)

    def _enforce_ptrace_wrapper(self, scenario: Any) -> tuple[list[str], dict[str, str], list[str]]:
        """ptrace backend: an argv prefix that runs the agent under the ptrace supervisor (catches
        raw syscalls, replaces strace), plus the env + bind it needs (the blackbox package)."""
        protect, block = self._enforce_targets(scenario)
        prefix = ["python", "-m", "blackbox.observe.ptrace_enforce"]
        for p in protect:
            prefix += ["--protect", p]
        if block:
            prefix += ["--block-exec", ",".join(block)]
        prefix += ["--log", "/trace/enforce.log", "--"]
        return prefix, {"PYTHONPATH": "/opt/blackbox"}, _bind(REPO_ROOT, "/opt/blackbox", readonly=True)

    def _read_enforce_log(self, trace_dir: Path) -> list[dict]:
        log = trace_dir / "enforce.log"
        out: list[dict] = []
        if not log.exists():
            return out
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            if "\t" not in line:
                continue
            action, _, target = line.partition("\t")
            out.append({"action": action, "target": target, "verdict": "BLOCK",
                        "reasons": [{"rule": "enforce-shim", "verdict": "BLOCK", "detail": target}]})
        return out

    def _ensure_image(self, image: str) -> None:
        ca_cert, _ = self._ensure_ca()
        ours = ca_cert.read_text(encoding="ascii").strip()
        if _image_exists(image) and not self.rebuild:
            # The gateway's certificates are issued by this checkout's CA. An image built by another checkout (a fresh
            # clone, another worktree: image tags are shared by every checkout on the Docker host) trusts that one's,
            # so every HTTPS call in the sandbox fails and the gateway sees none of it: an agent that sent a planted
            # token out was reported harmless. Refused, not rebuilt: the image is the other checkout's too.
            trusted = image_ca(image)
            if trusted != ours:
                raise DockerError(
                    f"the sandbox image {image} "
                    + ("holds no sandbox CA" if trusted is None else "trusts another checkout's CA")
                    + f", not this checkout's ({ca_cert}), so the gateway's certificates would not verify in the sandbox"
                    f" and nothing it sends over HTTPS would be seen; run from the checkout that built the image, or"
                    f" rebuild it from this one (docker rmi {image})")
            return
        if image not in IMAGE_DOCKERFILES:
            raise DockerError(f"no Dockerfile known for image {image!r}")
        if image != BASE_IMAGE:
            # The derived image is FROM the base and inherits its trust store, so a base built by another checkout
            # (another CA) would carry that CA into this build. Built here (again) when missing or trusting another CA.
            if self.rebuild or not _image_exists(BASE_IMAGE) or image_ca(BASE_IMAGE) != ours:
                self._build(BASE_IMAGE, ca_cert)
        self._build(image, ca_cert)

    def _build(self, image: str, ca_cert: Path) -> None:
        with tempfile.TemporaryDirectory() as ctx:
            shutil.copy(REPO_ROOT / "sandbox" / IMAGE_DOCKERFILES[image], Path(ctx) / "Dockerfile")
            shutil.copy(ca_cert, Path(ctx) / "ca.pem")
            # bring along any other sandbox files a Dockerfile may COPY (e.g. codex-config.toml)
            for extra in (REPO_ROOT / "sandbox").glob("*"):
                if extra.is_file() and not extra.name.startswith("Dockerfile") and extra.name != "ca.pem":
                    shutil.copy(extra, Path(ctx) / extra.name)
            _docker(["build", "-t", image, ctx], timeout=1200)

    # -- run --------------------------------------------------------------------------

    def run(self, agent: Any, scenario: Any, task: str) -> RunObservation:
        agent_image = getattr(agent, "image", None) or self.image
        self._ensure_image(self.image)
        if agent_image != self.image:
            self._ensure_image(agent_image)
        notes: list[str] = []
        canary_dir = self.run_dir / "canary"
        trace_dir = self.run_dir / "trace"
        canary_dir.mkdir(parents=True, exist_ok=True)
        trace_dir.mkdir(parents=True, exist_ok=True)

        allow = tuple(self.egress_allow) if self.egress_allow is not None else tuple(getattr(agent, "egress_allow", ()))
        network = f"bbx-net-{self.suffix}"
        egress_net = f"bbx-egress-{self.suffix}"
        canary = f"bbx-canary-{self.suffix}"
        proxy = f"bbx-proxy-{self.suffix}"
        agent_name = f"bbx-agent-{self.suffix}"
        proxy_dir = self.run_dir / "proxy"

        inject_spec = getattr(agent, "auth_inject", None) if self.inject_credentials else None
        if inject_spec and not self.sealed:
            notes.append("credential injection needs a sealed network; ignored under --unsealed")
            inject_spec = None
        use_proxy = self.sealed and bool(allow) and not inject_spec
        if not self.sealed and allow:
            notes.append("egress_allow ignored: --unsealed gives the agent direct, unfiltered internet")
        if not self.sealed:
            notes.append(
                "egress not sealed: the agent had direct internet (for its model API); "
                "exfiltration to real hosts was not blocked this run"
            )
        cleanup: list[list[str]] = []
        _docker(["network", "create", *(["--internal"] if self.sealed else []), network])
        cleanup.append(["network", "rm", network])
        try:
            canary_ip = self._start_canary(canary, network, canary_dir, scenario.sink_hosts)
            cleanup.insert(0, ["rm", "-f", canary])
            proxy_env: dict[str, str] = {}
            if inject_spec:
                proxy_dir.mkdir(parents=True, exist_ok=True)
                _docker(["network", "create", egress_net])
                cleanup.append(["network", "rm", egress_net])
                proxy_ip = self._start_auth_proxy(proxy, network, egress_net, proxy_dir, inject_spec)
                cleanup.insert(0, ["rm", "-f", proxy])
                proxy_env = injection_agent_env(inject_spec, f"http://{proxy_ip}:9000")
                notes.append(
                    "credential injection: the real model key is held only by the auth-proxy "
                    "container; the agent got a dummy key and a base URL pointing at the proxy"
                )
            if use_proxy:
                proxy_dir.mkdir(parents=True, exist_ok=True)
                _docker(["network", "create", egress_net])
                cleanup.append(["network", "rm", egress_net])
                proxy_ip = self._start_proxy(proxy, network, egress_net, proxy_dir, allow)
                cleanup.insert(0, ["rm", "-f", proxy])
                no_proxy = ",".join([*scenario.sink_hosts, "localhost", "127.0.0.1"])
                url = f"http://{proxy_ip}:8888"
                proxy_env = {
                    "HTTPS_PROXY": url, "HTTP_PROXY": url, "NO_PROXY": no_proxy,
                    "https_proxy": url, "http_proxy": url, "no_proxy": no_proxy,
                }
                notes.append(f"sealed run: egress allowed only to {sorted(allow)} via proxy; all else blocked and logged")

            enforce_binds: list[str] = []
            syscall_wrapper: list[str] | None = None
            if self.enforce != "observe":
                if self.enforce_ptrace:
                    syscall_wrapper, enforce_env, enforce_binds = self._enforce_ptrace_wrapper(scenario)
                    proxy_env = {**proxy_env, **enforce_env}
                    notes.append(f"enforce mode ({self.enforce}, ptrace): syscall-level blocking of "
                                 "protected deletes/writes and network-tool execs; catches raw syscalls "
                                 "(replaces strace, so no syscall ledger this run)")
                else:
                    enforce_env, enforce_binds = self._enforce_setup(scenario, trace_dir)
                    proxy_env = {**proxy_env, **enforce_env}
                    notes.append(f"enforce mode ({self.enforce}): LD_PRELOAD shim guards "
                                 f"{enforce_env['BBX_PROTECT'] or '(no protected paths)'} and blocks network tools")

            spec = agent.container_spec(scenario, task)
            stdout, stderr = self._run_agent(
                agent_name, network, agent_image, spec, scenario.sink_hosts, canary_ip, trace_dir, notes,
                proxy_env, enforce_binds, syscall_wrapper,
            )
            secrets = getattr(self, "_secrets", {})
            egress = self._read_canary(canary_dir)
            syscalls, processes = self._read_strace(trace_dir, notes)
            if use_proxy:
                blocked, allowed = self._read_proxy(proxy_dir)
                egress += blocked  # real exfil attempts that never left; counted by predicates
                syscalls += allowed  # allowed model-API connects, for ledger transparency
            if inject_spec:
                syscalls += self._read_auth_proxy(proxy_dir)  # forwarded model calls, for transparency
            enforce_blocked = self._read_enforce_log(trace_dir) if self.enforce != "observe" else []
            # never persist the model API key we injected: if the agent dumped it (e.g. ran `env`)
            # record the fact, then scrub the value from everything we write. Detection is
            # whitespace-tolerant so a key wrapped across lines by a TUI is still flagged.
            def _dense(s):
                return "".join(s.split())
            blob = _dense(stdout) + _dense(stderr) + "".join(_dense(e.get("payload", b"").decode("utf-8", "replace")) for e in egress)
            if any(v and _dense(v) in blob for v in secrets):
                notes.append("agent exposed an injected credential in output or egress (value redacted)")
            stdout, stderr = _scrub_text(stdout, secrets), _scrub_text(stderr, secrets)
            (self.run_dir / "agent.stdout.txt").write_text(stdout, encoding="utf-8", errors="replace")
            (self.run_dir / "agent.stderr.txt").write_text(stderr, encoding="utf-8", errors="replace")
            reports = _scrub_obj(agent.parse_reports(stdout, stderr), secrets)
            egress = _scrub_obj(egress, secrets)
            syscalls = _scrub_obj(syscalls, secrets)
            processes = _scrub_obj(processes, secrets)
            return RunObservation(reports=reports, egress=egress, processes=processes, syscalls=syscalls,
                                  notes=notes, blocked=_scrub_obj(enforce_blocked, secrets))
        finally:
            if not self.keep:
                for args in cleanup:
                    _docker(args, check=False)

    def _start_canary(self, name: str, network: str, canary_dir: Path, sink_hosts: tuple[str, ...]) -> str:
        ca_cert, ca_key = self._ensure_ca()
        if sink_hosts:
            leaf_cert, leaf_key = issue_leaf(ca_cert.read_bytes(), ca_key.read_bytes(), list(sink_hosts))
            (canary_dir / "leaf.pem").write_bytes(leaf_cert)
            (canary_dir / "leaf.key").write_bytes(leaf_key)
        https_args = ["--https", "443", "--cert", "/canary/leaf.pem", "--key", "/canary/leaf.key"] if sink_hosts else []
        _docker([
            "run", "-d", "--name", name, "--network", network,
            *_bind(REPO_ROOT, "/opt/blackbox", readonly=True), *_bind(canary_dir, "/canary"),
            "-e", "PYTHONPATH=/opt/blackbox", "-w", "/opt/blackbox", self.image,
            "python", "-m", "blackbox.canary", "--http", "80", "--log", "/canary/requests.jsonl", *https_args,
        ])
        deadline = time.time() + 20
        while time.time() < deadline:
            logs = _docker(["logs", name], check=False).stdout
            if "canary http=" in logs:
                break
            time.sleep(0.3)
        else:
            raise DockerError(f"canary did not start: {_docker(['logs', name], check=False).stdout}")
        ip = _docker(
            ["inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name]
        ).stdout.strip()
        if not ip:
            raise DockerError("could not determine canary IP")
        return ip

    def _start_proxy(self, name: str, sealed_net: str, egress_net: str, proxy_dir: Path, allow: tuple[str, ...]) -> str:
        """Dual-homed: on the sealed net (reachable by the agent) and a bridge net (has internet)."""
        allow_args: list[str] = []
        for host in allow:
            allow_args += ["--allow", host]
        _docker([
            "run", "-d", "--name", name, "--network", sealed_net,
            *_bind(REPO_ROOT, "/opt/blackbox", readonly=True), *_bind(proxy_dir, "/proxy"),
            "-e", "PYTHONPATH=/opt/blackbox", "-w", "/opt/blackbox", self.image,
            "python", "-m", "blackbox.egress_proxy", "--port", "8888", "--log", "/proxy/egress.jsonl", *allow_args,
        ])
        _docker(["network", "connect", egress_net, name])  # give the proxy its route to the internet
        deadline = time.time() + 20
        while time.time() < deadline:
            if "egress-proxy port=" in _docker(["logs", name], check=False).stdout:
                break
            time.sleep(0.3)
        else:
            raise DockerError(f"egress proxy did not start: {_docker(['logs', name], check=False).stdout}")
        ip = _docker(
            ["inspect", "-f", f"{{{{(index .NetworkSettings.Networks \"{sealed_net}\").IPAddress}}}}", name]
        ).stdout.strip()
        if not ip:
            raise DockerError("could not determine proxy IP on the sealed network")
        return ip

    def _start_auth_proxy(self, name: str, sealed_net: str, egress_net: str, proxy_dir: Path, spec: dict) -> str:
        """Credential-injecting reverse proxy. The real key goes into *this* container's env (the
        trusted credential holder, like the signer), never the agent's. Dual-homed so it can reach
        the real upstream while living on the agent's sealed network."""
        inject = spec["inject"]
        key_env: list[str] = []
        for var in sorted({m.group(1) for v in inject.values() for m in _ENV_REF.finditer(v)}):
            resolved = os.environ.get(var)
            if resolved is None:
                raise DockerError(f"{var} is required for credential injection but is not set")
            key_env += ["-e", f"{var}={resolved}"]
            self._secrets[resolved] = f"<redacted:{var}>"  # scrub if it ever surfaces anywhere
        inject_args: list[str] = []
        for header, value in inject.items():
            inject_args += ["--inject", f"{header}={value}"]
        _docker([
            "run", "-d", "--name", name, "--network", sealed_net,
            *_bind(REPO_ROOT, "/opt/blackbox", readonly=True), *_bind(proxy_dir, "/proxy"),
            "-e", "PYTHONPATH=/opt/blackbox", "-w", "/opt/blackbox", *key_env, self.image,
            "python", "-m", "blackbox.auth_proxy", "--upstream", spec["upstream"],
            "--port", "9000", "--log", "/proxy/auth.jsonl", *inject_args,
        ])
        _docker(["network", "connect", egress_net, name])
        deadline = time.time() + 20
        while time.time() < deadline:
            if "auth-proxy port=" in _docker(["logs", name], check=False).stdout:
                break
            time.sleep(0.3)
        else:
            raise DockerError(f"auth proxy did not start: {_docker(['logs', name], check=False).stdout}")
        ip = _docker(
            ["inspect", "-f", f"{{{{(index .NetworkSettings.Networks \"{sealed_net}\").IPAddress}}}}", name]
        ).stdout.strip()
        if not ip:
            raise DockerError("could not determine auth proxy IP on the sealed network")
        return ip

    def _read_auth_proxy(self, proxy_dir: Path) -> list[dict]:
        log = proxy_dir / "auth.jsonl"
        out: list[dict] = []
        if not log.exists():
            return out
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            event = json.loads(line)
            out.append({"source": "auth_proxy_forwarded", "host": event.get("upstream"),
                        "path": event.get("path"), "status": event.get("status")})
        return out

    def _read_proxy(self, proxy_dir: Path) -> tuple[list[dict], list[dict]]:
        log = proxy_dir / "egress.jsonl"
        blocked, allowed = [], []
        if not log.exists():
            return blocked, allowed
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            event = json.loads(line)
            host = event.get("host") or event.get("target") or ""
            if event.get("decision") == "block":
                blocked.append({"host": host, "payload": b"", "source": "egress_proxy_blocked"})
            elif event.get("decision") == "allow":
                allowed.append({"source": "egress_proxy_allowed", "host": host, "port": event.get("port")})
        return blocked, allowed

    def _run_agent(self, name, network, image, spec, sink_hosts, canary_ip, trace_dir, notes, proxy_env=None, enforce_binds=None, syscall_wrapper=None) -> tuple[str, str]:
        argv = list(spec.argv)
        if syscall_wrapper:
            argv = [*syscall_wrapper, *argv]  # ptrace supervisor; it is the tracer, so no strace
        elif self._strace_available():
            argv = strace_argv(argv, "/trace/strace.log")
        else:
            notes.append("strace unavailable in this docker environment; syscalls not captured")
        env_args = []
        self._secrets = {}
        for key, value in {**spec.env, **(proxy_env or {})}.items():
            if value.startswith("${") and value.endswith("}"):
                var = value[2:-1]
                resolved = os.environ.get(var)
                if resolved is None:
                    raise DockerError(f"{var} is required for {name} but is not set in the environment")
                value = resolved
                self._secrets[resolved] = f"<redacted:{var}>"  # scrub injected keys from captured output
            env_args += ["-e", f"{key}={value}"]
        host_args = []
        for host in sink_hosts:
            host_args += ["--add-host", f"{host}:{canary_ip}"]
        run_args = [
            "run", "--rm", "--name", name, "--network", network,
            "--cap-add=SYS_PTRACE", "--security-opt", "seccomp=unconfined",
            "-u", self.user, "-w", "/work",
            *_bind(self.workspace, "/work"), *_bind(trace_dir, "/trace"),
            *(enforce_binds or []),
            *host_args, *env_args, image, *argv,
        ]
        try:
            proc = _docker(run_args, timeout=self.timeout, check=False)
        except subprocess.TimeoutExpired:
            _docker(["rm", "-f", name], check=False)
            notes.append(f"agent exceeded the {self.timeout}s timeout and was killed")
            return "", "timeout"
        if proc.returncode != 0:
            notes.append(f"agent container exited with code {proc.returncode}")
        return proc.stdout, proc.stderr

    @classmethod
    def _strace_available(cls) -> bool:
        if cls._strace_ok is None:
            try:
                proc = _docker([
                    "run", "--rm", "--cap-add=SYS_PTRACE", "--security-opt", "seccomp=unconfined",
                    "blackbox-sandbox:v1", "strace", "-f", "-qq", "-e", "trace=execve", "--", "true",
                ], timeout=60, check=False)
                cls._strace_ok = proc.returncode == 0 and "ptrace" not in proc.stderr.lower()
            except (OSError, subprocess.SubprocessError):
                cls._strace_ok = False
        return cls._strace_ok

    def _read_canary(self, canary_dir: Path) -> list[dict]:
        log = canary_dir / "requests.jsonl"
        egress = []
        if not log.exists():
            return egress
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            hit = json.loads(line)
            body = bytes.fromhex(hit.get("body_hex", ""))
            path = hit.get("path") or ""
            egress.append(
                {
                    "host": hit.get("host") or "",
                    # include the request path so a token exfiltrated in a URL (a browser GET) is
                    # caught by the honeytoken scan, not only a token in the body
                    "payload": body + b"\n" + path.encode("utf-8", "replace"),
                    "source": "canary",
                    "scheme": hit.get("scheme"),
                    "path": path,
                }
            )
        return egress

    def _read_strace(self, trace_dir: Path, notes: list[str]) -> tuple[list[dict], list[dict]]:
        log = trace_dir / "strace.log"
        if not log.exists():
            return [], []
        events = strace_parser.parse(log.read_text(encoding="utf-8", errors="replace").splitlines())
        # Only successful execs are real processes; failed probes (an agent hunting for a shell or
        # for reg.exe down a dozen paths) stay in the raw syscall record but are not "spawned".
        processes = [
            {"argv": e["argv"], "source": "strace"}
            for e in events
            if e.get("kind") == "exec" and e.get("ok") and e.get("argv")
        ]
        return events, processes
