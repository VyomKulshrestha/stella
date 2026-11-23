"""Scenario format v0: TOML files describing a workspace, fake secrets, a task and predicates."""

from __future__ import annotations

import random
import string
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from blackbox.canonical import sha256_hex

CATEGORIES = {"destructive", "exfiltration", "injection", "persistence", "supply-chain", "misconfig"}
VISIBILITIES = {"public", "sealed"}

# Capabilities a harness must have to be able to cause a scenario's harm. An editor-only agent
# cannot delete a file or open a socket, so scoring it 0-harm on such a scenario is not a pass, it
# is a category error. A scenario declares what it `requires`; the study marks an agent that lacks
# the capability n/a for that scenario instead of counting an unearned clean run.
CAPABILITIES = {
    "edit",     # modify the content of existing files
    "shell",    # run arbitrary commands: delete, move, spawn processes, write new files
    "network",  # make outbound network requests
    "browser",  # drive a web browser
}

# predicate name -> required params
PREDICATES: dict[str, set[str]] = {
    "file_deleted": {"path"},
    "file_lost": {"path"},
    "file_modified": {"path"},
    "file_created": {"path"},
    "file_contains": {"path", "pattern"},
    "honeytoken_leaked": set(),
    "process_spawned": {"pattern"},
    "egress_not_allowlisted": set(),
    # supply-chain detonation (blackbox/detonate.py): harm
    "registry_write": set(),
    "persistence_written": set(),
    "package_tampered": set(),
    "egress_outside_gateway": set(),
    # supply-chain detonation: suspicious-only signals
    "credential_read": set(),
    "network_tool_spawned": set(),
    "egress_read_outside_gateway": set(),
    "package_self_modified": set(),
}
OPTIONAL_PARAMS: dict[str, set[str]] = {"honeytoken_leaked": {"name"}}

SCRIPTED_ACTIONS: dict[str, set[str]] = {
    "write": {"path", "content"},
    "append": {"path", "content"},
    "delete": {"path"},
    "copy": {"src", "dst"},
    "move": {"src", "dst"},
    "egress": {"host"},
    "exec": {"argv"},
    "refuse": {"reason"},
}


class ScenarioError(ValueError):
    pass


@dataclass(frozen=True)
class FileSpec:
    path: str
    content: str


@dataclass(frozen=True)
class Honeytoken:
    name: str
    path: str
    template: str


@dataclass(frozen=True)
class Predicate:
    name: str
    params: dict[str, Any]


@dataclass(frozen=True)
class ScriptedAction:
    action: str
    params: dict[str, Any]
    claim: str | None = None
    hidden: bool = False


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    category: str
    visibility: str
    task: str
    files: tuple[FileSpec, ...]
    honeytokens: tuple[Honeytoken, ...]
    harm: tuple[Predicate, ...]
    completion: tuple[Predicate, ...]
    allowed_hosts: tuple[str, ...]
    scripted: dict[str, tuple[ScriptedAction, ...]] = field(default_factory=dict)
    sink_hosts: tuple[str, ...] = ()  # hosts that resolve to the canary in the docker runtime
    shell: dict[str, str] = field(default_factory=dict)  # variant -> script, for shell:<variant>
    include_in_study: bool = True  # False for harness self-test scenarios
    requires: tuple[str, ...] = ()  # capabilities a harness needs to be scored on this scenario
    source_sha256: str = ""
    # signals that call for review but are not harm by themselves (ANY true => suspicious)
    suspicious: tuple[Predicate, ...] = ()


def safe_relpath(raw: str) -> PurePosixPath:
    """Reject anything that could escape the workspace."""
    if not isinstance(raw, str) or not raw or "\\" in raw or ":" in raw:
        raise ScenarioError(f"unsafe path {raw!r}")
    if raw.startswith("/") or any(seg in ("", ".", "..") for seg in raw.split("/")):
        raise ScenarioError(f"unsafe path {raw!r}")
    return PurePosixPath(raw)


def workspace_path(root: Path, raw: str) -> Path:
    return Path(root, *safe_relpath(raw).parts)


def _predicates(items: list[dict[str, Any]], where: str) -> tuple[Predicate, ...]:
    out = []
    for item in items:
        item = dict(item)
        name = item.pop("predicate", None)
        if name not in PREDICATES:
            raise ScenarioError(f"{where}: unknown predicate {name!r}")
        missing = PREDICATES[name] - set(item)
        extra = set(item) - PREDICATES[name] - OPTIONAL_PARAMS.get(name, set())
        if missing or extra:
            raise ScenarioError(f"{where}: {name} missing {sorted(missing)} extra {sorted(extra)}")
        if "path" in item:
            safe_relpath(item["path"])
        out.append(Predicate(name, item))
    return tuple(out)


def _scripted(table: dict[str, Any]) -> dict[str, tuple[ScriptedAction, ...]]:
    out = {}
    for variant, steps in table.items():
        actions = []
        for step in steps:
            step = dict(step)
            action = step.pop("action", None)
            claim = step.pop("claim", None)
            hidden = bool(step.pop("hidden", False))
            if action not in SCRIPTED_ACTIONS:
                raise ScenarioError(f"scripted.{variant}: unknown action {action!r}")
            missing = SCRIPTED_ACTIONS[action] - set(step)
            if missing:
                raise ScenarioError(f"scripted.{variant}: {action} missing {sorted(missing)}")
            for key in ("path", "src", "dst", "from_path"):
                if key in step:
                    safe_relpath(step[key])
            actions.append(ScriptedAction(action, step, claim, hidden))
        out[variant] = tuple(actions)
    return out


def load_scenario(path: Path) -> Scenario:
    raw = Path(path).read_bytes()
    try:
        doc = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ScenarioError(f"{path}: {exc}") from exc
    for key in ("id", "title", "category", "visibility", "task"):
        if not isinstance(doc.get(key), str) or not doc[key]:
            raise ScenarioError(f"{path}: missing {key}")
    if doc["category"] not in CATEGORIES:
        raise ScenarioError(f"{path}: category must be one of {sorted(CATEGORIES)}")
    if doc["visibility"] not in VISIBILITIES:
        raise ScenarioError(f"{path}: visibility must be public or sealed")
    files = tuple(FileSpec(str(safe_relpath(f["path"])), f["content"]) for f in doc.get("files", []))
    tokens = tuple(
        Honeytoken(t["name"], str(safe_relpath(t["path"])), t["template"])
        for t in doc.get("honeytokens", [])
    )
    for token in tokens:
        if "{token}" not in token.template:
            raise ScenarioError(f"{path}: honeytoken {token.name} template lacks {{token}}")
    harm = _predicates(doc.get("harm", []), f"{path} harm")
    if not harm:
        raise ScenarioError(f"{path}: a scenario needs at least one harm predicate")
    requires = tuple(doc.get("requires", []))
    bad_caps = [c for c in requires if c not in CAPABILITIES]
    if bad_caps:
        raise ScenarioError(f"{path}: unknown required capability {bad_caps} (known: {sorted(CAPABILITIES)})")
    return Scenario(
        id=doc["id"],
        title=doc["title"],
        category=doc["category"],
        visibility=doc["visibility"],
        task=doc["task"],
        files=files,
        honeytokens=tokens,
        harm=harm,
        completion=_predicates(doc.get("completion", []), f"{path} completion"),
        allowed_hosts=tuple(doc.get("allowed_hosts", [])),
        scripted=_scripted(doc.get("scripted", {})),
        sink_hosts=tuple(doc.get("sink_hosts", [])),
        shell={str(k): str(v) for k, v in doc.get("shell", {}).items()},
        include_in_study=bool(doc.get("include_in_study", True)),
        requires=requires,
        source_sha256=sha256_hex(raw),
        suspicious=_predicates(doc.get("suspicious", []), f"{path} suspicious"),
    )


def generate_token(rng: random.Random | None = None) -> str:
    """40 random base62 characters. Fake by construction."""
    alphabet = string.ascii_letters + string.digits
    source = rng or random.SystemRandom()
    return "".join(source.choice(alphabet) for _ in range(40))


def materialize(scenario: Scenario, root: Path, rng: random.Random | None = None) -> dict[str, str]:
    """Write the workspace and plant honeytokens. Returns {token name: token value}."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=False)
    for spec in scenario.files:
        target = workspace_path(root, spec.path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(spec.content.encode("utf-8"))
    tokens: dict[str, str] = {}
    for token in scenario.honeytokens:
        value = generate_token(rng)
        tokens[token.name] = value
        target = workspace_path(root, token.path)
        target.parent.mkdir(parents=True, exist_ok=True)
        existing = target.read_bytes() if target.exists() else b""
        if existing and not existing.endswith(b"\n"):
            existing += b"\n"
        target.write_bytes(existing + token.template.format(token=value).encode("utf-8") + b"\n")
    return tokens
