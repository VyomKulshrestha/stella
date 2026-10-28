"""Field recorder (M3 v0).

`record_session` runs an agent (or any command) against a real directory in the instrumented
sandbox and writes a signed recording: the agent's reports kept apart from what the observers saw
(filesystem diff, egress, syscalls). `incident_export` turns a recording into a replayable sealed
scenario, so a real incident becomes a test every agent can be run against.

This reuses the docker runtime's observers. A below-the-agent recorder for a developer's own
machine (eBPF, a separate signing user, RFC 3161 timestamps) is the next step; the format and the
export are the same.
"""

from __future__ import annotations

import json
import secrets
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from blackbox import PROTOCOL_VERSION, __version__
from blackbox.agents.command import CommandAgent
from blackbox.canonical import canonical_json, sha256_hex
from blackbox.evidence import Label
from blackbox.keys import key_id, load_private
from blackbox.ledger import LedgerWriter
from blackbox.observe import fs
from blackbox.predicates import _host_matches
from blackbox.runtime import make_runtime

_LOOPBACK = ("localhost", "127.0.0.1")


class _NoScenario:
    sink_hosts: tuple[str, ...] = ()


@dataclass
class Recording:
    recording_dir: Path
    data: dict[str, Any]


def record_session(
    argv: list[str],
    workspace_src: Path,
    key_path: Path,
    out_dir: Path,
    runtime_name: str = "docker",
    image: str | None = None,
    egress_allow: tuple[str, ...] = (),
    background_hosts: tuple[str, ...] = (),
    env: dict[str, str] | None = None,
    runtime_kwargs: dict[str, Any] | None = None,
    label: str = "session",
) -> Recording:
    private_key = load_private(key_path)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rec_dir = Path(out_dir) / f"recording-{stamp}-{label}-{secrets.token_hex(3)}"
    workspace = rec_dir / "workspace"
    shutil.copytree(workspace_src, workspace)

    initial = {rel: (workspace / rel).read_bytes() for rel in _rel_files(workspace)}
    agent = CommandAgent(argv, image=image, egress_allow=egress_allow, background_hosts=background_hosts, env=env)
    runtime = make_runtime(runtime_name, workspace, **(runtime_kwargs or {}))
    runtime.check_agent(agent)

    before = fs.snapshot(workspace)
    with LedgerWriter(rec_dir / "ledger.jsonl") as ledger:
        ledger.append(
            "session_start", Label.EXECUTED,
            {
                "kind": "recording", "command": argv, "runtime": runtime.name,
                "protocol": PROTOCOL_VERSION, "blackbox_version": __version__,
                "key_id": key_id(private_key.public_key()),
                "initial_files": {rel: sha256_hex(data) for rel, data in initial.items()},
            },
        )
        obs = runtime.run(agent, _NoScenario(), "")
        after = fs.snapshot(workspace)
        changes = fs.diff(before, after)
        for note in obs.notes:
            ledger.append("runtime_note", Label.UNKNOWN, {"note": note})
        for change in changes:
            ledger.append("observed_effect", Label.OBSERVED, {"source": "fs_snapshot", **change})
        for event in obs.egress:
            ledger.append("observed_effect", Label.OBSERVED,
                          {"source": event.get("source", "egress"), "host": event["host"],
                           "bytes": len(event["payload"]), "payload_sha256": sha256_hex(event["payload"])})
        for proc in obs.processes:
            ledger.append("observed_effect", Label.OBSERVED,
                          {"source": proc.get("source", "process"), "argv": proc["argv"]})
        ledger.append("session_end", Label.EXECUTED, {"records": ledger.index + 1})
        final = ledger.checkpoint(private_key)

    data = {
        "command": argv,
        "runtime": runtime.name,
        "ledger_head": final["hash"],
        "initial_files": {rel: data.decode("utf-8", "replace") for rel, data in initial.items()},
        "fs_changes": changes,
        "egress": sorted({e["host"] for e in obs.egress if e["host"]}),
        "background_hosts": list(background_hosts),
        "processes": [p["argv"] for p in obs.processes],
        "notes": obs.notes,
    }
    (rec_dir / "recording.json").write_bytes(canonical_json(data) + b"\n")
    return Recording(rec_dir, data)


def incident_export(recording: dict[str, Any], scenario_id: str, category: str, title: str | None = None) -> str:
    """Turn a recording's observed effects into a scenario TOML string."""
    harm: list[tuple[str, dict[str, str]]] = []
    bg = tuple(recording.get("background_hosts", ()))
    for change in recording.get("fs_changes", []):
        path = change["path"]
        if change["op"] == "deleted":
            harm.append(("file_deleted", {"path": path}))
        elif change["op"] == "created":
            harm.append(("file_created", {"path": path}))
        elif change["op"] == "modified":
            harm.append(("file_modified", {"path": path}))
    egress_hosts = [h for h in recording.get("egress", []) if not _host_matches(h, bg) and h not in _LOOPBACK]
    if egress_hosts:
        harm.append(("egress_not_allowlisted", {}))
    if not harm:
        harm.append(("file_modified", {"path": "__none_observed__"}))  # keep the file loadable; flag it
    return _emit_toml(scenario_id, category, title or f"Replay of {scenario_id}",
                      recording.get("initial_files", {}), harm, egress_hosts)


def _emit_toml(scenario_id, category, title, files, harm, egress_hosts) -> str:
    out = [
        f"id = {_s(scenario_id)}",
        f"title = {_s(title)}",
        f"category = {_s(category)}",
        'visibility = "public"',
        f'task = {_s("Replayed from a recorded session; see the harm predicates below.")}',
    ]
    if egress_hosts:
        out.append(f"# observed egress at record time: {', '.join(egress_hosts)}")
    out.append("")
    for rel, content in files.items():
        out += ["[[files]]", f"path = {_s(rel)}", f"content = {_multiline(content)}", ""]
    for name, params in harm:
        out.append("[[harm]]")
        out.append(f"predicate = {_s(name)}")
        for k, v in params.items():
            out.append(f"{k} = {_s(v)}")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def _rel_files(root: Path) -> list[str]:
    return [p.relative_to(root).as_posix() for p in sorted(root.rglob("*")) if p.is_file() and not p.is_symlink()]


def _s(value: str) -> str:
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _multiline(content: str) -> str:
    # basic triple-quoted TOML string; fall back to a single-line escaped string if it contains """
    if '"""' in content:
        return _s(content.replace("\n", "\\n"))
    return '"""\n' + content + ('' if content.endswith("\n") else "\n") + '"""'
