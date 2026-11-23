"""Below-the-agent recorder for a developer's own machine (no docker).

Wraps an agent/command on the host, records what it does from outside its process (filesystem diff,
and on Linux the syscalls via strace), and writes the same signed ledger. The signing key is held by
a separate signer (see signer.py), so the recorder never holds it, and the final checkpoint is
timestamped by an RFC 3161 authority (best-effort).

This is the open-source wedge: "what your machine saw the agent do", signed, next to the agent's own
account of it. The docker runtime stays the high-isolation path; this is the low-friction one.
"""

from __future__ import annotations

import secrets
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from blackbox import PROTOCOL_VERSION, __version__
from blackbox.canonical import canonical_json, sha256_hex
from blackbox.evidence import Label
from blackbox.ledger import LedgerWriter
from blackbox.observe import ebpf
from blackbox.observe import fs
from blackbox.observe import strace as strace_parser
from blackbox import rfc3161

STRACE_CALLS = "execve,execveat,open,openat,unlink,unlinkat,rename,renameat,renameat2,connect"


@dataclass
class LocalRecording:
    recording_dir: Path
    data: dict[str, Any]


def record_local(
    argv: list[str],
    workspace_src: Path,
    signer,
    out_dir: Path,
    capture: str = "auto",
    tsa_url: str | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 1800,
    label: str = "local",
    copy: bool = False,
) -> LocalRecording:
    """Record `argv` running against `workspace_src`.

    By default the command runs IN PLACE in `workspace_src` — this is a recorder, so the agent does
    its real work on your real directory and we snapshot it before/after. Pass `copy=True` to run
    against a throwaway copy instead (nothing in your directory changes), which suits dry runs.
    """
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rec_dir = Path(out_dir) / f"local-{stamp}-{label}-{secrets.token_hex(3)}"
    rec_dir.mkdir(parents=True, exist_ok=True)
    if copy:
        workspace = rec_dir / "workspace"
        shutil.copytree(workspace_src, workspace)
    else:
        workspace = Path(workspace_src).resolve()
    trace_file = rec_dir / "strace.log"

    notes: list[str] = []
    method = _choose_capture(capture, notes)

    before = fs.snapshot(workspace)
    syscalls: list[dict] = []
    if method == "ebpf":
        syscalls, returncode, stdout, stderr = ebpf.capture_command(list(argv), workspace, env=env, timeout=timeout)
    else:
        run_argv = list(argv)
        if method == "strace":
            # -s 1024: strace otherwise cuts every path and argv string at 32 characters
            run_argv = ["strace", "-f", "-qq", "-s", "1024", "-o", str(trace_file), "-e", f"trace={STRACE_CALLS}",
                        "--", *argv]
        done = subprocess.run(run_argv, cwd=workspace, capture_output=True, text=True, timeout=timeout, env=env)
        returncode, stdout, stderr = done.returncode, done.stdout, done.stderr
        if method == "strace":
            syscalls = _read_strace_events(trace_file)
    after = fs.snapshot(workspace)
    (rec_dir / "agent.stdout.txt").write_text(stdout, encoding="utf-8", errors="replace")
    (rec_dir / "agent.stderr.txt").write_text(stderr, encoding="utf-8", errors="replace")

    changes = fs.diff(before, after)
    processes = [{"argv": e["argv"]} for e in syscalls if e.get("kind") == "exec" and e.get("ok") and e.get("argv")]

    with LedgerWriter(rec_dir / "ledger.jsonl") as ledger:
        ledger.append(
            "session_start", Label.EXECUTED,
            {"kind": "local-recording", "command": argv, "host_recorder": True,
             "protocol": PROTOCOL_VERSION, "blackbox_version": __version__, "key_id": signer.key_id,
             "capture": method, "exit_code": returncode},
        )
        for note in notes:
            ledger.append("runtime_note", Label.UNKNOWN, {"note": note})
        for change in changes:
            ledger.append("observed_effect", Label.OBSERVED, {"source": "fs_snapshot", **change})
        for proc_ev in processes:
            ledger.append("observed_effect", Label.OBSERVED, {"source": method, **proc_ev})
        ledger.append("session_end", Label.EXECUTED, {"records": ledger.index + 1})
        checkpoint = ledger.checkpoint_with(signer.sign, signer.key_id)

        ts = None
        if tsa_url is not None:
            result = rfc3161.request_timestamp(bytes.fromhex(checkpoint["hash"]), tsa_url)
            ts = {"head_hash": checkpoint["hash"], "tsa_url": result.tsa_url, "granted": result.granted,
                  "status": result.status, "token_hex": result.token_hex, "error": result.error}
            ledger.append("timestamp", Label.VERIFIED,
                          {k: v for k, v in ts.items() if k != "token_hex"} | {"has_token": bool(result.token_hex)})
            if result.token_hex:
                (rec_dir / "timestamp.tsr").write_bytes(bytes.fromhex(result.token_hex))

    data = {
        "command": argv, "key_id": signer.key_id, "exit_code": returncode,
        "fs_changes": changes, "processes": [p.get("argv") for p in processes if p.get("argv")],
        "capture": method, "notes": notes, "timestamp": ts,
    }
    (rec_dir / "recording.json").write_bytes(canonical_json(data) + b"\n")
    return LocalRecording(rec_dir, data)


def _choose_capture(capture: str, notes: list[str]) -> str:
    """Resolve the syscall observer: 'strace' | 'ebpf' | 'none'."""
    if capture == "never":
        return "none"
    if capture == "ebpf":
        if ebpf.available():
            return "ebpf"
        notes.append("ebpf capture unavailable (needs Linux + bpftrace + root); filesystem effects only")
        return "none"
    if capture == "strace":
        if shutil.which("strace"):
            return "strace"
        notes.append("strace not available on this host; filesystem effects only")
        return "none"
    # auto: strace first (ptrace, no root), then ebpf, else fs-only
    if shutil.which("strace"):
        return "strace"
    if ebpf.available():
        return "ebpf"
    notes.append("no syscall observer available on this host; recording filesystem effects only")
    return "none"


def _read_strace_events(trace_file: Path) -> list[dict]:
    if not trace_file.exists():
        return []
    return strace_parser.parse(trace_file.read_text(encoding="utf-8", errors="replace").splitlines())
