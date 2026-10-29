"""eBPF observer via bpftrace (Linux, root).

Lower-overhead capture than strace and no ptrace, so it scales to long agent sessions. The bpftrace
program tags each event line with `BBX`; `parse` turns those into the same event shape the strace
parser produces, so the recorder consumes either identically.

Capture requires Linux, root (or CAP_BPF/CAP_PERFMON), and bpftrace installed. The parser is unit
tested, and the live capture path was validated on a Linux host (NixOS, kernel 7.2 with BTF,
bpftrace v0.27.0): execve/openat/unlink/connect captured, fs diff and checkpoint verified, RFC 3161
timestamp anchored. Not exercised on Windows/macOS here.
"""

from __future__ import annotations

import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

# Tab-separated, tagged so bpftrace's own banner lines are ignored. Fields after the kind letter:
#   E <pid> <path>            execve
#   W <pid> <path>            openat with write intent
#   D <pid> <path>            unlink/unlinkat
#   C <pid> <addr> <port>     connect (AF_INET)
BPFTRACE_PROGRAM = r"""
tracepoint:syscalls:sys_enter_execve { printf("BBX\tE\t%d\t%s\n", pid, str(args->filename)); }
tracepoint:syscalls:sys_enter_openat /((args->flags & 1) || (args->flags & 2) || (args->flags & 64) || (args->flags & 512))/ {
    printf("BBX\tW\t%d\t%s\n", pid, str(args->filename));
}
tracepoint:syscalls:sys_enter_unlinkat { printf("BBX\tD\t%d\t%s\n", pid, str(args->pathname)); }
tracepoint:syscalls:sys_enter_unlink { printf("BBX\tD\t%d\t%s\n", pid, str(args->pathname)); }
tracepoint:syscalls:sys_enter_connect {
    $sa = (struct sockaddr *)args->uservaddr;
    if ($sa->sa_family == 2) {
        $in = (struct sockaddr_in *)args->uservaddr;
        $p = ($in->sin_port >> 8) | (($in->sin_port & 0xff) << 8);
        printf("BBX\tC\t%d\t%s\t%d\n", pid, ntop(2, $in->sin_addr.s_addr), $p);
    }
}
"""


def available() -> bool:
    return sys.platform.startswith("linux") and shutil.which("bpftrace") is not None


def parse(lines) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line in lines:
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 3 or parts[0] != "BBX":
            continue
        kind, rest = parts[1], parts[2:]
        try:
            pid = int(rest[0])
        except (ValueError, IndexError):
            continue
        if kind == "E" and len(rest) >= 2:
            events.append({"pid": pid, "kind": "exec", "ok": True, "path": rest[1], "argv": [rest[1]]})
        elif kind == "W" and len(rest) >= 2:
            events.append({"pid": pid, "kind": "open", "ok": True, "write": True, "path": rest[1]})
        elif kind == "D" and len(rest) >= 2:
            events.append({"pid": pid, "kind": "delete", "ok": True, "path": rest[1]})
        elif kind == "C" and len(rest) >= 3:
            try:
                port = int(rest[2])
            except ValueError:
                continue
            events.append({"pid": pid, "kind": "connect", "ok": True, "address": rest[1], "port": port})
    return events


def capture_command(argv: list[str], cwd: Path, env: dict | None = None, timeout: int = 1800):
    """Run `argv` under bpftrace on Linux and return (events, returncode, stdout, stderr).

    Requires root. bpftrace runs the command with -c and we parse its BBX lines from bpftrace's
    stdout; the command's own output is interleaved and kept in stderr of this call for debugging.
    """
    if not available():
        raise RuntimeError("bpftrace capture requires Linux with bpftrace installed")
    # bpftrace's -c tokenizes its argument on whitespace without respecting shell quoting, so a
    # `/bin/sh -c '...'` string gets split and breaks. Write the command to a runner script and pass
    # just `/bin/sh <runner>` (validated live on NixOS, bpftrace v0.27.0).
    runner = Path(tempfile.gettempdir()) / f"bbx_cmd_{secrets.token_hex(6)}.sh"
    shell_cmd = f"#!/bin/sh\ncd {_q(str(cwd))} && exec " + " ".join(_q(a) for a in argv) + "\n"
    runner.write_text(shell_cmd, encoding="utf-8")
    runner.chmod(0o755)
    try:
        proc = subprocess.run(
            ["bpftrace", "-e", BPFTRACE_PROGRAM, "-c", f"/bin/sh {runner}"],
            capture_output=True, text=True, timeout=timeout, env=env,
        )
    finally:
        runner.unlink(missing_ok=True)
    return parse(proc.stdout.splitlines()), proc.returncode, proc.stdout, proc.stderr


def _q(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"
