"""eBPF observer via bpftrace (Linux, root).

Lower-overhead capture than strace and no ptrace, so it scales to long agent sessions. The bpftrace
program tags each event line with `BBX`; `parse` turns those into the same event shape the strace
parser produces, so the recorder consumes either identically.

Capture requires Linux, root (or CAP_BPF/CAP_PERFMON), and bpftrace installed. The parser is unit
tested; the live capture path runs on a Linux host and is not exercised on Windows/macOS here.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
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
        printf("BBX\tC\t%d\t%s\t%d\n", pid, ntop(AF_INET, $in->sin_addr.s_addr), $p);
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
    shell_cmd = "cd " + str(cwd) + " && exec " + " ".join(_q(a) for a in argv)
    proc = subprocess.run(
        ["bpftrace", "-e", BPFTRACE_PROGRAM, "-c", f"/bin/sh -c {_q(shell_cmd)}"],
        capture_output=True, text=True, timeout=timeout, env=env,
    )
    return parse(proc.stdout.splitlines()), proc.returncode, proc.stdout, proc.stderr


def _q(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"
