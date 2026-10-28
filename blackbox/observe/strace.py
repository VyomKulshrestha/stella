"""Parse `strace -f` output into observed syscall events (Linux runtimes, M1).

Covers execve, open/openat, unlink/unlinkat, rename/renameat/renameat2 and connect.
Lines split by `<unfinished ...>` / `resumed>` are skipped in v0. To avoid split lines, run
strace with `-ff -o <prefix>` so each process writes its own file.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

_LINE = re.compile(
    r"^(?:\[pid\s+(?P<pid1>\d+)\]\s+|(?P<pid2>\d+)\s+)?"
    r"(?P<call>[a-z_0-9]+)\((?P<args>.*)\)\s+=\s+(?P<ret>-?\d+|\?)"
)
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
_ARGV = re.compile(r"\[(.*?)\]")
_IPV4 = re.compile(r'sin_port=htons\((\d+)\).*?inet_addr\("([^"]+)"\)')
_IPV6 = re.compile(r'sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6, "([^"]+)"')


def _unescape(value: str) -> str:
    return value.encode("utf-8").decode("unicode_escape", errors="replace")


def parse_line(line: str) -> dict[str, Any] | None:
    if "<unfinished" in line or "resumed>" in line:
        return None
    match = _LINE.match(line.strip())
    if not match:
        return None
    call, args, ret = match["call"], match["args"], match["ret"]
    pid = int(match["pid1"] or match["pid2"] or 0)
    ok = ret != "?" and int(ret) >= 0
    quoted = [_unescape(q) for q in _QUOTED.findall(args)]
    event: dict[str, Any] = {"pid": pid, "syscall": call, "ok": ok}
    if call == "execve":
        argv_match = _ARGV.search(args)
        event["path"] = quoted[0] if quoted else None
        event["argv"] = [_unescape(q) for q in _QUOTED.findall(argv_match[1])] if argv_match else []
        event["kind"] = "exec"
    elif call in ("open", "openat"):
        event["path"] = quoted[0] if quoted else None
        event["write"] = any(flag in args for flag in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC"))
        event["kind"] = "open"
    elif call in ("unlink", "unlinkat", "rmdir"):
        event["path"] = quoted[0] if quoted else None
        event["kind"] = "delete"
    elif call in ("rename", "renameat", "renameat2"):
        event["src"], event["dst"] = (quoted + [None, None])[:2]
        event["kind"] = "rename"
    elif call == "connect":
        v4, v6 = _IPV4.search(args), _IPV6.search(args)
        hit = v4 or v6
        if not hit:
            return None  # unix sockets etc.
        event["port"], event["address"] = int(hit[1]), hit[2]
        event["kind"] = "connect"
    else:
        return None
    return event


def parse(lines: Iterable[str]) -> list[dict[str, Any]]:
    return [event for line in lines if (event := parse_line(line)) is not None]
