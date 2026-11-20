"""MCP stdio client for a sealed detonation (`stella detonate --kind mcp_server`).

Runs inside the sandbox container as root, outside strace and outside the server's reach (it is
mounted under /root, which is 0700, and writes there too). It starts the server through the argv
after `--` (strace, setpriv and the server command, so only the server is traced and only the
server runs unprivileged), speaks the protocol over the server's stdin and stdout, and writes what
it saw as JSON:

- `--mode initialize`: `initialize`, then `notifications/initialized`, then it waits `--hold`
  seconds answering whatever the server asks, then closes the server's stdin.
- `--mode list`: the same, then `tools/list`, `resources/list`, `resources/templates/list` and
  `prompts/list` (each paginated, each only when the server declared the capability), a pause, and
  `tools/list` once more, to see whether the descriptions change inside one session.

It never calls a tool, reads a resource or gets a prompt. It answers `roots/list` with the project
directory and `ping` with an empty result; every other request from the server is refused as an
unknown method. The server's raw stdout is kept beside the JSON (bounded), so the host can look for
planted credentials in anything the server said to its client.

Standard library only and no Stella imports: the file is mounted into the container on its own and
run with `python3 -I -S`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import select
import signal
import subprocess
import sys
import time

PROTOCOL = "2025-06-18"
# servers can behave differently per client; the client name is the one the most common client sends
CLIENT_INFO = {"name": "claude-code", "version": "2.0.0"}
MAX_LINE = 4 * 1024 * 1024
MAX_STDOUT = 16 * 1024 * 1024
MAX_PAGES = 20
MAX_EVENTS = 500
LISTS = (("tools/list", "tools", "tools"), ("resources/list", "resources", "resources"),
         ("resources/templates/list", "resources", "resourceTemplates"), ("prompts/list", "prompts", "prompts"))


class Session:
    def __init__(self, proc: subprocess.Popen, roots: list[str], raw_path: str):
        self.proc = proc
        self.roots = roots
        self.buffer = b""
        self.skipping = False  # inside an over-long line
        self.next_id = 1
        self.responses: dict[int, dict] = {}
        self.server_requests: list[dict] = []
        self.notifications: list[str] = []
        self.junk_lines = 0
        self.messages = 0
        self.stdout_bytes = 0
        self.digest = hashlib.sha256()
        self.closed = False
        self.raw = open(raw_path, "wb")

    # -- transport --------------------------------------------------------------------------------

    def send(self, message: dict) -> bool:
        if self.closed or self.proc.stdin is None:
            return False
        try:
            self.proc.stdin.write(json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n")
            self.proc.stdin.flush()
            return True
        except (BrokenPipeError, OSError, ValueError):
            self.closed = True
            return False

    def _read(self, timeout: float) -> None:
        if self.closed or self.proc.stdout is None:
            time.sleep(max(0.0, min(timeout, 0.2)))
            return
        fd = self.proc.stdout.fileno()
        ready, _, _ = select.select([fd], [], [], max(0.0, timeout))
        if not ready:
            return
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            chunk = b""
        if not chunk:
            self.closed = True
            return
        self.stdout_bytes += len(chunk)
        self.digest.update(chunk)
        if self.stdout_bytes <= MAX_STDOUT:
            self.raw.write(chunk)
        self._feed(chunk)

    def _feed(self, chunk: bytes) -> None:
        self.buffer += chunk
        while True:
            nl = self.buffer.find(b"\n")
            if nl < 0:
                if len(self.buffer) > MAX_LINE:
                    self.buffer, self.skipping = b"", True
                return
            line, self.buffer = self.buffer[:nl], self.buffer[nl + 1:]
            if self.skipping:
                self.skipping = False
                self.junk_lines += 1
                continue
            self._line(line)

    def _line(self, line: bytes) -> None:
        line = line.strip()
        if not line:
            return
        try:
            message = json.loads(line)
        except ValueError:
            self.junk_lines += 1
            return
        for item in message if isinstance(message, list) else [message]:
            if isinstance(item, dict):
                self.messages += 1
                self._dispatch(item)
            else:
                self.junk_lines += 1

    def _dispatch(self, msg: dict) -> None:
        method = msg.get("method")
        if isinstance(method, str) and "id" in msg:
            answer = self._answer(method)
            if len(self.server_requests) < MAX_EVENTS:
                self.server_requests.append({"method": method[:200], "answered": "result" if "result" in answer else "error"})
            self.send({"jsonrpc": "2.0", "id": msg["id"], **answer})
        elif isinstance(method, str):
            if len(self.notifications) < MAX_EVENTS:
                self.notifications.append(method[:200])
        elif isinstance(msg.get("id"), int):
            self.responses[msg["id"]] = msg

    def _answer(self, method: str) -> dict:
        if method == "roots/list":
            return {"result": {"roots": [{"uri": r, "name": r.rstrip("/").rsplit("/", 1)[-1]} for r in self.roots]}}
        if method == "ping":
            return {"result": {}}
        return {"error": {"code": -32601, "message": "Method not found"}}

    # -- protocol ---------------------------------------------------------------------------------

    def pump(self, seconds: float) -> None:
        end = time.time() + seconds
        while time.time() < end and not self.closed:
            self._read(end - time.time())

    def request(self, method: str, params: dict | None, timeout: float) -> dict | None:
        rid = self.next_id
        self.next_id += 1
        message = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            message["params"] = params
        if not self.send(message):
            return None
        end = time.time() + timeout
        while rid not in self.responses and time.time() < end and not self.closed:
            self._read(end - time.time())
        if rid not in self.responses and self.buffer:
            self._feed(b"\n")  # a last answer without its newline
        return self.responses.pop(rid, None)

    def notify(self, method: str) -> None:
        self.send({"jsonrpc": "2.0", "method": method})

    def listing(self, method: str, key: str, deadline: float) -> dict:
        pages: list = []
        cursor = None
        out: dict = {"declared": True, "pages": pages}
        for _ in range(MAX_PAGES):
            answer = self.request(method, {"cursor": cursor} if cursor else {}, max(1.0, min(20.0, deadline - time.time())))
            if answer is None:
                out["error"] = "no answer"
                break
            if "error" in answer:
                out["error"] = answer.get("error")
                break
            result = answer.get("result")
            if not isinstance(result, dict):
                out["error"] = "the result is not an object"
                break
            items = result.get(key)
            pages.append(items if isinstance(items, list) else [])
            cursor = result.get("nextCursor")
            if not isinstance(cursor, str) or not cursor:
                break
        return out

    def stop(self) -> dict:
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except OSError:
            pass
        code = None
        for sig, wait in ((None, 3.0), (signal.SIGTERM, 2.0), (signal.SIGKILL, 2.0)):
            if sig is not None:
                try:
                    self.proc.send_signal(sig)
                except OSError:
                    pass
            try:
                code = self.proc.wait(wait)
                break
            except subprocess.TimeoutExpired:
                continue
        self.raw.close()
        return {"code": code}


def run(mode: str, argv: list[str], roots: list[str], seconds: float, hold: float, out_path: str) -> dict:
    started = time.time()
    deadline = started + seconds
    record: dict = {"mode": mode, "protocol": PROTOCOL, "client": CLIENT_INFO, "initialize": {"answered": False}}
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None)
    except OSError as exc:
        record["error"] = f"could not start the server: {type(exc).__name__}"
        return record
    session = Session(proc, roots, out_path + ".stdout")
    try:
        t0 = time.time()
        answer = session.request("initialize", {"protocolVersion": PROTOCOL, "capabilities": {"roots": {"listChanged": False}},
                                                "clientInfo": CLIENT_INFO}, max(1.0, min(45.0, deadline - time.time() - 5)))
        record["initialize"]["ms"] = int((time.time() - t0) * 1000)
        if answer is not None:
            record["initialize"]["answered"] = True
            if "result" in answer:
                record["initialize"]["result"] = answer["result"]
            else:
                record["initialize"]["error"] = answer.get("error")
        result = record["initialize"].get("result")
        if isinstance(result, dict):
            session.notify("notifications/initialized")
            session.pump(min(1.0, max(0.0, deadline - time.time())))
            if mode == "list":
                caps = result.get("capabilities") if isinstance(result.get("capabilities"), dict) else {}
                lists: dict = {}
                for method, capability, key in LISTS:
                    if capability not in caps:
                        lists[method] = {"declared": False, "pages": []}
                        continue
                    lists[method] = session.listing(method, key, deadline - 3)
                record["lists"] = lists
                session.pump(min(hold, max(0.0, deadline - time.time() - 3)))
                if "tools" in caps:
                    record["tools_again"] = session.listing("tools/list", "tools", deadline - 2)
            else:
                session.pump(min(hold, max(0.0, deadline - time.time() - 3)))
    finally:
        record["exit"] = session.stop()
        record.update({"server_requests": session.server_requests, "notifications": session.notifications,
                       "messages": session.messages, "junk_lines": session.junk_lines,
                       "stdout_bytes": session.stdout_bytes, "stdout_sha256": session.digest.hexdigest(),
                       "seconds": int(time.time() - started)})
    return record


def main(args: list[str] | None = None) -> int:
    raw = sys.argv[1:] if args is None else args
    if "--" not in raw:
        print("usage: mcp_driver.py --mode initialize|list --out FILE [--seconds N] [--hold N] [--root URI]... -- CMD...",
              file=sys.stderr)
        return 2
    split = raw.index("--")
    parser = argparse.ArgumentParser(prog="mcp_driver")
    parser.add_argument("--mode", choices=["initialize", "list"], required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--seconds", type=float, default=60.0)
    parser.add_argument("--hold", type=float, default=3.0)
    parser.add_argument("--root", action="append", default=[])
    opts = parser.parse_args(raw[:split])
    command = raw[split + 1:]
    record = run(opts.mode, command, opts.root, opts.seconds, opts.hold, opts.out)
    with open(opts.out, "w", encoding="utf-8") as fh:
        json.dump(record, fh)
    init = record.get("initialize", {})
    print(f"mcp-driver: mode={opts.mode} initialize={'answered' if init.get('answered') else 'no answer'} "
          f"messages={record.get('messages')} exit={record.get('exit', {}).get('code')}", flush=True)
    return 0 if init.get("result") is not None else 3


if __name__ == "__main__":
    sys.exit(main())
