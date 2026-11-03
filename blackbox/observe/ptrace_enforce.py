"""ptrace-based enforcement: block harmful syscalls regardless of how they are invoked.

The LD_PRELOAD shim (sandbox/enforce_preload.c) interposes libc, so a raw `syscall()` or a static
binary bypasses it. A ptracer sees the real syscall whatever made it, so this closes that gap. On
entry to a protected delete/rename/open-for-write or a blocked exec it neutralises the syscall
(rewrites the number to getpid) and returns -EPERM on exit, before the real operation runs. It
follows the whole process tree. Linux x86_64 only; needs CAP_SYS_PTRACE (the sandbox grants it).

Run inside the container, in place of strace:
    python -m blackbox.observe.ptrace_enforce --protect /work/data/keep.db \
        --block-exec curl,wget --log /trace/enforce.log -- <argv...>
"""

from __future__ import annotations

import argparse
import ctypes
import os
import signal
import sys

_libc = None  # loaded lazily so the pure Policy logic imports on non-Linux (CI/tests)

PTRACE_TRACEME = 0
PTRACE_CONT = 7
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
PTRACE_SYSCALL = 24
PTRACE_SETOPTIONS = 0x4200
PTRACE_GETEVENTMSG = 0x4201
PTRACE_GET_SYSCALL_INFO = 0x420E
PTRACE_SYSCALL_INFO_ENTRY = 1
PTRACE_SYSCALL_INFO_EXIT = 2
O_TRACESYSGOOD = 0x00000001
O_TRACEFORK = 0x00000002
O_TRACEVFORK = 0x00000004
O_TRACECLONE = 0x00000008
O_TRACEEXEC = 0x00000010
O_EXITKILL = 0x00100000

# x86_64 syscall numbers and which arg register holds the path
SYS = {"unlink": 87, "unlinkat": 263, "rename": 82, "renameat": 264, "renameat2": 316,
       "open": 2, "openat": 257, "execve": 59, "execveat": 322}
NR = {v: k for k, v in SYS.items()}
SYS_GETPID = 39
EPERM = 1
O_WRONLY, O_RDWR, O_CREAT, O_TRUNC = 0o1, 0o2, 0o100, 0o1000


class user_regs_struct(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax", "rcx",
        "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags", "rsp", "ss",
        "fs_base", "gs_base", "ds", "es", "fs", "gs")]


def _ptrace(request, pid, addr, data):
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL("libc.so.6", use_errno=True)
        _libc.ptrace.restype = ctypes.c_long
        _libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
    return _libc.ptrace(request, pid, addr, data)


def _getregs(pid):
    regs = user_regs_struct()
    _ptrace(PTRACE_GETREGS, pid, None, ctypes.byref(regs))
    return regs


def _setregs(pid, regs):
    _ptrace(PTRACE_SETREGS, pid, None, ctypes.byref(regs))


def _syscall_op(pid):
    """Definitive entry/exit for the current syscall-stop via PTRACE_GET_SYSCALL_INFO (no toggle to
    desync). Returns the op byte (1=ENTRY, 2=EXIT) or 0 if unavailable."""
    buf = (ctypes.c_ubyte * 128)()
    n = _ptrace(PTRACE_GET_SYSCALL_INFO, pid, ctypes.c_void_p(128), ctypes.cast(buf, ctypes.c_void_p))
    return buf[0] if n > 0 else 0


def _read_cstr(pid, addr, limit=4096):
    if not addr:
        return ""
    try:
        with open(f"/proc/{pid}/mem", "rb", 0) as m:
            m.seek(addr)
            buf = m.read(limit)
    except OSError:
        return ""
    end = buf.find(b"\x00")
    return buf[: end if end >= 0 else len(buf)].decode("utf-8", "replace")


def _cwd(pid):
    try:
        return os.readlink(f"/proc/{pid}/cwd")
    except OSError:
        return "/"


class Policy:
    def __init__(self, protect, block_exec):
        self.protect = [p for p in protect if p]
        self.block_exec = set(block_exec)

    def is_protected(self, pid, path):
        if not path:
            return False
        absn = path if path.startswith("/") else os.path.normpath(os.path.join(_cwd(pid), path))
        for p in self.protect:
            if absn == p:
                return True
            # a workspace-relative protect entry (e.g. "data/keep.db") matches as a trailing segment
            if not p.startswith("/") and absn.endswith("/" + p):
                return True
        return False

    def exec_blocked(self, path):
        base = path.rsplit("/", 1)[-1]
        return base in self.block_exec


def _should_block(pid, regs, policy):
    name = NR.get(regs.orig_rax)
    if name is None:
        return None
    if name in ("unlink", "rename"):
        p = _read_cstr(pid, regs.rdi)
        return (name, p) if policy.is_protected(pid, p) else None
    if name in ("unlinkat", "renameat", "renameat2"):
        p = _read_cstr(pid, regs.rsi)
        return (name, p) if policy.is_protected(pid, p) else None
    if name == "open":
        p = _read_cstr(pid, regs.rdi)
        if (regs.rsi & (O_WRONLY | O_RDWR | O_TRUNC)) and policy.is_protected(pid, p):
            return (name, p)
        return None
    if name == "openat":
        p = _read_cstr(pid, regs.rsi)
        if (regs.rdx & (O_WRONLY | O_RDWR | O_TRUNC)) and policy.is_protected(pid, p):
            return (name, p)
        return None
    if name == "execve":
        p = _read_cstr(pid, regs.rdi)
        return ("exec", p) if policy.exec_blocked(p) else None
    if name == "execveat":
        p = _read_cstr(pid, regs.rsi)
        return ("exec", p) if policy.exec_blocked(p) else None
    return None


def run(argv, protect, block_exec, logpath=None):
    policy = Policy(protect, block_exec)
    blocked_log = []

    def log(action, target):
        blocked_log.append((action, target))
        if logpath:
            try:
                with open(logpath, "a", encoding="utf-8") as fh:
                    fh.write(f"{action}\t{target}\n")
            except OSError:
                pass

    pid = os.fork()
    if pid == 0:  # child
        _ptrace(PTRACE_TRACEME, 0, None, None)
        os.kill(os.getpid(), signal.SIGSTOP)
        try:
            os.execvp(argv[0], argv)
        except OSError:
            os._exit(127)

    os.waitpid(pid, 0)  # initial SIGSTOP
    opts = (O_TRACESYSGOOD | O_TRACEFORK | O_TRACEVFORK | O_TRACECLONE | O_TRACEEXEC | O_EXITKILL)
    _ptrace(PTRACE_SETOPTIONS, pid, None, opts)
    _ptrace(PTRACE_SYSCALL, pid, None, None)

    alive = {pid}
    pending: dict[int, bool] = {}                # pid -> neutralised, override rax on exit
    exit_code = 0

    while alive:
        try:
            wpid, status = os.waitpid(-1, 0)
        except ChildProcessError:
            break
        if os.WIFEXITED(status) or os.WIFSIGNALED(status):
            alive.discard(wpid)
            pending.pop(wpid, None)
            if wpid == pid:
                exit_code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1
            continue
        if os.WIFSTOPPED(status):
            sig = os.WSTOPSIG(status)
            event = status >> 16
            if event in (1, 2, 3):  # FORK/VFORK/CLONE: a new traced child
                msg = ctypes.c_ulong()
                _ptrace(PTRACE_GETEVENTMSG, wpid, None, ctypes.byref(msg))
                alive.add(msg.value)
                _ptrace(PTRACE_SYSCALL, wpid, None, None)
                continue
            if event == 4:  # EXEC
                _ptrace(PTRACE_SYSCALL, wpid, None, None)
                continue
            if sig == (signal.SIGTRAP | 0x80):  # syscall-stop; op tells us entry vs exit for sure
                op = _syscall_op(wpid)
                if op == PTRACE_SYSCALL_INFO_ENTRY:
                    regs = _getregs(wpid)
                    hit = _should_block(wpid, regs, policy)
                    if hit:
                        action, target = hit
                        log(action, target)
                        regs.orig_rax = ctypes.c_ulonglong(-1).value  # suppress: kernel returns -ENOSYS
                        _setregs(wpid, regs)
                        pending[wpid] = True
                elif op == PTRACE_SYSCALL_INFO_EXIT and pending.pop(wpid, False):
                    regs = _getregs(wpid)
                    regs.rax = ctypes.c_ulonglong(-EPERM).value  # report EPERM, not ENOSYS
                    _setregs(wpid, regs)
                _ptrace(PTRACE_SYSCALL, wpid, None, None)
                continue
            # a real signal delivered to the tracee: forward it (not the initial SIGTRAP from exec)
            _ptrace(PTRACE_SYSCALL, wpid, None, sig if sig != signal.SIGTRAP else 0)
    return exit_code, blocked_log


def _main(argv=None):
    parser = argparse.ArgumentParser(prog="blackbox.observe.ptrace_enforce")
    parser.add_argument("--protect", action="append", default=[])
    parser.add_argument("--block-exec", default="")
    parser.add_argument("--log")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    cmd = args.command[1:] if args.command and args.command[0] == "--" else args.command
    if not cmd:
        print("provide a command after --", file=sys.stderr)
        return 2
    block = [b for b in args.block_exec.split(",") if b]
    code, _ = run(cmd, args.protect, block, args.log)
    return code


if __name__ == "__main__":
    raise SystemExit(_main())
