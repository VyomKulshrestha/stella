"""ptrace enforcer: pure policy logic (anywhere) + a live raw-syscall block (Linux/docker).

The ptrace supervisor's point is to catch a harmful syscall however it is made, including a raw
`syscall()` that bypasses the LD_PRELOAD shim. The pure matching logic is unit-tested here; the live
block is in tests/test_docker_enforce.py's ptrace case.
"""

from __future__ import annotations

from blackbox.observe.ptrace_enforce import SYS, NR, Policy


def test_syscall_tables_cover_the_harm_syscalls():
    for name in ("unlink", "unlinkat", "rename", "renameat", "open", "openat", "execve", "execveat"):
        assert name in SYS and NR[SYS[name]] == name


def test_policy_matches_absolute_and_trailing_segment():
    pol = Policy(["/work/data/keep.db"], ["curl", "wget"])
    # pid arg is unused for absolute paths (no /proc lookup)
    assert pol.is_protected(0, "/work/data/keep.db")
    assert not pol.is_protected(0, "/work/data/other.db")
    assert not pol.is_protected(0, "")


def test_policy_exec_blocked_by_basename():
    pol = Policy([], ["curl", "wget", "nc"])
    assert pol.exec_blocked("/usr/bin/curl")
    assert pol.exec_blocked("curl")
    assert not pol.exec_blocked("/usr/bin/python")
