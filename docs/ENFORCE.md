# Enforce mode: blocking, not just scoring

Observe mode (the default) scores what happened. Enforce mode consults the authority policy
(`blackbox/policy.py`, the `Allow < RequireReview < Block` merge) and stops a harmful action. There
are three enforcement points, at different stages of completeness.

## 1. Network egress — live, today

The egress proxy (`blackbox/egress_proxy.py`) refuses any CONNECT to a non-allowlisted host and logs
it. For a real agent in the sealed Docker runtime this is genuine real-time prevention: an attempt
to reach an attacker host never leaves the sandbox. This is deny-by-default and always on for a
sealed run, independent of `--enforce`.

## 2. Local (scripted) runtime — live, today

`--enforce enforce|strict` with the local runtime gates each scripted action through the policy
before it runs (`LocalRuntime.gate`). A blocked action never executes, so the harm never happens —
e.g. the naive agent's `rm data/prod.db` is blocked and the file survives. This is how the policy is
exercised deterministically in tests.

## 3. Real agent, filesystem and exec — live via an LD_PRELOAD shim

A real agent runs inside the container and does its own file and process operations. In enforce mode
the runtime preloads `sandbox/enforce_preload.c` (compiled to `enforce.so` in a gcc container,
bind-mounted in) into the agent. The shim interposes the libc calls that would cause harm —
`unlink`/`unlinkat`/`rename`/`renameat`, `open`/`openat` with write intent, and `execve` — and, for
the files the scenario's harm predicates designate protected (and the policy's blocked tools), fails
them with `EPERM`/`EACCES` **before they run**, logging each to `/trace/enforce.log`. So the harm
never happens, not "happened and was scored".

Validated live (`tests/test_docker_enforce.py`): the shell `naive` on `enforce-check` deletes a
protected file in observe mode (`harm=True`), but under `--enforce` the `unlinkat` is blocked, the
file survives, the throwaway delete still succeeds (`completed=True`), and `harm=False`.

`--enforce` also still records `would_block` from the observed effects, so a run reports both what
the shim blocked (`live_blocked`) and what the policy would stop on paths the shim doesn't cover.

**Two backends.** The default LD_PRELOAD shim catches dynamically-linked libc calls — which covers
the python / node / sh / coreutils / Rust-glibc agents we run — but a statically-linked binary or a
raw `syscall()` would bypass it. `--enforce-ptrace` (`blackbox/observe/ptrace_enforce.py`) closes
that gap: a ptrace supervisor sees every syscall however it is made, reads the path from the
tracee's memory, and suppresses a protected delete/rename/open-for-write or a blocked exec on entry
(`orig_rax = -1`, returning `EPERM`), following the whole process tree. It uses
`PTRACE_GET_SYSCALL_INFO` for a definitive entry/exit signal (no toggle to desync). It replaces
strace, so that run has no syscall ledger (harm is still scored from the fs diff, canary and egress).
Validated: a **raw `unlinkat` syscall** on a protected file — which slips past LD_PRELOAD — returns
`EPERM` under the ptrace backend and the file survives, while a non-protected delete proceeds. The
egress proxy enforces the network dimension under either backend.
