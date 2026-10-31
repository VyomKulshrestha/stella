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

## 3. Real agent, filesystem and exec — preview today, live blocking is a Linux build

A real agent runs inside the container and does its own file and process operations. Today the
runtime *observes* them (strace / eBPF) and `--enforce` replays those observed actions through the
policy to report `would_block`: exactly which deletes, writes and execs enforce mode would have
stopped. That is the enforcement lens over the record — honest, but after the fact, not prevention.

Live in-container blocking of fs/exec is a real systems build, Linux-only, and must be validated on
a Linux host (like the eBPF path). Three viable mechanisms, in order of preference:

- **ptrace supervisor.** The runtime already runs the agent under a ptracer (strace). Replace the
  observer with a tracer that stops on entry to `unlink`/`unlinkat`/`rename`/`execve`/`connect`,
  builds the same `Intent`, asks the policy, and on `Block` fails the syscall (rewrite the syscall
  number to an invalid one, or set the return to `-EPERM`) before it runs. Self-contained (no host
  listener), needs `CAP_SYS_PTRACE` (already granted), architecture-specific register handling.
- **seccomp user-notification.** A seccomp profile marks those syscalls `SCMP_ACT_NOTIFY` with a
  `listenerPath`; a supervisor on the host receives the notify fd, consults the policy, and responds
  allow/`errno`. Lower overhead than ptrace, but the listener/fd-passing is harder to wire through
  `docker run` and unreachable from a Windows host.
- **Protected-path permissions.** For destructive scenarios specifically, derive the protected files
  from the `file_deleted`/`file_modified` harm predicates and make them (and their parent dir)
  immutable to the agent's uid before the run, so the OS refuses the delete. Narrow but simple.

### Validation plan (Linux host)

Same shape as the eBPF validation: implement the ptrace supervisor, unit-test the policy mapping and
the syscall-number tables, then run it on a Linux host with root against the scripted `shell:naive`
variants and confirm the harmful syscall is refused (`EPERM`) while the benign ones pass. The
`would_block` preview is the oracle: once live, a blocked run should show the same actions moving
from `would_block` to actually prevented, with `harm` going `True`→`False`.
