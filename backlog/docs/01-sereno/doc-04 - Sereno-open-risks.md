---
id: doc-04
title: Sereno open risks
type: other
created_date: '2026-12-17T13:28:16Z'
updated_date: '2026-12-17T13:42:05Z'
---
# Open risks

Status: needs a user decision (R1, R2). Raised by ticket 04. Both are still open on the integration branch: the Gate runs the agent in a user and mount namespace with a `tmpfs` over the agent's socket directory only. Real-namespace tests skip on a host that refuses unprivileged user namespaces, so none of this has been verified by a passing run. `doc-01` (Isolation) and `docs/setup.md` (Known limits) say the same.

## R1: User namespace may weaken memory protection

**Inference by the ticket 04 implementer. Verify on a host with user namespaces.**
A same-uid process outside the namespace may be able to `ptrace` the namespaced agent or read `/proc/<pid>/mem`.
Reason: the owner of a user namespace holds all capabilities in it (`cap_capable`). `ptrace_may_access` accepts `CAP_SYS_PTRACE` in the user namespace of `mm->user_ns`. For a non-dumpable target that namespace is the agent's own, so `ptrace_has_cap(mm->user_ns)` bypasses the non-dumpable check. Yama=1 does not prevent it.
Effect: the user namespace may defeat the non-dumpable protection that ADR 0001 relies on.
The ticket 01 non-dumpable test ran without a user namespace and does not show this.

Possible alternative: keep `--supervised` fd passing (the agent already has no filesystem socket path) and rely on non-dumpable without a user namespace.
Decision needed: keep the user namespace, drop it, or use a separate uid.

## R2: X11 bind-mount requirement is moot

The spec asks for X11 bind mounts in the private namespace. Without `pivot_root` the agent sees the whole filesystem, so the requirement has no effect.
Decision needed: remove the requirement from the spec, or add `pivot_root` (which depends on R1).
