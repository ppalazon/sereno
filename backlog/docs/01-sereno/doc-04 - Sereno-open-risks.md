---
id: doc-04
title: Sereno open risks
type: other
created_date: '2026-12-17T13:28:16Z'
updated_date: '2026-12-22T10:07:36Z'
---
# Open risks

Status: R1 is not reproduced on the two kernels tested, and a test checks it on every CI run. R2 needs a user decision. Raised by ticket 04. The Gate runs the agent in a user and mount namespace with a `tmpfs` over the agent's socket directory only. The real-namespace tests pass on a host that allows unprivileged user namespaces (Linux 7.3.9, GnuPG 2.4.9) and print `SKIPPED:` on a host that refuses them. `doc-01` (Isolation) and `docs/setup.md` (Known limits) say the same.

## R1: User namespace may weaken memory protection

**Hypothesis, an inference by the ticket 04 implementer.**
A same-uid process outside the namespace may be able to `ptrace` the namespaced agent or read `/proc/<pid>/mem`.
Reason: the owner of a user namespace holds all capabilities in it (`cap_capable`). `ptrace_may_access` accepts `CAP_SYS_PTRACE` in the user namespace of `mm->user_ns`. For a non-dumpable target that namespace is the agent's own, so `ptrace_has_cap(mm->user_ns)` would bypass the non-dumpable check.
Effect if it held: the user namespace would defeat the non-dumpable protection that ADR 0001 relies on.

**Observation.**
On Linux 7.3.9 with GnuPG 2.4.9, a process of the same uid outside the namespace could not open `/proc/<agent>/mem` or `/proc/<agent>/environ` of the Gate's agent. The result is the same with `kernel.yama.ptrace_scope` set to 0 and to 1, so Yama is not what refuses it.
`/proc/<agent>/maps` could be read. A stock non-dumpable `gpg-agent` refused it to the same uid in the same run. This shows the memory layout, not memory contents.
The test below also passes on the GitHub-hosted `ubuntu-24.04` runner with GnuPG 2.4.4. The comparison covers two kernels and one run of each agent by hand.

**Test.**
`real_namespace_the_agents_memory_is_closed_to_the_same_user` in `crates/gate/tests/namespace.rs` opens both files from the agent's parent, so Yama would allow it and only the non-dumpable flag refuses. CI runs it on the runner kernel with `SERENO_REQUIRE_SECURITY_TESTS=1`.

Decision needed only if that test fails on a supported kernel: keep the user namespace, drop it and rely on non-dumpable alone (the agent already has no filesystem socket path under `--supervised` fd passing), or use a separate uid.

## R2: X11 bind-mount requirement is moot

The spec asks for X11 bind mounts in the private namespace. Without `pivot_root` the agent sees the whole filesystem, so the requirement has no effect.
Decision needed: remove the requirement from the spec, or add `pivot_root` (which depends on R1).
