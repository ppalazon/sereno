---
id: TASK-03
title: Add secure memory and process hardening
status: Done
assignee: []
created_date: '2026-12-17T13:01:01Z'
updated_date: '2026-12-17T13:42:15Z'
labels: []
milestone: m-0
dependencies: []
documentation:
  - backlog/docs/01-sereno/doc-01 - Sereno-spec.md
ordinal: 3000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Locked, zero-on-drop secret buffers; core dumps disabled; process marked non-dumpable.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Secret buffers are zeroed on drop and not swappable.
- [x] #2 Test: a non-dumpable process refuses same-user /proc/<pid>/mem and environ reads.
- [x] #3 Unsafe code is confined to this module and syscall wrappers.
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Merged `ticket/03-secmem` into `integration/sereno` (no-ff); fmt, clippy `-D warnings` and `cargo test --workspace` pass.
Verified zero-on-drop of `SecretBuf` and mlock of its pages (checked via `/proc/self/smaps` Locked).
Verified with `ptrace_scope=1`: a hardened child gets EACCES on `/proc/<pid>/mem` and `/proc/<pid>/environ` and EPERM on `PTRACE_ATTACH`; a non-hardened control child is readable/attachable.
Unsafe code lives only in `crates/secmem` (buffer and syscall wrappers).
<!-- SECTION:FINAL_SUMMARY:END -->
