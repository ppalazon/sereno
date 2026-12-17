# 03: Add secure memory and process hardening

**What to build:** Locked, zero-on-drop secret buffers; core dumps disabled; process marked non-dumpable.

**Blocked by:** None (can start immediately)

**Status:** resolved

- [x] Secret buffers are zeroed on drop and not swappable.
- [x] Test: a non-dumpable process refuses same-user /proc/<pid>/mem and environ reads.
- [x] Unsafe code is confined to this module and syscall wrappers.

## Answer

Merged `ticket/03-secmem` into `integration/secure-pinentry` (no-ff); fmt, clippy `-D warnings` and `cargo test --workspace` pass.
Verified zero-on-drop of `SecretBuf` and mlock of its pages (checked via `/proc/self/smaps` Locked).
Verified with `ptrace_scope=1`: a hardened child gets EACCES on `/proc/<pid>/mem` and `/proc/<pid>/environ` and EPERM on `PTRACE_ATTACH`; a non-hardened control child is readable/attachable.
Unsafe code lives only in `crates/secmem` (buffer and syscall wrappers).
