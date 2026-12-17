# 03: Add secure memory and process hardening

**What to build:** Locked, zero-on-drop secret buffers; core dumps disabled; process marked non-dumpable.

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

- [ ] Secret buffers are zeroed on drop and not swappable.
- [ ] Test: a non-dumpable process refuses same-user /proc/<pid>/mem and environ reads.
- [ ] Unsafe code is confined to this module and syscall wrappers.
