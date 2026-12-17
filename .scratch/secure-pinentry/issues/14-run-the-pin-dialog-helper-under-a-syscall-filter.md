# 14: Run the PIN dialog helper under a syscall filter

**What to build:** The Gate's PIN-prompt helper process runs with a syscall filter and no filesystem or network access.

**Blocked by:** 06 (Unlock a protected key through the passphrase dialog), 07 (Require the Access PIN from a second Requester)

**Status:** ready-for-agent

- [ ] The helper still collects the PIN in the real session.
- [ ] A forbidden syscall or file open from the helper is blocked.
