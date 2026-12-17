# 07: Require the Access PIN from a second Requester

**What to build:** The first dialog also takes the Access PIN (entered once). It is pending, then active after the agent reports success for that key. A different Requester must then enter the PIN.

**Blocked by:** 05 (Enforce the Gate command policy), 06 (Unlock a protected key through the passphrase dialog)

**Status:** ready-for-agent

- [ ] The Requester is the nearest non-GnuPG-client ancestor, identified by PID, start time and executable path; a broken chain falls back to the connecting process.
- [ ] The PIN prompt runs in a separate helper process; the Gate does the comparison; the PIN lives only in locked memory.
- [ ] The program that triggered the first prompt gets an Access Session automatically.
- [ ] A wrong passphrase discards the pending PIN.
- [ ] Seam: the Gate's socket with a scripted dialog.
