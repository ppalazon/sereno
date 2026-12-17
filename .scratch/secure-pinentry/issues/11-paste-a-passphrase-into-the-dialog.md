# 11: Paste a passphrase into the dialog

**What to build:** Paste into the passphrase field only, under the paste policy from the spec.

**Blocked by:** 06 (Unlock a protected key through the passphrase dialog)

**Status:** ready-for-agent

- [ ] Only Ctrl+V or Shift+Insert triggers it; CLIPBOARD only; text types only; INCR rejected; about 1 s owner wait.
- [ ] 256-byte cap; control characters rejected; property deleted right after reading.
- [ ] The dialog shows 'Pasted N characters' and never the text.
- [ ] Seam: the dialog under a headless X server.
