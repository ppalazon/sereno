# 13: Write an audit journal

**What to build:** Every Gate decision (allowed, denied, Lockout, blocked command, paste) goes to the user journal without secrets.

**Blocked by:** 05 (Enforce the Gate command policy), 09 (Lock out after three wrong PINs)

**Status:** ready-for-agent

- [ ] Each decision type produces a journal entry.
- [ ] No Passphrase, PIN or phrase ever appears in a log line.
