# 09: Lock out after three wrong PINs

**What to build:** Three wrong Access PIN attempts trigger a Lockout: the PIN is discarded, the cache is flushed and the user is notified.

**Blocked by:** 07 (Require the Access PIN from a second Requester)

**Status:** ready-for-agent

- [ ] After the third wrong PIN the Passphrase is needed again.
- [ ] A desktop notification is sent on Lockout.
- [ ] The PIN is also discarded when the Cached Key expires or the Gate stops.
