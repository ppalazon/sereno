# 06: Unlock a protected key through the passphrase dialog

**What to build:** The agent spawns the new pinentry, which shows an X11 dialog and returns the Passphrase; a protected key then works through the Gate.

**Blocked by:** 04 (Relay OpenPGP requests through the Gate to a private agent)

**Status:** ready-for-agent

- [ ] The dialog grabs keyboard and pointer, masks input and never echoes secrets.
- [ ] 60 s with no input counts as a cancel, not a failed attempt; cancel gives gpg a clean error.
- [ ] No usable X11 display, or a Wayland-only session, fails closed with an Assuan error.
- [ ] Seams: pinentry over stdio Assuan with a scripted prompt provider; the dialog under a headless X server.
