# 05: Enforce the Gate command policy

**What to build:** Default-deny allowlist of Assuan commands, OPTION filtering by name, and a fixed DISPLAY and XAUTHORITY from the Gate's own environment.

**Blocked by:** 01 (Verify GnuPG 2.4.9 assumptions), 04 (Relay OpenPGP requests through the Gate to a private agent)

**Status:** ready-for-agent

- [ ] PKSIGN, PKDECRYPT and PKAUTH are marked as gated; listed harmless commands pass through.
- [ ] GET_PASSPHRASE, PRESET_PASSPHRASE, EXPORT_KEY, IMPORT_KEY, DELETE_KEY, KILLAGENT, RELOADAGENT and unlisted commands get an ERR.
- [ ] OPTION putenv, display, xauthority, ttyname, ttytype and unlisted names are blocked.
- [ ] A client-supplied DISPLAY or XAUTHORITY has no effect.
