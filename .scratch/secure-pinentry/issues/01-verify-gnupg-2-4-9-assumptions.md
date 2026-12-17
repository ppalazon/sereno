# 01: Verify GnuPG 2.4.9 assumptions

**What to build:** Confirm the assumptions the design rests on, against GnuPG 2.4.9 and this host, and correct the spec where one is wrong.

**Blocked by:** None (can start immediately)

**Status:** resolved

- [x] A cache hit in gpg-agent never calls pinentry (source or trace).
- [x] Allowlist and OPTION names checked against the agent docs; confirm whether OPTION putenv exists.
- [x] A real ptrace attach to a non-dumpable same-user process is refused.
- [x] Keyboard grab together with KeePassXC auto-type (XTest) works.
- [x] Findings written down and the spec corrected where an assumption was wrong.

## Answer

All five checks are met. Evidence and per-command tables are in `.scratch/secure-pinentry/findings.md`; spec.md and design.md are corrected.
Headline corrections: `PKAUTH` does not exist in 2.4.9; `ttyname`/`ttytype`/`display`/`xauthority` must be answered `OK` and dropped (an `ERR` makes gpg fail) while `putenv` gets an unknown-option error.
The SSH socket cannot be disabled (only extra and browser can), and `PR_SET_DUMPABLE` cannot be set on the agent from outside (`execve` resets it; the agent sets it itself).
A keyboard grab blocks KeePassXC's hotkey, so the dialog needs a yield-grabs key; XRecord/XI2 still see grabbed keys.
The agent silently reuses the last passphrase for another key, `/proc/<pid>/exe` is unreadable for non-dumpable processes, and remaining cache time is not exposed.
