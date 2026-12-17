# 01: Verify GnuPG 2.4.9 assumptions

**What to build:** Confirm the assumptions the design rests on, against GnuPG 2.4.9 and this host, and correct the spec where one is wrong.

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

- [ ] A cache hit in gpg-agent never calls pinentry (source or trace).
- [ ] Allowlist and OPTION names checked against the agent docs; confirm whether OPTION putenv exists.
- [ ] A real ptrace attach to a non-dumpable same-user process is refused.
- [ ] Keyboard grab together with KeePassXC auto-type (XTest) works.
- [ ] Findings written down and the spec corrected where an assumption was wrong.
