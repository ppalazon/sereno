# 04: Relay OpenPGP requests through the Gate to a private agent

**What to build:** Tracer bullet: the Gate owns the public OpenPGP socket, starts the real gpg-agent inside a private mount and user namespace, and proxies requests to it.

**Blocked by:** 02 (Build the Assuan protocol core), 03 (Add secure memory and process hardening)

**Status:** resolved

- [x] gpg --sign through the Gate works with an unprotected test key.
- [x] Only the OpenPGP socket is exposed; SSH, browser and extra sockets are disabled.
- [x] Killing the Gate kills the agent.
- [x] The Gate refuses to start when unprivileged user namespaces are unavailable.
- [x] Seam: the Gate's public Assuan socket, real gpg-agent 2.4.x behind it.

## Comments

From ticket 01 findings (findings.md §5, §1, §6): the SSH socket cannot be disabled (`S.gpg-agent.ssh` is always created), so it must stay unreachable inside the private namespace and the Gate home must never enable ssh keys; only `extra-socket none` and `browser-socket none` work.
Run the agent with `no-allow-loopback-pinentry` (and `disable-scdaemon`, `keep-display`).
`PR_SET_DUMPABLE` cannot be applied to the stock agent from outside: `execve` resets it and the agent sets it itself, so do not try to set it before exec.

## Answer

The Gate (`crates/gate`, library `sp_gate`) owns the public socket and relays Assuan through a `Policy` seam (`AllowAll` for now) to `gpg-agent --supervised`. The agent gets one inherited socket (`std`), so no SSH, extra or browser socket exists. Killing the Gate kills the agent (pdeathsig, SIGKILL).
**UNVERIFIED on this host:** the "real namespace" behaviours (socket hidden in the private mount namespace, kill-with-Gate under the real launcher, `gpg --sign` through the real launcher). User namespaces are unavailable here (`unshare` fails with ENOSPC), so `real_namespace_*` tests print SKIPPED.
Verified: the refusal path (the Gate refuses to start without user namespaces).
Verified with the test-only unisolated launcher: `gpg --sign` through the Gate, only one socket exposed, kill-with-Gate.
Open concerns are in `.scratch/secure-pinentry/open-risks.md` (R1, R2).
