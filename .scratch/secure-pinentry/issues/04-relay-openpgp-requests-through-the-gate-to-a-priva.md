# 04: Relay OpenPGP requests through the Gate to a private agent

**What to build:** Tracer bullet: the Gate owns the public OpenPGP socket, starts the real gpg-agent inside a private mount and user namespace, and proxies requests to it.

**Blocked by:** 02 (Build the Assuan protocol core), 03 (Add secure memory and process hardening)

**Status:** ready-for-agent

- [ ] gpg --sign through the Gate works with an unprotected test key.
- [ ] Only the OpenPGP socket is exposed; SSH, browser and extra sockets are disabled.
- [ ] Killing the Gate kills the agent.
- [ ] The Gate refuses to start when unprivileged user namespaces are unavailable.
- [ ] Seam: the Gate's public Assuan socket, real gpg-agent 2.4.x behind it.
