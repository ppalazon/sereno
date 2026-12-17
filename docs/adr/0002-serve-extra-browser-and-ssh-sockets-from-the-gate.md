# Serve the extra, browser and ssh sockets from the Gate against the standard agent socket

The **Gate** offers the extra, browser and ssh **Sockets** itself and relays every one of them to the agent's standard socket. For extra and browser it applies the restrictions of the agent's restricted mode in its own command policy. For ssh it parses the ssh-agent protocol, forwards only list and sign requests, and signs only with keys the agent lists as ssh keys. The agent's own extra, browser and ssh sockets are never exposed. One cache, one **Access PIN** record and one **Lockout** cover every **Socket**.

## Considered Options

- **Relay to the agent's own extra and browser sockets.** The agent would enforce its restrictions as well. Rejected: the agent keeps a separate passphrase cache per restricted level, `CLEAR_PASSPHRASE` is forbidden on restricted connections, and the Gate's link to the standard socket cannot see those caches. A **Lockout** could not flush them, and the Gate would read "not cached" for a key the agent holds unlocked, so the key could be used without the **Access PIN**.
- **Forward the ssh socket unfiltered.** Rejected: the agent's ssh handler does not check `sshcontrol` or `Use-for-ssh` before signing, so any key in the key store can sign attacker-chosen bytes if the client names its public key. An OpenPGP signing key could then produce a signature over a crafted digest. The ssh handler also imports keys (add identity) and an extension rewrites the environment the pinentry uses.
- **Keep the ssh socket unreachable.** The earlier position. Dropped because a user who authenticates with a GnuPG key needs the ssh socket, and an unguarded one is worse than a guarded one.

## Consequences

- Restricted-mode behaviour is the Gate's own table. A new GnuPG command is refused until someone classifies it, and the differential security tests against an unmodified agent fail until then.
- A remote client cannot use a key that a local program unlocked without proving the **Access PIN**, which is stricter than the agent's separate cache partitions.
- Keys marked `Remote-list` in their key file are not listed on the extra and browser **Sockets**, because the Gate cannot read that attribute and refuses `KEYINFO --list`.
