# Put a gate in front of the real gpg-agent

Use of a **Cached Key** is authorized by a **Gate** that owns the socket clients connect to and proxies to the unmodified `gpg-agent`. The Gate starts the agent itself in a private namespace, so a **Requester** cannot reach the agent's socket or read its memory directly, and the agent's lifetime is tied to the Gate's.

## Considered Options

- **Pinentry only.** Rejected: `gpg-agent` serves cached passphrases without calling pinentry, so a pinentry cannot gate each use unless the cache is disabled, which loses the cache the user wants.
- **Replacement agent.** Rejected: it would make this project own key parsing and private-key cryptography instead of reusing GnuPG's.
- **Separate system user for the agent.** Stronger isolation, but needs root setup and moves key storage out of the user's home. Left open as a later hardening step.

## Consequences

- The isolation depends on unprivileged user namespaces and non-dumpable processes. Without them the Gate does not protect against another program running as the same user.
- Restarting the Gate kills the agent and empties the cache, so the **Passphrase** is needed again.
