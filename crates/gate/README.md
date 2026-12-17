# sereno-gate

The Gate owns the public OpenPGP socket and relays Assuan sessions to a private `gpg-agent` that it starts in a private user and mount namespace. Run `sereno-gate` with `GNUPGHOME` set (and `DISPLAY` on an X11 session: the Gate fixes `DISPLAY` and `XAUTHORITY` from its own environment and ignores a client's); The agent asks for passphrases through `sereno-pinentry`, which the Gate looks for next to its own binary (`--pinentry-program PATH` overrides); without one the Gate does not start, so the agent never falls back to another pinentry. It needs `XDG_RUNTIME_DIR` and fails with a clear error where unprivileged user namespaces are unavailable.

## Sockets

The OpenPGP socket (`gpgconf --list-dirs agent-socket`) is always offered. `--enable-extra-socket` also offers the extra socket (`agent-extra-socket`), for a remote `gpg` over a forwarded socket. It answers like the agent's restricted mode: environment options, key listings and everything but signing and decrypting are refused, and `GETINFO restricted` answers `OK`. Signing and decrypting go through the same Access PIN rules as on the OpenPGP socket, and an Access Session on one socket grants nothing on another. `--enable-browser-socket` offers the browser socket (`agent-browser-socket`) for tools that open it directly (`gpg` 2.4.9 never does); it answers exactly as the extra socket does, and the dialog and the journal name it as a web browser. The Gate refuses to start when another process listens on an enabled path, and removes a stale socket file. The agent never gets an extra or browser socket of its own.

`--enable-ssh-socket` offers the ssh socket (`agent-ssh-socket`), the path `SSH_AUTH_SOCK` points at. It speaks the ssh-agent protocol, which is binary: the Gate reads and writes whole frames with a size limit, and a malformed or oversize frame ends the connection and never reaches the agent. Only listing keys (message type 11) is forwarded, unchanged. Every other type, from 0 to 255, gets the one-byte `SSH_AGENT_FAILURE` and the connection stays open: adding, removing, locking and unlocking keys, and every extension including `ssh-env@gnupg.org`. A sign request (13) is among them until signing goes through the Access PIN. With the flag the agent gets its own ssh socket as a second named inherited socket (`LISTEN_FDNAMES=std:ssh`), created in its private namespace, so the Gate is the only way to it; without the flag the agent has none.

## Access PIN and Access Sessions

- **Requester.** Resolved when a client connects, from `SO_PEERCRED` and `/proc`: the nearest ancestor of the connecting process that is not a GnuPG client (`gpg`, `gpg-connect-agent`, ...). It is identified by PID, start time and executable path (the process name when `/proc/<pid>/exe` is unreadable). A chain that cannot be followed (unreadable or recycled ancestor, or the process manager that adopts orphans) falls back to the connecting process and is marked weak.
- **First unlock.** The agent's pinentry takes the Passphrase and the Access PIN in one dialog and sends the PIN to the Gate's control socket (`<runtime dir>/control`, mode 0600, path in the agent's environment as `SERENO_GATE_CONTROL`). The PIN is pending until the agent answers `OK` for that key; then it is active and the Requester that triggered the prompt gets an Access Session. An `ERR` discards it.
- **Later requests.** `PKSIGN` and `PKDECRYPT` from a Requester with no live session wait while the helper `sereno-pin-prompt` (a separate process, found next to `sereno-gate`; `--pin-prompt-program PATH` overrides) asks for the PIN. It writes each PIN to a pipe; the Gate compares it in locked memory in constant time and answers on the helper's stdin with a verdict that holds no secret. A wrong PIN keeps the same window open with the attempts left, until the third wrong PIN is a Lockout. A cancel or a timeout fails that request.
- **Same passphrase.** A key that shares the passphrase of the most recent unlock is covered by that unlock's PIN, because the agent unlocks it without a pinentry.
- **Control socket.** Same-user processes can reach the path, so the Gate accepts a PIN only from the pinentry that the agent started for a request in flight (its pid from the agent's `PINENTRY_LAUNCHED` inquiry, matched with `SO_PEERCRED`, and a child of the agent). Whether the namespace also hides the path from other processes is not verified on hosts without user namespaces.
- **Timing.** A PIN ends `cache_ttl` after the unlock (`AccessControl::cache_time_left` reports what remains). Sessions end after 5 minutes idle and 30 minutes in total (`SessionTimings`, with an injectable `Clock`).

## Test

```sh
cargo test -p sereno-gate
```

The tests use the real `gpg` and `gpg-agent` 2.4.x with a throwaway `GNUPGHOME`.

- `extra_socket.rs`: the extra socket, and the differential suite: the same scripted sessions on a stock `gpg-agent`'s extra socket and on the Gate's. A Gate answer more permissive than the reference's fails; a stricter one fails unless it is on the deviation list in that file. Every command of the reference's `HELP`, every `OPTION` and `GETINFO` name is tried, and a command the table does not classify fails the suite. The harness (`tests/common/differential.rs`) is generic over the Socket, so the browser and ssh sockets reuse it; the extra and browser sockets run one command table (`tests/common/restricted.rs`) from `extra_socket.rs` and `browser_socket.rs`. A missing prerequisite (`gpg-agent`, `Xvfb`, user namespaces) is a `SKIPPED:` line, and `SERENO_REQUIRE_SECURITY_TESTS=1` turns every skip into a failure.
- `ssh_socket.rs`: the ssh socket, with the same differential harness: every message type 0 to 255 (the sign request apart), malformed and oversize frames, each on the stock agent's ssh socket and on the Gate's, and `ssh-add` as a real client.
- `policy.rs`: the command policy against the real agent. It needs `Xvfb` (a gated request fails closed without a display) and prints `SKIPPED` without it.
- `prompter.rs`: the PIN prompt helper as a process (clean environment, exit statuses, deadline).
- The Access PIN rules against real agent, pinentry and helper are in `crates/pinentry/tests/access_pin.rs`.
- `relay.rs`, `lifetime.rs`: run everywhere. They start the agent without namespaces through `UnisolatedLauncher`, which exists only in builds with the `unisolated-agent` feature (enabled for `cargo test`, absent from the shipped binary).
- `namespace.rs`: the refusal tests run on hosts that block user namespaces; the `real_namespace_*` tests and `real_namespace_killing_the_gate_kills_the_agent` run on hosts that allow them. A test that cannot run prints `SKIPPED: ...` straight to stderr, visible without `--nocapture`.
