---
id: doc-02
title: Sereno design and plan
type: specification
created_date: '2026-12-17T13:28:16Z'
updated_date: '2026-12-17T19:54:41Z'
---
# Sereno: design and plan

Terms follow `GLOSSARY.md`. The architecture decision is in `docs/adr/0001-gate-in-front-of-gpg-agent.md`.

## Goal

On X11, show the user who is asking for a private key and why, and require an **Access PIN** each time a different **Requester** wants to use a **Cached Key**.

## Threat model

- In scope: another process running as the same user; other X11 clients snooping keystrokes or the dialog.
- Out of scope: root or kernel attackers; physical access to an unlocked session; Wayland-native sessions.

## Components

| Component | Role |
|---|---|
| `gate` | Owns the public OpenPGP socket. Proxies to the real `gpg-agent`, which it starts in a private mount and user namespace. Holds **Access PINs** and **Access Sessions**. |
| `pinentry` | Spawned by the agent. Speaks Assuan, shows the **Passphrase** dialog, sends the pending **Access PIN** to the gate. |
| `dialog` | X11 UI library and helper. Collects the PIN under `seccomp`, with no filesystem or network access. |
| `assuan` | Strict Assuan parser and responder. No `libassuan` FFI. |
| `secmem` | Locked, zero-on-drop buffers; process hardening. |

## Behaviour

1. Cache miss: the agent calls pinentry. One dialog takes the **Passphrase** and the **Access PIN**, each entered once. The PIN goes to the gate as pending, tied to the keygrip.
2. The PIN becomes active only after the agent reports success for an operation on that key. A wrong passphrase discards it. The triggering **Requester** gets an **Access Session** automatically.
3. `PKSIGN` and `PKDECRYPT` from a **Requester** with no live **Access Session** prompt for the PIN.
4. A wrong PIN keeps the same PIN dialog open with the attempts left. Three wrong PIN attempts, in one dialog or across dialogs, cause **Lockout**: the PIN is discarded, the cache is flushed, a desktop notification is sent and the dialog closes.
5. **Requester** is the nearest ancestor of the connecting process that is neither a GnuPG client nor a forwarder, identified by PID, start time and executable path. The only forwarder is `git` (one short-lived process per signature), recognised by the resolved path of its executable in a system directory, never by process name or by the `comm` fallback; the dialog still shows it in the chain (`git ← bash ← kitty`). A `git` elsewhere, or with an unreadable executable, is an ordinary Requester. The dialog shows the chain. If the chain is broken, fall back to the connecting process and warn.
6. Restarting the gate kills the agent (`PR_SET_PDEATHSIG`), so the cache never outlives the PIN.

## Policies

- Timing, all configurable: cache `default-cache-ttl` = `max-cache-ttl` = 28800 s; **Access Session** idle expiry 5 min, hard cap 30 min; dialog timeout 60 s (counts as cancel, not a failed attempt).
- Command allowlist, default-deny:
  - Gated by PIN: `PKSIGN`, `PKDECRYPT` (`PKAUTH` does not exist in the 2.4.9 agent).
  - Passed through: `NOP`, `BYE`, `RESET`, `GETINFO version`, `HAVEKEY`, `KEYINFO`, `SIGKEY`, `SETKEY`, `SETHASH`, `SETKEYDESC`, `READKEY`.
  - `OPTION` filtered by option name. Pass `agent-awareness`, `lc-ctype`, `lc-messages`. Swallow with `OK` (clients treat an error as fatal): `ttyname`, `ttytype`, `display`, `xauthority`, `pinentry-user-data`, `allow-pinentry-notify`. Answer `putenv` with unknown-option `ERR`. Block `pinentry-mode` and unlisted names. Details: `doc-03`.
  - Blocked with `ERR`: `GET_PASSPHRASE`, `PRESET_PASSPHRASE`, `EXPORT_KEY`, `IMPORT_KEY`, `DELETE_KEY`, `KILLAGENT`, `RELOADAGENT`, and anything unlisted.
- `DISPLAY` and `XAUTHORITY` are fixed from the gate's own startup environment; client values are ignored. Without a usable X11 display, or on Wayland-only sessions, fail closed with an Assuan `ERR`.
- `S.gpg-agent` is always exposed. The extra, browser and ssh Sockets are opt-in flags, served by the Gate itself under the same Access PIN rules (ADR 0002, `doc-05`). The agent runs with `extra-socket none` and `browser-socket none`; its own ssh socket cannot be disabled and stays inside the private namespace, reached only through the Gate's ssh Socket.
- Dialog shows: **Requester** chain; key user ID, fingerprint and operation; the agent's `SETDESC` text labelled untrusted; cache time left; the **Verification Phrase** if enabled.
- Dialog placement: centred horizontally on the monitor holding the focused window (`_NET_ACTIVE_WINDOW`), else the pointer, else the whole screen; one third down. It cannot be moved while the grabs are held. The focused field shows a static text cursor.
- **Verification Phrase** is opt-in: `--verification-phrase=<command>` runs the command (no shell) at gate start, sanitizes the output to printable text of at most about 200 characters, and refuses to start if it fails. A fixed phrase comes only via `--verification-phrase-fd N`, never on the command line. It lives only in locked memory and reaches pinentry and the dialog over the private control socket.
- Paste, passphrase field only: Ctrl+V or Shift+Insert, `CLIPBOARD` only, `UTF8_STRING` or `STRING` only, reject `INCR`, wait at most about 1 s, delete the property immediately, cap at 256 bytes, reject control characters, show "Pasted N characters".
- Audit: every gate decision goes to the user journal, never including secrets.
- Supported GnuPG: 2.4.x and newer.

## Stack

Rust 1.100.1 (pinned in `mise.toml`). `x11rb` plus a small bundled-font rasterizer such as `fontdue`. No GTK, Qt or fontconfig. Own Assuan implementation, fuzzed.

## Implementation plan

Each step ships with tests and leaves the tree green.

1. **Scaffold.** Cargo workspace under `crates/` with packages `sereno-assuan`, `sereno-secmem`, `sereno-dialog`, `sereno-pinentry` and `sereno-gate` (the `sereno-` prefix avoids clashing with the system `pinentry` binary); `clippy` and `rustfmt` config; `unsafe` forbidden except in `secmem` and syscall wrappers.
2. **`assuan`.** Line parser and responder with percent-escaping, the pinentry command subset, and the proxy-side client. Fuzz target and malformed-input tests.
3. **`secmem`.** Locked, zero-on-drop buffers; `RLIMIT_CORE=0`; `PR_SET_DUMPABLE=0`. Test that a non-dumpable process refuses same-user `/proc/<pid>/mem` reads.
4. **`dialog`.** X11 window with keyboard and pointer grab, masked input, Requester and key info layout, paste policy, **Verification Phrase** line. Tested against a headless X server.
5. **`pinentry`.** Assuan server wiring `SETDESC`, `SETPROMPT`, `SETERROR`, `GETPIN`, `CONFIRM`, `MESSAGE`; two-field dialog; sends the pending PIN to the gate control socket.
6. **`gate` core.** Spawns the real agent in the private namespace (a `tmpfs` over its socket directory; the planned X11 bind mounts were not built, see `doc-04` R2), supervises it, proxies the OpenPGP socket with the allowlist and `OPTION` filter.
7. **Gate access control.** `SO_PEERCRED` plus `/proc` Requester resolution; **Access Sessions** with idle and hard expiry; pending-to-active PIN promotion; **Lockout** and notification; journal audit.
8. **Hardening.** `seccomp` for the dialog helper, then end-to-end tests with real `gpg` 2.4.x signing and decrypting through the gate.

## Verified early

All four early checks are done (ticket 01). Results, evidence and the agent settings they imply are in `doc-03`.

## Known limits

- Keys without a passphrase skip the **Access PIN**: the agent has no **Cached Key** for them, so the Gate forwards `PKSIGN` and `PKDECRYPT` unchecked. Only passphrase-protected keys are gated.
- Isolation is partial. The agent runs in a private user and mount namespace with a `tmpfs` over its socket directory only; there are no bind mounts and no `pivot_root`, so it sees the host file system. A same-user process outside the namespace may still read its memory (open risk R1, unresolved). The real-namespace tests are unverified on a host without user namespaces. See `doc-04`.
- Any X11 client can capture the screen, so a **Verification Phrase** shown once can be copied into a fake dialog.
- A keyboard grab does not hide keystrokes from `XRecord`, XInput2 raw events or `XQueryKeymap` polling.
- No screen-reader support.
- Later hardening option: run the agent under a separate system UID.
