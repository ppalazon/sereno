---
id: doc-01
title: Sereno spec
type: specification
created_date: '2026-12-17T13:28:16Z'
updated_date: '2026-12-17T19:54:41Z'
---
Status: ready-for-agent

# Sereno

Terms follow `GLOSSARY.md`. The architecture decision is `docs/adr/0001-gate-in-front-of-gpg-agent.md`. The full design and build order are in `doc-02`.

## Problem Statement

I use GnuPG with a long cache lifetime so I'm not asked for my **Passphrase** all day. The cost is that once a key is cached, any program running as my user can ask `gpg-agent` to sign or decrypt with it, silently. A compromised package, a script or a malicious editor plugin gets the same access as the program I meant to use. The stock pinentry dialogs also tell me little about who is asking and why. On X11, any client can read keystrokes or draw a fake prompt, and a client can even point the prompt at a different X server.

## Solution

A replacement for the pinentry-and-agent front end that keeps GnuPG's own agent and cache, and adds a **Gate** in front of it.

- The first time a key is needed, one dialog asks for the **Passphrase** and a four-digit **Access PIN**. The dialog says which program wants the key, what operation is requested, and which key.
- While the key stays cached, every different program that wants to use it must enter the **Access PIN**. Once it does, it has an **Access Session** and isn't asked again until it goes idle.
- A wrong PIN keeps the same dialog open, says how many attempts are left and waits for the next try. The third wrong PIN triggers a **Lockout**: the cached key is dropped and the **Passphrase** is needed again.
- Other programs running as my user cannot reach the real agent or read its memory around the Gate.
- The dialog protects my typing with keyboard grabs, never echoes secrets, and can show a **Verification Phrase** I opted into so I can tell it is the real one.

## User Stories

1. As a GnuPG user, I want to be asked for the **Passphrase** and an **Access PIN** in one dialog the first time a key is needed, so that cached use is protected from the start.
2. As a GnuPG user, I want to type the **Access PIN** only once when setting it, so that setting it is quick, and I accept that a typo means a **Lockout** and re-entering the **Passphrase**.
3. As a GnuPG user, I want a different program that uses my **Cached Key** to be asked for the **Access PIN**, so that malware cannot use my key silently.
4. As a GnuPG user, I want the dialog to name the **Requester** and show its parent chain (for example `git ← bash ← kitty`), so that I can see who is really asking.
5. As a GnuPG user, I want the dialog to show the key's user ID, its fingerprint and whether it is a sign or a decrypt, so that I know what I am approving.
6. As a GnuPG user, I want the agent's own description text shown but labelled as untrusted, so that a program cannot pass off its text as the Gate's.
7. As a GnuPG user, I want to see how long the cache will last, so that I know when the **Passphrase** will be needed again.
8. As a GnuPG user, I want my **Access Session** to cover repeated `gpg` runs from the same parent program (for example several `git commit -S` in a row), so that I am not asked per invocation.
9. As a GnuPG user, I want an **Access Session** to end after 5 minutes idle and after 30 minutes regardless of activity, so that a forgotten approval does not last.
10. As a GnuPG user, I want three wrong PIN attempts to cause a **Lockout**, so that the PIN cannot be guessed.
11. As a GnuPG user, I want a desktop notification when a **Lockout** happens, so that I notice someone guessing.
12. As a GnuPG user, I want the **Access PIN** discarded when the **Cached Key** expires or the Gate stops, so that no PIN outlives its key.
13. As a GnuPG user, I want a wrong **Passphrase** to discard the pending PIN, so that a failed unlock leaves nothing behind.
14. As a GnuPG user, I want the program that triggered the first prompt to get an **Access Session** automatically, so that I am not asked twice in a row for the same action.
15. As a GnuPG user, I want a dialog with no input for 60 seconds to count as a cancel, not a failed PIN attempt, so that walking away does not lock me out.
16. As a GnuPG user, I want a `gpg` request to fail cleanly with a clear error when I cancel the dialog, so that scripts fail predictably.
17. As a GnuPG user, I want to paste my **Passphrase** from KeePassXC into the dialog, so that I can use a long generated passphrase.
18. As a GnuPG user, I want paste to work only in the **Passphrase** field and only on an explicit Ctrl+V or Shift+Insert, so that nothing is pasted by accident or from selected text.
19. As a GnuPG user, I want the dialog to show "Pasted N characters" without echoing the text, so that I know the paste worked.
20. As a GnuPG user, I want KeePassXC auto-type to work with the dialog, so that I do not have to use the clipboard at all.
21. As a security-conscious user, I want the dialog to grab the keyboard and pointer while it is open, so that other X11 clients cannot receive my keystrokes through normal X11 event delivery (the grab does not stop `XRecord`, XInput2 raw events or key-state polling; see Out of Scope).
22. As a security-conscious user, I want the dialog to ignore the `DISPLAY` and `XAUTHORITY` that a client sends, so that malware cannot redirect the prompt to its own X server.
23. As a security-conscious user, I want the dialog to refuse to run without a usable X11 display or on a Wayland-only session, so that it never falls back to something weaker.
24. As a security-conscious user, I want an opt-in **Verification Phrase** chosen when the Gate starts (for example from `fortune`), so that I can tell the real dialog from a fake one.
25. As a security-conscious user, I want the **Verification Phrase** never to appear on a command line, in a file or in the environment, so that other local processes cannot read it.
26. As a security-conscious user, I want the Gate to refuse to start if I opted into a **Verification Phrase** and the command fails, so that a silent fallback does not hide a problem.
27. As a security-conscious user, I want the Gate to start the real agent in a private namespace, so that other programs cannot connect to it directly.
28. As a security-conscious user, I want the Gate and the agent to be non-dumpable, so that other programs running as me cannot read their memory.
29. As a security-conscious user, I want secrets held in locked, zero-on-drop memory and core dumps disabled, so that they do not reach swap or disk.
30. As a security-conscious user, I want the agent killed when the Gate exits, so that a cache never outlives the PIN that protects it.
31. As a security-conscious user, I want the OpenPGP socket always served and the extra, browser and ssh sockets served only when I enable them, so that no unguarded door remains.
32. As a security-conscious user, I want the Gate to allow only a known list of agent commands, so that unknown commands cannot be used to get at secrets.
33. As a security-conscious user, I want `GET_PASSPHRASE`, `PRESET_PASSPHRASE`, `EXPORT_KEY`, `IMPORT_KEY`, `DELETE_KEY`, `KILLAGENT` and `RELOADAGENT` blocked, so that a program cannot read, plant or destroy cached secrets.
34. As a security-conscious user, I want `OPTION` names checked against an allowlist, with `putenv`, `display`, `xauthority`, `ttyname` and `ttytype` blocked, so that clients cannot inject environment into the agent or pinentry.
35. As a security-conscious user, I want the Gate to resolve the **Requester** from operating-system data, not from anything the client says, so that a program cannot claim to be someone else.
36. As a security-conscious user, I want a PID plus start time plus executable path to identify the **Requester**, so that a reused PID cannot inherit someone else's **Access Session**.
37. As a security-conscious user, I want a visible warning when the parent chain is broken and I fall back to the connecting process, so that I know the identity is weaker.
38. As a security-conscious user, I want the PIN checked only inside the Gate and never stored on disk, so that its 10,000 values cannot be brute-forced offline.
39. As a security-conscious user, I want the dialog to render in a small separate process under a syscall filter with no filesystem or network access, so that a bug in X11 parsing cannot reach the PIN comparison or the cache.
40. As a security-conscious user, I want malformed or oversized Assuan input rejected, so that the parser cannot be used to crash or confuse the Gate.
41. As a user, I want my existing `gpg`, `git` and Thunderbird setup to keep working through the standard agent socket, so that I do not change my tools.
42. As a user, I want a pinentry that works with GnuPG 2.4.x and newer, so that it fits what I have installed.
43. As a user, I want the Gate to work with the stock `gpg-agent` unmodified, so that GnuPG's own updates and fixes keep applying.
44. As an administrator, I want every Gate decision (allowed, denied, **Lockout**, blocked command, paste) written to the user journal without secrets, so that I can audit what happened.
45. As an administrator, I want the cache lifetime, **Access Session** expiry and dialog timeout to be configurable, so that I can match my policy.
46. As a maintainer, I want a clear refusal when unprivileged user namespaces are unavailable, so that the Gate never runs without its isolation.
47. As a maintainer, I want unfinished components to fail closed, so that a half-built install never approves anything.
48. As a GnuPG user, I want a wrong **Access PIN** to keep the same dialog open and show how many attempts are left, so that a typo does not make me run the command again. The helper never learns the PIN and only hears a verdict from the Gate.
49. As a user with several monitors, I want the dialog to open on the monitor that has my attention, so that it never straddles two monitors and I do not have to look for it. I cannot move it, because the grabs also stop the window manager from seeing the pointer.
50. As a user, I want a text cursor in the focused field, so that I can see where my typing goes.

## Implementation Decisions

- **Components.** Five modules, as described in ADR 0001 and the design doc:
  - `gate`: public OpenPGP socket, supervision of the real agent, command policy, **Requester** resolution, **Access PIN** and **Access Session** state, **Lockout**, audit log.
  - `pinentry`: Assuan server spawned by the agent; shows the **Passphrase** dialog; sends the pending **Access PIN** to the Gate.
  - `dialog`: X11 window and input handling, used by `pinentry` and by the Gate's PIN-prompt helper process.
  - `assuan`: strict parser and responder, used by all three programs.
  - `secmem`: locked, zero-on-drop buffers and process hardening; the only module allowed to use `unsafe` beyond syscall wrappers.
- **Isolation (ADR 0001 and Q2′).** As implemented: the Gate starts the real agent in a private user and mount namespace, and mounts a `tmpfs` over the agent's socket directory inside it, so no path on the host leads to the agent's socket; the Gate reaches the socket through a directory descriptor. The agent also gets only that one listening socket (`--supervised`). The Gate marks itself non-dumpable. `execve` resets the flag, so it cannot be set on the agent from outside; the stock 2.4.9 agent sets it on itself at startup (verified). The agent is bound to the Gate's lifetime. If unprivileged user namespaces are unavailable, the Gate refuses to start. **Not implemented:** no bind mounts and no `pivot_root`, so the agent sees the whole host file system, and `DISPLAY` and `XAUTHORITY` reach it through its environment, not through bind mounts (open risk R2; the earlier plan to bind-mount the X11 socket directory and the Xauthority cookie is dropped for now). **Not verified:** open risk R1, that a same-user process outside the namespace can read the namespaced agent's memory because the namespace's owner holds all capabilities in it, is unresolved. The tests that start the agent in real namespaces skip on a host that refuses unprivileged user namespaces; nothing here claims they passed. A separate system user for the agent is a later hardening step.
- **PIN lifecycle.** The **Access PIN** is entered once, alongside the **Passphrase**. The pinentry sends it to the Gate over a control socket inside the namespace, tied to the key's keygrip, as *pending*. It becomes active only when the Gate sees the agent's final `OK` for a `PKSIGN` or `PKDECRYPT` on that key. The agent also silently retries the most recently entered **Passphrase** for another key (for example the encryption subkey after the signing subkey), so a key can unlock with no pinentry launch. A key with no PIN of its own is therefore covered by the active PIN of the most recent unlock; the Gate asks for that PIN before forwarding the request. A wrong **Passphrase** or a **Lockout** discards it. A **Lockout** also flushes the cache. The PIN lives only in the Gate's locked memory.
- **Access Sessions.** Scoped to the **Requester**: the nearest ancestor of the connecting process that is neither a GnuPG client nor a forwarder. A forwarder is `git`, which starts one `gpg` per signature and ends with it; the program that ran `git` is the Requester and the dialog still shows `git` in the chain. A forwarder is recognised only by the resolved path of its executable in a system directory (`/usr/bin/git` and a few more), never by process name, because any program can set its own name or run from a copy called `git`. A `git` at another path, or with an unreadable executable, is an ordinary program and its own Requester (one more prompt, never less protection). GnuPG clients are matched by executable name, and by process name when the path is unreadable, which `gpg` causes by making itself non-dumpable. The Requester is identified by PID, start time and executable path, resolved from `SO_PEERCRED` and the process table. `/proc/<pid>/exe` is unreadable for non-dumpable same-user processes; the Gate then falls back to PID, start time and `comm`, and the dialog warns. The first program to trigger the passphrase prompt gets a session automatically. Defaults: 5 min idle expiry, 30 min hard cap, 60 s dialog timeout counted as cancel. All configurable.
- **Command policy (default-deny).**
  - Gated by PIN: `PKSIGN`, `PKDECRYPT`. (`PKAUTH` does not exist in the 2.4.9 agent.) A positional argument (a cache nonce) is rejected.
  - Passed through: `NOP`, `BYE`, `RESET`, `GETINFO version`, `HAVEKEY`, `KEYINFO`, `SIGKEY`, `SETKEY`, `SETHASH`, `SETKEYDESC`, `READKEY`, plus the client's `END` and `CAN` lines while an `INQUIRE` is open.
  - `OPTION` filtered by name. Passed: `agent-awareness`, `lc-ctype`, `lc-messages`. Swallowed with `OK` and not forwarded (a client such as `gpg` treats an error on these as fatal): `ttyname`, `ttytype`, `display`, `xauthority`, `pinentry-user-data`, `allow-pinentry-notify`. `putenv` is answered `ERR` unknown option, which `gpg` tolerates. Blocked: `pinentry-mode` (loopback would let a client unlock without the Gate), `use-cache-for-signing`, `cache-ttl-opt-preset`, `s2k-count`, `pretend-request-origin`, `ephemeral` and unlisted names.
  - Blocked with an error: every other command, notably `GET_PASSPHRASE`, `PRESET_PASSPHRASE`, `CLEAR_PASSPHRASE`, `EXPORT_KEY`, `IMPORT_KEY`, `DELETE_KEY`, `GENKEY`, `PASSWD`, `GET_CONFIRMATION`, `SCD`, `KEYATTR`, `UPDATESTARTUPTTY`, `GETVAL`, `PUTVAL`, `KILLAGENT`, `RELOADAGENT`, `INPUT`, `OUTPUT`. `GETINFO` subcommands other than `version` are blocked. The full per-command table and the verified agent settings are in `doc-03`.
  - Checked against the 2.4.9 agent source and behaviour (ticket 01).
- **Display handling.** The Gate fixes `DISPLAY` and `XAUTHORITY` from its own startup environment and ignores the client's values. The agent is started with those two variables in its environment and `keep-display` in `gpg-agent.conf`; otherwise it strips `DISPLAY` from its own environment. With no usable X11 display, or on a Wayland-only session, it answers with an Assuan error. X11 only; XWayland offers weaker protection.
- **Dialog contents.** **Requester** chain; key user ID, fingerprint and operation; the agent's description text labelled untrusted; cache time left; the **Verification Phrase** if enabled. The window opens centred horizontally on the monitor that holds the focused window (`_NET_ACTIVE_WINDOW`), else the pointer, else the whole screen (RandR 1.5 reports the monitors), and at one third of its height; it is not movable while the grabs are held. The focused field shows a static text cursor after its last dot; its position depends only on the number of characters typed. The agent cannot report the time left (`KEYINFO` only reports cached or not), so the Gate tracks the cache start time itself. The dialog ignores key events with the `send_event` flag set (`XSendEvent` delivers them to a grabbing window). A user-triggered "yield grabs" key (for example F2) releases the keyboard and pointer grabs for a bounded time so KeePassXC's global auto-type hotkey can fire, then re-grabs; while a grab is held that hotkey never reaches KeePassXC.
- **Verification Phrase.** Opt-in at Gate start. A command (for example `fortune`) is run by the Gate itself with no shell; the output is sanitized to printable text of about 200 characters or less; failure to run it stops the Gate. A fixed phrase is accepted only through an inherited file descriptor, never on the command line. It lives only in locked memory and reaches pinentry and the dialog over the private control socket. A screen capture by any X11 client can still copy a displayed phrase; this limit is documented.
- **Paste.** Passphrase field only; Ctrl+V or Shift+Insert only; `CLIPBOARD` only; text types only; no incremental transfers; at most about 1 s wait for the owner; the transfer property is deleted immediately; cap 256 bytes; control characters rejected; feedback "Pasted N characters".
- **Process split.** The PIN prompt that the Gate triggers runs as a separate helper process under a syscall filter with no filesystem or network access. It sends the typed PIN to the Gate over a pipe; the Gate does the comparison.
- **Sockets.** The OpenPGP socket is always served. The extra, browser and ssh Sockets are opt-in (`--enable-extra-socket`, `--enable-browser-socket`, `--enable-ssh-socket`; off by default). The Gate serves them itself under the same Access PIN rules (ADR 0002, `doc-05`). The agent still runs with `extra-socket none` and `browser-socket none`. Its own ssh socket cannot be disabled in 2.4.9; it exists only in its private namespace and is reached only through the Gate's ssh Socket. The agent also runs with `disable-scdaemon` and `no-allow-loopback-pinentry`.
- **Audit.** Every decision goes to the user journal with no secrets. A **Lockout** also sends a desktop notification.
- **Stack.** Rust 1.100.1 pinned in `mise.toml`; `x11rb` for X11; a small bundled-font rasterizer for text; own Assuan implementation with no `libassuan` binding; no toolkit, fontconfig or input-method code. GnuPG 2.4.x and newer.
- **Build order** is in `doc-02` (steps 1 to 8). Step 1, the workspace, is done.

## Testing Decisions

- **What makes a good test.** It drives a program through its external interface (a socket, stdio or a window) and asserts only on what a **Requester** or the user can observe: which Assuan reply came back, whether a dialog opened, what the journal recorded. It does not assert on internal state, struct layout or call order.
- **Seam 1, the Gate's public Assuan socket (primary).** A scripted Assuan client talks to the real Gate with a real `gpg-agent` 2.4.x behind it and a scripted dialog standing in for the user. Cases: first-use prompt; PIN required for a second **Requester**; **Access Session** idle and hard expiry; **Lockout** after three wrong PINs and cache flush; wrong **Passphrase** discards the pending PIN; blocked and unlisted commands and `OPTION` names; `DISPLAY` and `XAUTHORITY` from the client ignored; the agent dies when the Gate dies; refusal when user namespaces are unavailable. A small number of smoke tests use real `gpg`.
- **Seam 2, the pinentry binary over stdio Assuan.** A scripted Assuan peer sends `SETDESC`, `SETPROMPT`, `SETERROR`, `GETPIN`, `CONFIRM` and `MESSAGE` and reads the replies, with a scripted prompt provider instead of a window. Cases: reply shapes and error codes; hostile or oversized input; the pending PIN reaching the control socket; the **Verification Phrase** reaching the dialog.
- **Seam 3, the X11 dialog under a headless X server.** Used only for behaviour that needs X11: keyboard and pointer grab, masked input, paste policy (target types, size cap, control characters, `INCR` rejection, property deleted), dialog timeout, and the unmistakable layout. Tests inject real key events.
- **Parser tests** are inputs to seams 1 and 2: property-based and fuzz inputs, not a fourth seam. Malformed input must produce an error, never a panic.
- **Prior art.** None; the repository is empty. The `secmem` hardening test (a non-dumpable process refuses same-user reads of its memory) was prototyped manually and worked in a sandbox.
- **Verified early (ticket 01):** all four items are verified; results and corrections are in `doc-03`.

## Out of Scope

- Wayland-native sessions and Wayland-only clipboard or input handling.
- Defence against root, kernel attackers or physical access to an unlocked session.
- Adding keys over the ssh Socket and `Remote-list` listing. The opt-in extra, browser and ssh Sockets are specified in `doc-05`.
- Smart cards and hardware tokens.
- A replacement for `gpg-agent` or any key parsing or private-key cryptography.
- Screen-reader and accessibility support.
- Running the agent under a separate system user (later hardening).
- Keys without a passphrase. The agent has no Cached Key for them: it never asks for a passphrase and never caches anything. The Gate forwards `PKSIGN` and `PKDECRYPT` for such a key without the **Access PIN**, so any program of the user can use it. Only passphrase-protected keys are gated.
- Protection from screen capture by other X11 clients.
- Protection from keystroke capture through `XRecord`, XInput2 raw events and `XQueryKeymap` polling; a keyboard grab does not stop them.
- GnuPG versions older than 2.4.

## Further Notes

- The agent's `KEYINFO` says whether a key is protected. The Gate gates only protected keys; see Out of Scope for keys without a passphrase.
- The design doc in this directory holds the architecture diagram, timing defaults and the eight-step build order.
- The clipboard exposes anything KeePassXC puts on it to every X11 client until it is cleared. Pasting does not add exposure beyond that.
- The Rust toolchain on a host managed by `mise` may need `RUSTUP_TOOLCHAIN=1.100.1` when `mise` cannot isolate rustup proxies; this is a host setup detail, not a product requirement.
