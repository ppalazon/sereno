---
id: doc-03
title: 'Sereno findings: GnuPG 2.4.9 and host assumptions'
type: other
created_date: '2026-12-17T13:28:16Z'
updated_date: '2026-12-17T13:42:04Z'
---
# Findings: GnuPG 2.4.9 and host assumptions (ticket 01)

Host: gpg/gpg-agent 2.4.9, libgcrypt 1.12.5, Linux 7.3.7, Yama `ptrace_scope=1`, Xvfb 21.1, KeePassXC 2.8.0. Agent source read at tag `gnupg-2.4.9` (`agent/command.c`, `findkey.c`, `call-pinentry.c`, `cache.c`, `gpg-agent.c`, `common/asshelp.c`, `common/session-env.c`). Every behaviour below was also run against the real agent with a throwaway `GNUPGHOME`, a passphrase-protected RSA key plus encryption subkey, and a logging pinentry. Test scripts are in `/tmp/sereno-notes/evidence-01/` (not in the repo).

Notation: `C>` is client to agent, `A>` is agent to client.

## Summary of corrections to doc-01 and doc-02

| # | Assumption | Result | Fix applied |
|---|---|---|---|
| 1 | `PKAUTH` is a gated command | Does not exist: `ERR 67109139 Unknown IPC command`. | Removed from spec and design. Tickets 04/05 still say it. |
| 2 | Block `ttyname`, `ttytype`, `display`, `xauthority` with an error | `gpg` aborts on an error to these (fatal in `asshelp.c`). The Gate must answer `OK` and discard them. | Spec command policy and design rewritten. |
| 3 | `putenv` blocked | `putenv` exists, accepts 14 names (DISPLAY, XAUTHORITY, WAYLAND_DISPLAY, DBUS_SESSION_BUS_ADDRESS, ...) that reach the pinentry. Answer `ERR` unknown option; `gpg` tolerates only that code. | Same. |
| 4 | PIN tied to the keygrip | The agent silently reuses the last entered passphrase for another key; no pinentry runs. | Spec PIN lifecycle. |
| 5 | Keyboard grab hides keystrokes from other clients | Only from normal delivery. `XRecord`, XI2 raw events and `XQueryKeymap` still see every key. | Story 21, Out of Scope, Known limits. |
| 6 | KeePassXC auto-type works with the dialog | XTest typing reaches a grabbing window, but the global hotkey never fires while a grab is held. | Spec dialog contents: yield-grabs key. |
| 7 | SSH, browser and extra sockets are disabled | Extra and browser can be disabled (`none`). The SSH socket cannot; it always listens. | Spec Sockets, design. |
| 8 | Agent marked non-dumpable by the Gate | `execve` resets the flag. The agent sets it itself (verified with strace). | Spec Isolation. |
| 9 | Requester exe path always readable | `readlink /proc/<pid>/exe` is `EACCES` for non-dumpable same-user processes. | Spec Access Sessions. |
| 10 | Cache time left is available | The agent does not report it (`KEYINFO` has a cached flag only). | Spec dialog contents. |

## 1. A cache hit never calls pinentry

Source: `findkey.c: unprotect()` (line 817). Order: cache nonce, then `agent_get_cache(hexgrip, cache_mode)` and return on a hit; only on a miss is `agent_askpin()` reached (line 959).

Trace (fresh agent; logging pinentry writes `START` per launch):

```
sign #1 (cold)    -> pinentry START count: 1
sign #2 (cached)  -> pinentry START count: 1
decrypt (subkey)  -> pinentry START count: 1      (see silent reuse below)
```

`strace -f -e trace=execve` on the agent: 3 execs in total (agent, scdaemon, one pinentry) across all four operations.

Two other ways a key unlocks without a pinentry, both relevant to the Gate:

1. Silent reuse (`findkey.c` lines 876-909): on a miss in normal mode the agent tries the last stored passphrase (`agent_get_cache(NULL)`). Verified: sign with main key (grip `D1B1...`) prompts; decrypt with the subkey (grip `1C94...`, same passphrase) does not. `KEYINFO` of the subkey stays `-` (not cached) and every use re-succeeds silently while the first entry lives.
2. Loopback: `OPTION pinentry-mode=loopback` then `PKSIGN` gives `INQUIRE PASSPHRASE`; a client that knows the passphrase unlocks and fills the cache with no pinentry (verified, 0 launches, `KEYINFO ... 1`). Default config allows loopback (docs: "Allow is the default"). With `no-allow-loopback-pinentry` the option answers `ERR 67108924 Not supported`.

Cache timing (`cache.c`): `default-cache-ttl` is sliding (`accessed + ttl`), `max-cache-ttl` is absolute from `created`. With both 28800 the key expires 28800 s after the entry was created. `KEYINFO <grip>` field 6 is `1` while cached; its TTL field stays `-` for normal keys, so remaining time is not available. The Gate tracks the start itself and can poll `KEYINFO` to see expiry. The cache key includes the connection's restricted flag (`cache.c:65`), so use one socket type consistently.

Flushing for Lockout, all verified (next sign launched pinentry again):

- `CLEAR_PASSPHRASE --mode=normal <grip>`: per key. Launches a pinentry and sends it `CLEARPASSPHRASE n/<grip>`; the pinentry must answer `OK` (logged: `< CLEARPASSPHRASE n/D1B1...`, `> OK`, `< BYE`). Ticket 05 must implement that command.
- `RELOADAGENT` or `SIGHUP` to the agent: flush all keys, no pinentry launched. Do not use it from the Gate: `RELOADAGENT` re-reads the config and drops the command line, so the stock pinentry ran afterwards (found in ticket 07). Use `CLEAR_PASSPHRASE` per key (`AgentLink::clear_passphrase`); it also clears the agent's "last passphrase", so a key sharing that passphrase needs a pinentry again.

## 2. Allowlist and OPTION names

Full 2.4.9 `HELP` output (agent), with recommendation per command. "Block" returns `ERR 67109115 Forbidden`.

| Command | Seen from real clients | Recommendation |
|---|---|---|
| `NOP`, `BYE`, `RESET` | RESET before every operation | Pass. |
| `END`, `CAN` | `END` answers `INQUIRE CIPHERTEXT` and `PINENTRY_LAUNCHED` | Pass only inside an open inquiry. `END`/`CANCEL`/`AUTH` otherwise answer `ERR Not implemented`. |
| `OPTION` | see below | Filter by name. |
| `GETINFO` | `GETINFO version` | Pass `version` only. `getenv NAME` returns the agent's environment, `std_session_env`, `pid`, `socket_name` leak details: block. |
| `HAVEKEY` (`--list=1000` returns raw grips), `KEYINFO <grip>`, `READKEY` | `gpg -K`, signing | Pass. |
| `SIGKEY`, `SETKEY` | sign / decrypt | Pass. Both are the same handler (`cmd_sigkey`) and set the keygrip (below). |
| `SETKEYDESC`, `SETHASH` | sign / decrypt | Pass. |
| `PKSIGN`, `PKDECRYPT` | yes | Gate. Reject a positional argument on `PKSIGN` (a cache nonce unlocks without pinentry). |
| `SCD ...` | `gpg` sends `SCD SERIALNO` before decrypt and in `--card-status` | Answer an error; `gpg` tolerates it (verified). Run the agent with `disable-scdaemon` (then `ERR 67108924 Not supported`). |
| `GENKEY`, `PASSWD`, `IMPORT_KEY`, `EXPORT_KEY`, `DELETE_KEY`, `KEYATTR`, `KEYTOCARD`, `KEYTOTPM` | key management | Block (`KEYATTR` rewrites key metadata, e.g. `Confirm`/`Use-for-ssh`). |
| `GET_PASSPHRASE`, `PRESET_PASSPHRASE`, `CLEAR_PASSPHRASE` | no | Block. `PRESET` is already off by default (`no --allow-preset-passphrase`). `GET_PASSPHRASE` cannot read normal-mode key entries (`No data`) but pops a pinentry with client text. `CLEAR_PASSPHRASE` is for the Gate only. |
| `GET_CONFIRMATION` | no | Block. It pops a pinentry confirm with client text (verified `OK`). |
| `GET_SECRET`, `PUT_SECRET`, `GETVAL`, `PUTVAL`, `KEYWRAP_KEY` | no | Block. `PUTVAL`/`GETVAL` is a client-writable store (verified). |
| `UPDATESTARTUPTTY` | no | Block: it copies this connection's session env (`OPTION display`) into the agent's startup env for all later connections. |
| `KILLAGENT`, `RELOADAGENT` | no | Block (the Gate flushes itself). |
| `ISTRUSTED`, `LISTTRUSTED`, `MARKTRUSTED`, `LEARN` | S/MIME only | Block. |
| `GETEVENTCOUNTER`, `INPUT`, `OUTPUT`, `HELP` | no | Block. `INPUT FD=` / `OUTPUT FD=` answer `OK` and imply fd passing the Gate does not proxy. |
| anything else | | `ERR 67109139 Unknown IPC command` is what the agent returns; the Gate returns its own error. |

`OPTION` names in 2.4.9 (`option_handler`, exactly 16). Docs list a subset and omit `ephemeral`, `pinentry-user-data` and `pretend-request-origin`.

| Name | Reaches | Gate action |
|---|---|---|
| `agent-awareness`, `lc-ctype`, `lc-messages` | agent / pinentry locale | Pass. `gpg` sends all three. |
| `ttyname`, `ttytype`, `display`, `xauthority`, `pinentry-user-data` | pinentry env `GPG_TTY`, `TERM`, `DISPLAY` (and `--display` argv), `XAUTHORITY`, `PINENTRY_USER_DATA` | Swallow: reply `OK`, do not forward. An `ERR` here makes `gpg` fail: `gpg: keydb_search failed: Forbidden`, `signing failed: Forbidden` (verified). |
| `putenv=NAME[=VALUE]` | sets any of 14 standard names: the five above plus `XMODIFIERS`, `WAYLAND_DISPLAY`, `XDG_SESSION_TYPE`, `QT_QPA_PLATFORM`, `GTK_IM_MODULE`, `QT_IM_MODULE`, `DBUS_SESSION_BUS_ADDRESS`, `INSIDE_EMACS`, `PINENTRY_GEOM_HINT`. Names outside the list are stored but never exported (verified: `FOO`, `LD_PRELOAD` absent in pinentry). | Answer `ERR 67109038 Unknown option`. `gpg` ignores exactly that code (`asshelp.c:send_pinentry_environment`). `gpg` sends `putenv=XMODIFIERS=...` etc. when set. |
| `allow-pinentry-notify` | enables `INQUIRE PINENTRY_LAUNCHED` | Swallow with `OK` for the client; the Gate sends it itself (below). |
| `pinentry-mode` | loopback / cancel / error | Block (loopback bypasses the Gate). Also set `no-allow-loopback-pinentry`. |
| `use-cache-for-signing`, `cache-ttl-opt-preset`, `s2k-count` | cache behaviour, KDF | Block (not needed, change cache semantics). |
| `pretend-request-origin` | switches to restricted mode | Block. |
| `ephemeral` | ephemeral key mode | Block. |

Tested with a filtering proxy answering as above: `gpg` sign, decrypt and `-K` succeed (pinentry env then has no `DISPLAY`, no `XMODIFIERS`).

Restricted (extra socket) mode forbids most dangerous commands and options in the agent itself, but it still allows `GET_PASSPHRASE` (popup with client text, cache ignored), has a separate passphrase cache, cannot run `CLEAR_PASSPHRASE`, and prefixes `SETKEYDESC` with "Note: Request from a remote site." Not adopted: the Gate connects to the normal socket and filters itself.

Assuan limits: a line up to 1001 bytes (excluding LF) is accepted; 1002 or more makes the agent close the connection with no reply (verified). `D` data lines are percent-escaped (`%0A`, `%25`, `%0D`).

## 3. How success and keys are reported

Cold `PKSIGN` through a logging proxy:

```
C> SIGKEY D1B10964EEF440C171B08245F67E9240C4DDD145
A> OK
C> SETKEYDESC Please+enter+the+passphrase+to+unlock+the+OpenPGP+secret+key:%0A%22Test+<t@example.org>%22%0A2048-bit+RSA+key,+ID+4043F5512B5BBAE4,%0Acreated+2026-12-16.%0A
A> OK
C> SETHASH 10 6EFCEA46...
A> OK
C> PKSIGN
A> INQUIRE PINENTRY_LAUNCHED 9610 test 1.0 - - -     (only if allow-pinentry-notify)
C> END
A> D (7:sig-val(3:rsa(1:s256:...
A> OK
```

`PKDECRYPT`: `RESET`, `SETKEY <grip>`, `SETKEYDESC ...`, `PKDECRYPT`, then `A> S INQUIRE_MAXLEN 4096`, `A> INQUIRE CIPHERTEXT`, `C> D <enc-val>`, `C> END`, optionally the `PINENTRY_LAUNCHED` inquiry, then `A> D (5:value...)`, optional `A> S PADDING n`, `A> OK`. The Gate must gate before forwarding `PKDECRYPT`, then relay the inquiry.

- Success is the final `OK` (the `D` data precedes it). Cache hit and cold success look identical except for the `PINENTRY_LAUNCHED` inquiry.
- Wrong passphrase: the agent asks the same pinentry up to 3 times (`SETERROR Bad Passphrase (try 2 of 3)`, `GETPIN` again), then `ERR 67108875 Bad passphrase <GPG Agent>`; the pinentry sends `BYE`.
- Cancel: `ERR 83886179 Operation cancelled <Pinentry>`.
- No key set: `ERR 67108881 No secret key`. The keygrip persists across `PKSIGN` until `RESET`; `SETKEYDESC` is cleared after each `PKSIGN`/`PKDECRYPT`.
- Keygrip: only `SIGKEY <40 hex>` or `SETKEY <40 hex>` reveal it to the Gate. `SETKEYDESC` carries only client-supplied text (user ID, key ID, date): untrusted. The pinentry learns the grip from the agent's `SETKEYINFO n/<grip>` (authoritative). The agent never gives user ID or fingerprint; map grip to them with `gpg --with-keygrip --with-colons --list-keys` (verified: `grp:` lines follow `fpr:`).
- Correlating a pinentry with a request: `INQUIRE PINENTRY_LAUNCHED <pid> ...` carries the pinentry's PID (matched the pinentry's own `getpid`). The Gate should send `OPTION allow-pinentry-notify` itself on its agent connection, match the PID with the pinentry's control-socket `SO_PEERCRED`, and answer `END` (a `CAN` cancels the pinentry, usable for a Lockout denial). The agent serialises pinentries, so one is active at a time.
- `OPTION owner=<pid>/<uid> <host>` sent to the pinentry is the Gate's own PID in this design; ignore it.

## 4. Pinentry interface (for tickets 03/05/06)

The agent finds it through `pinentry-program` in `gpg-agent.conf` (or `--pinentry-program`; default `/usr/bin/pinentry`). Spawn: `argv[0]` is the basename only. Argv gets `--display <DISPLAY>` if the session env has one and no `keep-display`. Env: the agent's own env (including `GNUPGHOME`, `HOME`, `PATH`) plus session env. A new pinentry process runs per request (including `CLEAR_PASSPHRASE`) and exits on `BYE`.

Observed command sequence (logging pinentry):

```
OPTION no-grab            (stock default; "grab" only with --grab. The pinentry must ignore it and always grab)
OPTION ttyname=..  OPTION ttytype=..  OPTION lc-ctype=..  OPTION lc-messages=..
OPTION allow-external-password-cache
OPTION default-ok=_OK  default-cancel  default-yes  default-no  default-prompt  default-pwmngr
       default-cf-visi  default-tt-visi  default-tt-hide  default-capshint
OPTION touch-file=<agent socket>   OPTION owner=<pid>/<uid> <host>
GETINFO flavor / version / ttyinfo / pid     (errors on these are tolerated; a valid pid enables the PINENTRY_LAUNCHED inquiry)
SETKEYINFO n/<keygrip>    (or --clear)
SETDESC <percent-escaped client text>   SETPROMPT Passphrase:   [SETERROR ...]   GETPIN   BYE
```

Possible additional agent commands per source: `SETTIMEOUT` (only with `pinentry-timeout`), `SETREPEAT`, `SETREPEATERROR`, `SETREPEATOK`, `SETGENPIN(_TT)`, `SETQUALITYBAR(_TT)`, `SETOK`, `SETNOTOK`, `SETCANCEL`, `CONFIRM [--one-button]`, `CLEARPASSPHRASE`, `OPTION grab|no-grab|allow-emacs-prompt|invisible-char|formatted-passphrase*|constraints-*`. Unknown `OPTION` may return `ERR` unknown option (tolerated); `S PASSWORD_FROM_CACHE` and `S PIN_REPEATED` are status lines the pinentry must not invent. `GETPIN` reply: `D <passphrase>` then `OK`, or `ERR 83886179 ...` on cancel.

## 5. Disabling sockets and daemons

| Item | Verified result |
|---|---|
| `extra-socket none` | In `gpg-agent.conf` or on the command line: no `S.gpg-agent.extra`. |
| `browser-socket none` | Same: no `S.gpg-agent.browser`. |
| SSH socket | Always created (`gpg-agent.c:1649`); `enable-ssh-support` only exports env. It answers the ssh-agent protocol (`ssh-add -l`: "The agent has no identities."). It serves keys in `sshcontrol` / `Use-for-ssh`. Cannot be disabled: keep it unreachable (private namespace) and never enable ssh keys in the Gate's home. |
| scdaemon | Agent starts it on demand; `disable-scdaemon` prevents that. |
| Socket path | `<socketdir>/S.gpg-agent` where `socketdir` is `/run/user/<uid>/gnupg/d.<hash>` if it exists, else `GNUPGHOME`. Inside a private mount namespace the Gate can place a tmpfs at that directory for the agent while listening at the real path outside. Not testable here (no user namespaces). |
| DISPLAY | Without `keep-display` the agent unsets `DISPLAY` in its own env at startup (verified: pinentry saw `XAUTHORITY` but no `DISPLAY`). With `keep-display` in the conf and `DISPLAY`/`XAUTHORITY` in the agent env, the pinentry gets both and no `--display` argv (verified). |

## 6. ptrace and non-dumpable processes (real attach)

C program (`ptrace/t2.c`): attacker `ptrace(PTRACE_ATTACH)`, `PTRACE_SEIZE`, `open /proc/pid/mem`, `/proc/pid/environ`, `process_vm_readv`, `readlink /proc/pid/exe`. Host `ptrace_scope=1`.

| Target | Attacker | ATTACH/SEIZE | `/proc/pid/mem` | `process_vm_readv` | `environ` | `exe` readlink |
|---|---|---|---|---|---|---|
| dumpable child | its parent | allowed | allowed | allowed (secret read) | allowed | allowed |
| `PR_SET_DUMPABLE=0` child | its parent | `EPERM` | `EACCES` | `EPERM` | `EACCES` | `EACCES` |
| dumpable, unrelated | same-uid process | `EPERM` (Yama) | `EACCES` | `EPERM` | allowed | allowed |
| `PR_SET_DUMPABLE=0`, unrelated | same-uid process | `EPERM` | `EACCES` | `EPERM` | `EACCES` | `EACCES` |

Consequences:

- The ticket check is met: a real ptrace attach to a non-dumpable same-user process is refused (`Operation not permitted`).
- Under Yama scope 1 an ancestor (the Gate's launching shell or terminal) can still ptrace a dumpable Gate; scope 0 hosts allow anyone. Non-dumpable closes both. `environ` stays readable for dumpable unrelated processes even with Yama: keep secrets out of the environment.
- `execve` resets the flag: `prctl(PR_SET_DUMPABLE,0)` then `execv(sleep)` left `/proc/<pid>/environ` readable. Setting it on the agent before exec is useless. Stock `gpg-agent` calls `prctl(PR_SET_DUMPABLE, SUID_DUMP_DISABLE)` itself (strace: `18441 prctl(PR_SET_DUMPABLE, SUID_DUMP_DISABLE) = 0`) and its `/proc/<pid>` files are unreadable to us. There is a short window between exec and that call.
- A non-dumpable Requester process cannot be identified by `/proc/<pid>/exe`; `stat` (start time), `cmdline` and `comm` stay readable. See correction 9.

## 7. X11: grabs, XTest, KeePassXC auto-type

Xvfb (RECORD, XTEST, XInputExtension present). Own C clients (`x11/*.c`) plus `xdotool` and real KeePassXC 2.8.0 with a test database; i3 as EWMH window manager (without a WM KeePassXC cannot read the active window title).

Grab holder (`XGrabKeyboard` + `XGrabPointer`, `owner_events=False`) versus other clients, events injected with `xdotool` (XTest):

| Observer | No grab | Grab held |
|---|---|---|
| `XSelectInput(root, KeyPress)` | sees keys | nothing |
| Passive `XGrabKey` (Ctrl+Alt+A, as KeePassXC's hotkey) | fires | does not fire; the grab holder gets Ctrl, Alt, `a` |
| `XGrabKeyboard` by a second client | succeeds | `AlreadyGrabbed` |
| **`XRecord`** | sees every key | **still sees every key** |
| **`XQueryKeymap` polling** | sees | **still sees** |
| **XI2 raw events** (`xinput test-xi2 --root`) | sees | **still sees** (`RawKeyPress detail: 24`) |
| XTest events (`xdotool key/type`) | delivered | delivered to the grab holder, `send_event=0` |
| `XSendEvent` (synthetic) | delivered | delivered to the grab holder, `send_event=1` |

- KeePassXC auto-type, no grab: Ctrl+Alt+A raised the "Auto-Type - KeePassXC" selection dialog (default `AutoTypeAsk`); double-clicking the entry made KeePassXC type `alice<TAB>S3cr3t-Passphrase!<ENTER>` via XTest into the focused window with the matching title (`send_event=0`, received by the stand-in dialog).
- Same run with the stand-in holding `XGrabKeyboard`: KeePassXC never saw the hotkey (no selection dialog); the keys went to the grab holder. So auto-type cannot be triggered while a grab is held. The pointer grab also blocks clicking in KeePassXC.
- Prototype (`x11/g3.c`): the dialog releases both grabs when the user presses F2, the hotkey and selection work, KeePassXC types into the dialog, and the dialog re-grabs (`XGrabKeyboard -> GrabSuccess`) after 12 s. The typed text arrived intact. This is the recommended design (spec dialog contents); the dialog is unprotected during that window, which is the price of auto-type.
- Not exercised: a real window manager focus policy other than i3; Wayland/XWayland; the keepassxc browser integration. Auto-type was driven with `xdotool` mouse clicks on the selection dialog, not a human.

## 8. Notes for later tickets

- Tickets 04 and 05 still list `PKAUTH`, "SSH, browser and extra sockets are disabled" and "putenv, display, xauthority, ttyname, ttytype ... are blocked". The merger should update them to correction 1, 2, 3 and 7.
- Ticket 02 (assuan): the agent drops a connection on a line over 1001 bytes; the Gate must enforce a limit (spec: reject oversized) and relay `INQUIRE`/`END`/`CAN` and `S` status lines. Percent-escaping applies to `D` and `SETDESC`.
- Ticket 03 (secmem): prctl test mechanics above; `execve` resets dumpable.
- Ticket 05 (pinentry): must answer `CLEARPASSPHRASE`, ignore `OPTION no-grab` and `--display`, accept every option above, implement `GETINFO pid|flavor|version|ttyinfo` (`ttyinfo` reply format `D - - -`). The pinentry's operation (sign/decrypt) is not in any agent message; the Gate must supply it keyed by keygrip and PINENTRY_LAUNCHED PID.
- Ticket 06/07: agent `gpg-agent.conf`: `pinentry-program`, `extra-socket none`, `browser-socket none`, `disable-scdaemon`, `no-allow-loopback-pinentry`, `keep-display`, `default-cache-ttl`, `max-cache-ttl`. Start the agent with a minimal environment (it passes its env to the pinentry). Test harness hosts cannot create user namespaces; see the loud-skip rule in the ticket instructions.
- Silent reuse rule for ticket 07: a key with no PIN of its own is covered by the active PIN of the most recent unlock; if `KEYINFO` says a key is cached but the Gate holds no PIN for it, flush that key (`CLEAR_PASSPHRASE`) and require a new unlock.
- Evidence tools: `pinentry-log.py` (file-driven logging pinentry, passphrase from `/tmp/sereno-v01/pass.txt`), `proxy.py` / `proxy3.py` (logging and filtering Assuan proxies), `ptrace/t2.c`, `x11/{g,g2,g3,o,r,s}.c`.
