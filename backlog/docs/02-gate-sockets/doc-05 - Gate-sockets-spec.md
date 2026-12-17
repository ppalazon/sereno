---
id: doc-05
title: Gate sockets spec
type: specification
created_date: '2026-12-17T17:05:20Z'
updated_date: '2026-12-17T19:54:46Z'
---
Status: ready-for-agent

# Gate sockets spec

Terms follow `GLOSSARY.md`. The reasons for serving the new Sockets through the Gate are in ADR 0002. GnuPG facts below come from GnuPG 2.4.9 and OpenSSH 9.9 source, read, not yet run against the agent. Each slice confirms the facts it relies on with a test.

## Problem Statement

I authenticate with a GnuPG key through the ssh socket of `gpg-agent`, I forward the extra socket to remote hosts so a remote `gpg` can sign, and some tools use the browser socket. The Gate guards only the OpenPGP socket. Today the extra, browser and ssh sockets of the agent are unreachable, so I cannot use any of these workflows through the Gate. If I unmask the agent's own sockets, any program running as me can use my keys without the Access PIN, and the Gate's guarantees are gone. I also cannot tell whether a new Gate socket is as restrictive as the agent's own, because nothing compares them.

## Solution

The Gate offers three more **Sockets** next to the OpenPGP socket: extra, browser and ssh. Each one is opt-in and off by default. Each applies the same **Access PIN**, **Access Session**, **Lockout**, dialog and audit rules as the OpenPGP socket, and each is listed with its own rules in the **Socket** table below. The extra and browser Sockets restrict commands like the agent's restricted mode. The ssh Socket forwards only listing and signing, and signs only with keys the agent lists as ssh keys. A test suite runs the same client script against an unmodified `gpg-agent` and against the Gate, and a published document shows what was compared, with what result, and on which host. No restriction of the original socket is bypassed through a Gate Socket.

## User Stories

1. As a user who signs in over ssh with a GnuPG key, I want the Gate to offer the ssh socket, so that `ssh`, `git push` and `ssh-add -l` work through the Gate.
2. As a user, I want `SSH_AUTH_SOCK` to point at the path `gpgconf --list-dirs agent-ssh-socket` reports, so that I need no new path setting.
3. As a user who forwards the extra socket to a remote host, I want the Gate to offer the extra socket, so that a remote `gpg` can sign with my local key.
4. As a user of a browser extension or other tool that opens the browser socket, I want the Gate to offer it, so that the tool works without an unguarded door.
5. As a user, I want each of the three Sockets off by default, so that the Gate exposes only what I enable.
6. As a user, I want one flag per Socket (`--enable-extra-socket`, `--enable-browser-socket`, `--enable-ssh-socket`), so that I enable exactly the ones I use.
7. As a user, I want the Gate to refuse to start when another process already listens on an enabled path, so that I never run with a rival agent unnoticed.
8. As a user, I want a stale socket file removed at start, so that a crash does not lock me out.
9. As a user, I want the agent's own ssh socket to be reachable only through the Gate, so that no host path leads around it.
10. As a user, I want an ssh signature to need the Access PIN from a program that has no Access Session, so that a stolen ssh socket is not enough to use my key.
11. As a user, I want the dialog to say "authenticate (ssh)" for an ssh signature, so that I never mistake it for signing a document.
12. As a user, I want the dialog to name the Socket the request came through, so that I know whether it comes from my machine, a remote site or a web browser.
13. As a user, I want an Access Session to belong to one Requester and one Socket, so that a PIN proven for `git commit -S` does not grant ssh authentication or a remote request.
14. As a user, I want `ssh`, `scp`, `sftp`, `ssh-add` and `ssh-keygen` skipped when the Gate finds the Requester, so that the program that ran ssh is asked for the PIN once, not each connection.
15. As a user, I want the dialog to keep the skipped ssh client in the chain (for example `ssh <- bash <- kitty`), so that I see everything that asks.
16. As a user, I want the ssh socket to refuse a sign request for a key that is not an ssh key, so that an OpenPGP signing key cannot be used to sign attacker-chosen bytes.
17. As a user, I want the ssh socket to refuse add identity, remove identity, lock, unlock and all extensions, so that no program changes my agent's keys, state or environment through it.
18. As a user, I want a refused ssh request answered with the ssh failure reply and the connection kept open, so that `ssh` and `ssh-add` behave normally and move on.
19. As a user, I want a malformed or oversize ssh frame never to reach the agent, so that a broken client cannot confuse the agent.
20. As a user, I want the extra and browser Sockets to answer like the agent's restricted mode, so that a remote `gpg` works and nothing more is allowed.
21. As a user, I want `OPTION ttyname`, `display` and the other environment options to be forbidden on extra and browser, so that a remote client cannot steer my dialogs.
22. As a user, I want `GETINFO restricted` to answer OK on extra and browser only, so that a remote `gpg` treats the `Forbidden` answers as expected.
23. As a user, I want `READKEY`, `HAVEKEY --list` and `KEYINFO --list` refused on extra and browser, so that a remote client cannot list my keys.
24. As a user, I want a key I unlocked locally to still need the Access PIN from a remote request, so that unlocking on my machine does not open the extra socket.
25. As a user, I want three wrong PINs on any Socket to be a Lockout for every Socket, so that one wrong guess budget covers all my doors.
26. As a user, I want a Lockout to flush a passphrase cached by an ssh signature, so that the Passphrase is needed again for every Socket.
27. As a user, I want the ssh and OpenPGP use of one key to share one cache lifetime, so that I am not asked on two clocks.
28. As a user, I want the Gate to start the agent with the ssh cache lifetimes equal to `--cache-ttl`, so that the shorter agent defaults do not expire the cache silently.
29. As a user, I want the dialog to show the ssh fingerprint and comment when the key is not in my OpenPGP keyring, so that I still know which key is asked for.
30. As a user, I want a key the agent flags as needing confirmation to keep the agent's own confirmation dialog, so that my existing safeguards still apply.
31. As a user, I want every allowed, denied and blocked request on every Socket journaled with the Socket and without secrets, so that I can audit the new doors.
32. As a security reviewer, I want one client script run against an unmodified agent and against the Gate, so that I can see the Gate allows nothing the original refuses.
33. As a security reviewer, I want every Assuan command, `OPTION` and `GETINFO` name and every ssh message type byte tried on each Socket, so that no case is chosen to look good.
34. As a security reviewer, I want a command the Gate has not classified to fail the suite, so that a new GnuPG release cannot add an unguarded command silently.
35. As a security reviewer, I want every case where the Gate is stricter than the agent on a written deviation list with a test for each, so that a deviation is never an accident.
36. As a security reviewer, I want scenario tests for PIN bypass across Sockets, Lockout across Sockets and cross-protocol signing, so that the Gate's own guarantees are tested, not only parity.
37. As a security reviewer, I want a published document with the comparison rules and a results matrix generated by the test run, so that the document cannot drift from the code.
38. As a security reviewer, I want skipped rows marked `not run` in the matrix and the host of the last full run named, so that the document claims nothing that did not run.
39. As a release owner, I want `SERENO_REQUIRE_SECURITY_TESTS=1` to turn any skip into a failure, so that a release check cannot pass with nothing run.
40. As a maintainer, I want a stale matrix to fail a test and `SERENO_UPDATE_DOCS=1` to regenerate it, so that the document is never edited by hand.
41. As a maintainer, I want the protocol rows to run without user namespaces, so that they run on any host with `gpg-agent`.
42. As a maintainer, I want the setup guide, the Sereno spec and the design note updated once the Sockets exist, so that no document still says the sockets are unreachable.

## Implementation Decisions

### Sockets

| Socket | Flag | Path | Reaches | Rule |
|---|---|---|---|---|
| OpenPGP | none | `gpgconf --list-dirs agent-socket` | the agent's standard socket | unchanged |
| Extra | `--enable-extra-socket` | `agent-extra-socket` | the agent's standard socket | restricted mode, emulated by the Gate |
| Browser | `--enable-browser-socket` | `agent-browser-socket` | the agent's standard socket | same table as extra |
| ssh | `--enable-ssh-socket` | `agent-ssh-socket` | the agent's ssh socket | ssh allowlist below |

- All flags are off by default. Paths come only from `gpgconf` for the Gate's `GNUPGHOME`; there is no override.
- The Gate refuses to start when another process listens on an enabled path, as it does for the OpenPGP socket. A stale socket file is removed.
- The agent gets named inherited sockets (`LISTEN_FDNAMES`) only for the enabled ssh socket. It never gets an extra or browser socket, so there is one passphrase cache, one Access PIN record and one Lockout for every Socket (ADR 0002).
- The agent's ssh socket exists only inside its private namespace. No path on the host leads to it.
- The connection carries its Socket kind from accept through the relay, the policy, the Access Session lookup, the dialog and the audit journal.

### Extra and browser

Both use one command table that answers like the real restricted agent:

- Forwarded: `NOP`, `BYE`, `RESET`, `SETKEYDESC`, `SETHASH`, `SIGKEY` and `SETKEY` (one keygrip), `PKSIGN` and `PKDECRYPT` (both gated), `HAVEKEY <keygrips>`, `KEYINFO <keygrip>`, `GETINFO version`, `OPTION agent-awareness`.
- Answered `ERR 67109115 Forbidden <GPG Agent>`: every other `OPTION` (including `ttyname`, `display`, `lc-ctype`, `putenv`, `pinentry-mode`, `pretend-request-origin`), every `GETINFO` except `version` and `restricted`, `READKEY`, `HAVEKEY --list`, `KEYINFO --list` and `--ssh-list`, `UPDATESTARTUPTTY`, `GET_CONFIRMATION`, `CLEAR_PASSPHRASE`, `PRESET_PASSPHRASE`, and every command the OpenPGP table already refuses.
- `GETINFO restricted` answers `OK`, on these two Sockets only. A remote `gpg` treats `Forbidden` on its environment options as success only after that answer.
- The wire value 67109115 assumes source 4 (GPG Agent) and code 251 (forbidden). The tests confirm it against the real agent.
- The agent's own "Request from a remote site" prefix does not appear, because the Gate's agent connection is the standard one. The Gate names the Socket in its own dialog.
- The dialog, the PIN prompt and the journal name the browser Socket `web browser`.

### ssh

The ssh-agent protocol is length-prefixed binary, not Assuan. The Gate reads and writes whole frames with a size limit and fails closed on a malformed frame.

- Type 11 (list identities) is forwarded unchanged.
- Type 13 (sign request) is forwarded only if all hold:
  1. The key blob equals a blob in the agent's own type 11 answer (`sshcontrol` entry, `Use-for-ssh`, or card key). The agent's ssh handler does not check either before signing, so without this it signs with any key in its store.
  2. The keygrip is known. The Gate gets it from `KEYINFO --list --with-ssh --ssh-fpr=sha256` by matching the `SHA256:` fingerprint, the unpadded base64 of the SHA-256 of the blob.
  3. The Gate's decision (Access PIN and Access Session) allows operation `authenticate` for that keygrip, Requester and Socket.
- Every other type gets the one-byte reply `SSH_AGENT_FAILURE` (5): add identity (17, 25), remove (18, 19), lock and unlock (22, 23), all extensions (27) including `ssh-env@gnupg.org` and `session-bind@openssh.com`, and every unlisted type 0 to 255. The connection stays open.
- The sign request flags `0x02` and `0x04` (RSA SHA-2) pass through. The agent refuses other bits.
- The agent sends the pinentry `SETKEYINFO s/<keygrip>` on this path. The pinentry ties the Access PIN to that keygrip as it does for `n/`.
- A key the agent flags `confirm` shows the agent's own confirmation dialog after the Access PIN check. The Gate does not change it.
- Keys without a passphrase are not protected by the Access PIN, as on the OpenPGP socket.

### Access PIN, sessions, cache and Requester

- An **Access Session** belongs to one Requester and one Socket. A session on one Socket grants nothing on another. Timing flags are unchanged.
- `authenticate` is a third operation next to `sign` and `decrypt`, shown in the dialog as "authenticate (ssh)" and journaled as such.
- The agent shares one passphrase cache between the standard and ssh sockets. The Gate starts it with `--default-cache-ttl-ssh` and `--max-cache-ttl-ssh` equal to `--cache-ttl`. A Lockout flushes the key for every Socket through the existing `CLEAR_PASSPHRASE`; a test confirms a passphrase cached by an ssh sign is flushed.
- The **Requester** skips `ssh`, `scp`, `sftp`, `ssh-add` and `ssh-keygen` as it skips GnuPG clients and `git`, matched by executable path in `/usr/bin`, `/bin` and `/usr/local/bin`. On extra, browser and ssh the Requester is only the local program that relays for a remote site, a web page or a forwarded agent.
- When the key in the dialog is not in the OpenPGP keyring, the dialog shows the ssh fingerprint and comment.

### Deviation list

Each row is a case where the Gate is deliberately stricter than the unmodified agent.

| Case | Reference | Gate | Why |
|---|---|---|---|
| `KEYINFO --list`, `--ssh-list` on extra, browser | lists keys with `Remote-list` | `Forbidden` | The Gate cannot read the attribute. |
| `GETINFO` other than `version`, `restricted` on extra, browser | `s2k_count`, `ephemeral`, `cmd_has_option` answered | `Forbidden` | The OpenPGP table refuses them: they leak agent state. |
| `ISTRUSTED`, `HELP`, `GET_PASSPHRASE` on extra, browser | allowed | refused | The OpenPGP table refuses them. |
| `SCD` on extra, browser | `KEYINFO --list=encr` answered; `SERIALNO` and `GETATTR KEY-FPR` are refused by the reference too, because there is no card | not supported | The agent runs without a smartcard daemon. |
| `INPUT`, `OUTPUT` on extra, browser | `OK` for `FD=<n>` | `Forbidden` | They name a file descriptor the agent reads or writes. The OpenPGP table refuses them. |
| `OPTION ephemeral` on extra, browser | tolerated | `Forbidden` | It changes how the agent keeps keys. |
| `SIGKEY`, `SETKEY` with several keygrips on extra, browser | `OK` | `IPC parameter error` | The key the Gate judges must be the key the agent uses. |
| `PKSIGN` with a cache nonce on extra, browser | `D`, `OK` | `Forbidden` | A cache nonce unlocks a key without asking anyone. |
| Lower-case command names on extra, browser | `nop` answered `OK` | `IPC syntax error` | The text the Gate checks must be the text the agent acts on. |
| `SETKEYDESC` text | prefixed with the remote or browser note | no prefix | The Gate names the Socket in its own dialog. The harness ignores description texts, so no test compares this row. |
| ssh sign with a key not listed as an ssh key | signs | `SSH_AGENT_FAILURE` | Closes cross-protocol signing. |
| ssh types 17, 18, 19, 22, 23, 25, 27 | stub or action | `SSH_AGENT_FAILURE` | They change agent state or its environment, or report success they did not earn. |
| request identities with bytes after the type | lists keys | `SSH_AGENT_FAILURE` | The agent ignores the extra bytes; the Gate forwards only the text it understood. |

## Testing Decisions

A good test checks behaviour a client or the user can see at a Socket: the reply a client gets, whether a dialog opened, whether a signature was produced, what the journal records. It does not check the frame parser, the command table or a session map directly.

**One seam.** A client connects to a Gate Socket path from the outside and speaks that Socket's protocol. Behind it sit a real `gpg-agent`, the real `sereno-pinentry` and `sereno-pin-prompt`, and scripted dialogs standing in for the user. Real `gpg`, `ssh` and `git` end-to-end runs use the same seam with real clients. No lower seam is added.

**Differential tests.**

1. The suite starts a stock `gpg-agent` in a throwaway `GNUPGHOME` with its own extra, browser and ssh sockets, and the Gate over a copy of the same home and keys. One scripted client session runs against both and the transcripts are compared.
2. Compare the reply class (`OK`, or `ERR` code and source) and the data lines for allowed commands. Ignore the description text and volatile values such as process IDs.
3. The Gate allows what the reference refuses: failure, always. The Gate refuses what the reference allows: failure unless the case is on the deviation list, and each deviation has a test asserting the refusal.
4. Every Assuan command comes from `HELP` of the reference agent. Every `OPTION` and `GETINFO` name and every ssh message type byte 0 to 255 is tried on its Socket, with malformed and oversize ssh frames. A command the Gate has not classified fails the suite.
5. Scenarios: no Access PIN bypass across Sockets; a cache the Gate cannot see never lets a key be used without the PIN; Lockout stops use on ssh and extra; an ssh sign request carrying the blob of a key that is not an ssh key is refused and produces no signature; add identity, `ssh-add -d`, `ssh-add -D` and `ssh-env@gnupg.org` are refused; a remote `gpg` over a forwarded extra socket still signs.

**Skips and the published document.**

- Protocol rows run with the unisolated test launcher on any host with `gpg-agent`. A small set runs in real namespaces. A missing prerequisite is a visible skip; with `SERENO_REQUIRE_SECURITY_TESTS=1` a skip fails the run.
- The published security tests document holds hand-written prose (purpose, comparison rules, how to run, why each deviation exists) and a results matrix generated between marker comments: Socket, command or type, reference answer, Gate answer, verdict, `not run` for skipped rows. A test fails when the checked-in matrix differs from the generated one. `SERENO_UPDATE_DOCS=1` regenerates it. The document names the host of the last full run: GnuPG version, kernel, and whether user namespaces were available.

**Prior art.** The scripted-Assuan-client seam of the Access PIN tests; the policy and relay tests with the test-only unisolated launcher and a stub pinentry; the end-to-end test with real `gpg`, a private X server and a visible `SKIPPED:` line for missing user namespaces.

## Out of Scope

- `OPTION pretend-request-origin` stays blocked on every Socket, so `gpg --request-origin` fails as it does against a real restricted agent. gpg 2.4.9 never connects to the browser socket; only clients that open its path directly use it.
- Adding keys over ssh (`ssh-add`) and `Remote-list` listing.
- Smartcards, Wayland and a separate agent user.
- The open risks R1 and R2: the new Sockets run in the same agent namespace, so neither changes.
- A unit seam for the ssh frame parser.

## Further Notes

- Work is split into tasks in the `gate-sockets` milestone: the Socket tag and per-Socket sessions, the ssh client Requester rule, the extra Socket with the differential harness, the browser Socket, ssh listing, ssh signing through the Access PIN, ssh cache and Lockout alignment, the published security tests document, and the end-to-end run with the guide updates.
- The setup guide, the Sereno spec and the design note still say the extra, browser and ssh sockets are unreachable. They change in the last task, when the behaviour exists.
- Unverified facts to confirm in tests: the `Forbidden` wire value, that one `CLEAR_PASSPHRASE` flushes the cache shared by the standard and ssh sockets, the `--ssh-fpr=sha256` output format, and the `.browser` and `.ssh` socket name literals.
