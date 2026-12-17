# Setup guide: run the Gate in front of gpg-agent

This guide takes one user on one X11 machine from a source checkout to `git commit -S` asking for the Passphrase through the Gate. It covers the user namespace requirement, starting the Gate, pointing `gpg` at it, the opt-in Verification Phrase and the known limits. Terms follow `GLOSSARY.md`. The reasons for the design are in `docs/adr/0001-gate-in-front-of-gpg-agent.md`. It does not cover packaging, a systemd unit for the Gate, Wayland, or the agent under a separate user.

Legend: **[safe]** changes nothing outside the build directory. **[session]** stops or replaces something in your running session.

What has run: the release build, the flag parsing, the Verification Phrase options and the refusal without user namespaces ran on a host that refuses user namespaces. On the same host, the scenarios of "Verify it worked" steps 1 to 5 ran against the `sereno-gate` program with its launcher swapped for one that starts the agent without namespaces, and against a Gate in the test process. The following have not run: starting the Gate with real namespaces (steps 3 and 5), the `systemctl` commands, and `journalctl --user -t sereno-gate`. Whoever first runs them on a host that allows user namespaces should report what differs.

## Quick path

```bash
cargo build --release                                              # 1
install -m755 target/release/{sereno-gate,sereno-pinentry,sereno-pin-prompt} ~/.local/bin/
unshare --user --mount true && echo namespaces ok                  # 2
gpgconf --kill gpg-agent                                           # 3
echo no-autostart >> "${GNUPGHOME:-$HOME/.gnupg}/gpg.conf"         # 4
sereno-gate                                                            # 5, keep it running
```

Then sign something in another terminal:

```bash
echo test > /tmp/m && gpg --sign --output /tmp/m.gpg /tmp/m
```

## Prerequisites

| Need | Check |
|---|---|
| GnuPG 2.4 or newer | `gpg --version` |
| Rust 1.100.1 (pinned in `mise.toml`) | `cargo --version` |
| An X11 session; the Gate starts from it | `echo $DISPLAY` prints a display such as `:0` |
| Unprivileged user namespaces | `unshare --user --mount true && echo namespaces ok` |
| `notify-send`, for the Lockout notification (optional) | `command -v notify-send` |
| The systemd user journal, for the audit trail (optional) | `journalctl --user -n 1` |

## Steps

### 1. Build and install **[safe]**

```bash
cargo build --release
install -m755 target/release/{sereno-gate,sereno-pinentry,sereno-pin-prompt} ~/.local/bin/
```

The three programs must sit in one directory. `sereno-gate` looks for the other two next to itself, unless you pass `--pinentry-program` and `--pin-prompt-program`.

If `mise` cannot isolate the Rust proxies on your host, run `export RUSTUP_TOOLCHAIN=1.100.1` first.

### 2. Check user namespaces **[safe]**

```bash
unshare --user --mount true && echo namespaces ok
```

The Gate starts the real `gpg-agent` in a private user and mount namespace, so other programs of yours cannot connect to it. Without namespaces the Gate refuses to start. It never runs the agent unisolated.

If the check fails, see the troubleshooting entry below. Do not go on: the remaining steps need it.

### 3. Free the agent socket **[session]**

The Gate listens on the standard agent socket of your GnuPG home, the path printed by `gpgconf --list-dirs agent-socket`. It refuses to start while another agent listens there. Stopping the agent empties its cache.

```bash
gpgconf --kill gpg-agent
```

If systemd starts the agent on demand, it starts again at the next `gpg` call and takes the socket. Stop and mask its units for as long as you use the Gate:

```bash
systemctl --user mask --now gpg-agent.service gpg-agent.socket gpg-agent-extra.socket gpg-agent-browser.socket gpg-agent-ssh.socket
```

To undo it, run the same command with `unmask` in place of `mask --now`.

### 4. Stop `gpg` from starting its own agent **[session]**

```bash
echo no-autostart >> "${GNUPGHOME:-$HOME/.gnupg}/gpg.conf"
```

Without this line, `gpg` run while the Gate is down starts an ordinary agent on the standard socket. That agent has no Gate and no Access PIN. With the line, `gpg` fails until the Gate runs.

`gpg`, `git` and Thunderbird need no other change. They find the Gate on the standard socket, as they would find the agent. A custom `GNUPGHOME` must be the same in the Gate's environment and in every client's.

### 5. Start the Gate **[session]**

Start it from the graphical session, so it inherits `DISPLAY` (and `XAUTHORITY`, when you have one). It fixes both for every dialog and ignores what clients send.

```bash
sereno-gate
```

With every setting spelled out (these are the defaults):

```bash
sereno-gate \
  --cache-ttl 8h \
  --session-idle-timeout 5m \
  --session-hard-cap 30m \
  --dialog-timeout 60s \
  --journal-socket /run/systemd/journal/socket
```

The Gate runs in the foreground. Stop it with `Ctrl+C` or `SIGTERM`. That also stops its agent, so the cache and the Access PIN go away together.

## Flags

A DURATION is whole seconds, or a number with the unit `s`, `m`, `h` or `d` (`90`, `5m`, `8h`). It is positive and at most 2147483647 seconds. Each flag also takes the form `--flag=VALUE`.

| Flag | Default | What it does |
|---|---|---|
| `--cache-ttl DURATION` | `8h` | How long the agent keeps a Cached Key (`default-cache-ttl`, `max-cache-ttl` and their `-ssh` twins). Also the life of the Access PIN. |
| `--session-idle-timeout DURATION` | `5m` | An Access Session ends after this long without use. |
| `--session-hard-cap DURATION` | `30m` | An Access Session ends this long after it began, however busy it was. Not shorter than the idle timeout. |
| `--dialog-timeout DURATION` | `60s` | A dialog nobody answers for this long counts as cancelled, not as a wrong PIN. Applies to the passphrase dialog and the PIN prompt; the time starts again after each wrong PIN. |
| `--journal-socket PATH` | `/run/systemd/journal/socket` | Where audit entries go (native journal protocol). |
| `--pinentry-program PATH` | `sereno-pinentry` next to `sereno-gate` | The pinentry the agent starts. |
| `--pin-prompt-program PATH` | `sereno-pin-prompt` next to `sereno-gate` | The Access PIN prompt. |
| `--verification-phrase=COMMAND` | off | Opt-in phrase from a command. See below. |
| `--verification-phrase-fd N` | off | Opt-in phrase from an inherited descriptor, `N` at least 3. See below. |
| `-h`, `--help` | | Print the usage text. |

The Gate reads `GNUPGHOME` (the default GnuPG home otherwise), `XDG_RUNTIME_DIR` (for its private runtime directory), `DISPLAY` and `XAUTHORITY`.

## Verification Phrase

The phrase is chosen each time the Gate starts and shown in every genuine dialog until it stops. A fake dialog does not know it. Without a flag, no phrase is shown.

From a command. The Gate runs it directly, with no shell, once at startup:

```bash
sereno-gate '--verification-phrase=fortune -s'
```

Spaces separate arguments; single and double quotes group them; no expansion or redirection happens. Use a command that generates the phrase, never one that holds the phrase as an argument: arguments are visible to other programs of yours. Only standard output is read, at most 8 KiB within 2 seconds. Control and non-ASCII bytes are removed, whitespace is collapsed, and the phrase is cut to 200 printable ASCII characters.

From a descriptor. For a fixed phrase, the Gate reads it from a descriptor it inherits and closes it:

```bash
sereno-gate --verification-phrase-fd 3 3< <(printf '%s\n' 'blue heron 42')
```

The `printf` line is only an example and stays in your shell history. Prefer a command that reads your secret store. The two options exclude each other.

If the command fails, times out or prints nothing, the Gate refuses to start (`sereno-gate: Verification Phrase unavailable; refusing startup`). It does not start without the phrase.

The phrase lives in locked memory and reaches the dialogs over private pipes. It is never on a command line, in a file or in an environment. Any X11 client can still capture the screen while the phrase is shown.

## Verify it worked

1. In a second terminal, run `echo test > /tmp/m && gpg --sign --output /tmp/m.gpg /tmp/m`. A dialog names the program that asks, the key and the operation, and takes the Passphrase and a four-digit Access PIN. You type the PIN once.
2. Run the command again from the same terminal. No dialog opens: the program that triggered the first prompt has an Access Session.
3. Run it from a different program, for example another terminal. A dialog asks for the Access PIN only.
4. Enter a wrong PIN from that second program. The same window stays open, shows "Wrong Access PIN. 2 attempts left." and empties the field. Enter two more wrong PINs. The third one is a Lockout: the window closes, the key leaves the cache, the PIN is discarded, a notification appears, and the next request asks for the Passphrase again. Wrong PINs count across dialogs: Escape or a timeout after a wrong PIN ends that dialog and the wrong PIN stays counted.
5. Run `git commit -S -m test --allow-empty` twice from one shell. The second commit does not ask. The shell is the Requester, because `git` only starts `gpg`; the dialog still shows `git ← bash ← ...`.
6. Read the audit trail: `journalctl --user -t sereno-gate`. It lists allowed and denied key use, blocked commands, Lockouts and pastes, never a secret.

In the passphrase field, Ctrl+V or Shift+Insert pastes from the clipboard (up to 256 bytes) and the dialog shows "Pasted N characters". F2 releases the keyboard and pointer grabs for a short time, so KeePassXC auto-type can reach the dialog.

## Troubleshooting

### The Gate says user namespaces are unavailable

**Symptom**: `sereno-gate: unprivileged user namespaces are unavailable (...); refusing to start the agent without isolation`

**Cause**: The kernel or a sandbox refuses `unshare(CLONE_NEWUSER | CLONE_NEWNS)`. One host that refused reported `No space left on device (os error 28)`, which `unshare --user --mount true` reproduced.

**Fix**: run `sysctl user.max_user_namespaces kernel.unprivileged_userns_clone` (the second key exists only on some kernels) and ask the host's owner to allow unprivileged user namespaces. Inside a container or sandbox, start the Gate outside it, because nested user namespaces can be limited. The Gate has no mode that runs the agent without isolation.

### Another agent listens on the socket

**Symptom**: `sereno-gate: another agent already listens on <path>`

**Cause**: A real agent runs, often started by systemd socket activation.

**Fix**: step 3.

### `gpg` cannot connect to the agent

**Symptom**: `gpg: no gpg-agent running in this session` (with `no-autostart` set)

**Cause**: The Gate is not running, or it runs with another `GNUPGHOME` than your client.

**Fix**: start the Gate (step 5); compare `gpgconf --list-dirs agent-socket` in both environments.

### No runtime directory

**Symptom**: `sereno-gate: no runtime directory: XDG_RUNTIME_DIR is not set and none was configured`

**Fix**: set `XDG_RUNTIME_DIR` to a directory only you can read, such as `/run/user/$(id -u)`, and start the Gate again.

### The pinentry or the PIN prompt is missing

**Symptom**: `sereno-gate: no sereno-pinentry next to <path>; build it or pass --pinentry-program` (and the same for `sereno-pin-prompt`)

**Fix**: install all three programs into one directory (step 1), or pass the two flags.

### The Gate cannot write the audit journal

**Symptom**: `sereno-gate: cannot write the audit journal at <path>: ...`, printed once

**Cause**: No journal socket at the path. Decisions are still enforced; they are not recorded.

**Fix**: pass the right path with `--journal-socket`.

### No dialog opens on a Wayland-only session

**Symptom**: key requests fail and the error names the display, for example `Wayland-only session: no X11 display`, `No X11 display` or `X11 display unreachable`

**Cause**: The dialogs need X11. The Gate never falls back to anything weaker.

**Fix**: use an X11 session or XWayland with `DISPLAY` set when the Gate starts. XWayland gives weaker protection.

## Roll back

1. Stop the Gate with `Ctrl+C`. The agent stops with it.
2. Remove the `no-autostart` line from `gpg.conf`.
3. If you masked the systemd units: `systemctl --user unmask gpg-agent.service gpg-agent.socket gpg-agent-extra.socket gpg-agent-browser.socket gpg-agent-ssh.socket`.

Your keys and `GNUPGHOME` are not touched at any step.

## Known limits

- The Gate protects against other programs running as you, not against root, the kernel or physical access to an unlocked session.
- X11 only. Any X11 client can capture the screen (and so copy a displayed Verification Phrase). A keyboard grab does not stop `XRecord`, XInput2 raw events or `XQueryKeymap` polling.
- The Requester is identified from the process table. When `/proc/<pid>/exe` is unreadable, the process name stands in for it. When the parent chain is broken, the connecting process stands in, and the dialog warns that the identity is weaker.
- `git` is never the Requester: the program that started it is. Two programs that both run `git` are two Requesters. The Gate recognises `git` only by the path of its executable (`/usr/bin/git`, `/bin/git`, `/usr/local/bin/git` and the `git-core` directories). A `git` installed elsewhere is its own Requester, so every commit asks for the Access PIN.
- Restarting the Gate empties the cache and discards the Access PIN. The Passphrase is needed again.
- The agent runs without a smart card daemon, without the loopback pinentry (so `gpg --pinentry-mode loopback` fails through the Gate) and with the SSH, extra and browser sockets unreachable. SSH keys served through `gpg-agent` and smart cards are not supported.
- Isolation is partial. The agent runs in a private user and mount namespace, with a `tmpfs` over its socket directory so no host path leads to its socket. There are no bind mounts and no `pivot_root`: the agent sees your whole file system, and it receives `DISPLAY` and `XAUTHORITY` through its environment. A same-user process outside the namespace may still read the namespaced agent's memory, because the user namespace's owner holds all capabilities in it (open risk R1, an inference, not tested). The tests that start the agent in real namespaces skip on a host without user namespaces, so this isolation has not been verified by a passing run. See `backlog/docs/01-sereno/doc-04 - Sereno-open-risks.md` (R1, R2).
- Keys without a passphrase are not protected by the Access PIN. The agent has no Cached Key for them, so the Gate forwards every signature and decryption with such a key. Protect the key with a passphrase to bring it under the Gate.
- No screen-reader support.
