# sereno-pinentry

The pinentry `gpg-agent` starts (the Gate passes `--pinentry-program`). It speaks the Assuan pinentry protocol on stdio and shows an X11 dialog (crate `sereno-dialog`) for `GETPIN`, `CONFIRM` and `MESSAGE`.

- The display comes from the pinentry's own `DISPLAY`. `--display` and `OPTION display` are ignored. No usable display, or a Wayland-only session, answers every `GETPIN`, `CONFIRM` and `MESSAGE` with an `ERR`.
- Cancel, Escape and 60 s without input all answer `ERR 83886179` (cancelled), so `gpg` fails cleanly and no wrong attempt is counted.
- `OPTION no-grab` is ignored: the dialog always grabs the keyboard and pointer. F2 releases the grabs for 12 s so KeePassXC auto-type can reach the dialog.

## Access PIN

Behind the Gate (the environment names its control socket in `SERENO_GATE_CONTROL`) the dialog for a key has two fields: the Passphrase and a four-digit Access PIN, both entered once. The pinentry sends the PIN to the Gate, tied to the keygrip from `SETKEYINFO`, and only then hands the passphrase to the agent; if the Gate does not take it, the agent gets an error and nothing unlocks. Without a keygrip the dialog is refused. Outside the Gate (no `SERENO_GATE_CONTROL`) it asks for the passphrase only.

`sereno-pin-prompt` is the Gate's PIN prompt helper, built from this crate because it shares the dialog: `sereno-pin-prompt --operation sign|decrypt|authenticate --socket openpgp|extra|browser|ssh --requester TEXT [--weak] --keygrip GRIP`. It writes the PIN to stdout and exits 0 (1 cancelled, 2 timed out, 3 failure). It calls `harden_process` first and, once its window is open, confines itself under a syscall filter (`sereno_secmem::confine_pin_prompt`): no new files, sockets, processes or executable mappings. The filter exists for Linux on x86_64 only; elsewhere the helper refuses to run.

## Test

```sh
cargo test -p sereno-pinentry
```

- `stdio.rs`: the binary over stdio with a scripted prompt provider. The provider exists only in builds with the `scripted-provider` feature (enabled for `cargo test`, absent from the shipped binary) and is chosen by test-only environment variables.
- `access_pin.rs`: the Gate with a real agent, `sereno-pinentry` and `sereno-pin-prompt`, scripted dialogs and real client processes as Requesters. It also runs real `ssh`, `ssh-add`, `git push` over ssh and `git commit -S`, and a real `gpg` over an `ssh -R` forward of the extra Socket, against an unprivileged `sshd` on the loopback interface (`SKIPPED:` without `sshd`, `ssh` or `git`); and one Lockout, expiry and audit scenario per Socket.
- `pin_prompt.rs`: the helper program, scripted and in a real dialog.
- `gpg_e2e.rs`: real `gpg` and `gpg-agent` behind the Gate, the real binary and a dialog on a private `Xvfb`, typed into with `XTest`. It needs `Xvfb`.
