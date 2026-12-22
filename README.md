# Sereno

Sereno tells you who is asking for your GnuPG private key and why, and it asks for an extra check each time a different program wants to use a key that `gpg-agent` has cached. It runs on Linux with X11.

The name comes from the *sereno*, the Spanish night watchman who held the street-door keys and let residents in.

> **Status: alpha. It has not been audited. Do not rely on it to protect keys that matter.**
> Two risks in the Gate's isolation are open (see "Open risks" below), and the [known limits](docs/setup.md#known-limits) list what it does not protect against.

## The problem

`gpg-agent` caches an unlocked private key. Any program that runs as you can then ask the agent to sign or decrypt with it, and the agent does not ask you. A stock pinentry cannot fix this, because the agent serves a cached key without calling pinentry.

## What Sereno does

Sereno puts a **Gate** in front of the real `gpg-agent`. Terms in bold are defined in [GLOSSARY.md](GLOSSARY.md).

1. The Gate owns the socket that `gpg`, `git` and other clients connect to. It starts the unmodified `gpg-agent` itself, in a private user and mount namespace, and relays each session to it.
2. When a key is not cached, `sereno-pinentry` asks for the **Passphrase** and a new four-digit **Access PIN** in one dialog. The dialog names the **Requester** and the operation.
3. When a different program asks to use the **Cached Key**, `sereno-pin-prompt` asks for the **Access PIN**. Three wrong tries cause a **Lockout**: the key leaves the cache and the Passphrase is needed again.
4. An **Access Session** ends after a short idle time. The Gate also writes every decision to the systemd user journal, never with a secret in it.

Beyond the OpenPGP socket, the Gate can offer an extra socket (for a remote `gpg` over a forwarded socket), a browser socket and an ssh socket. Each is off by default and applies the same Access PIN rules.

## Requirements

| Need | Notes |
|---|---|
| Linux on x86_64 | The release binaries are built on Ubuntu 24.04 with glibc 2.39. Build from source for an older glibc. |
| An X11 session | Wayland is not supported. |
| GnuPG 2.4 or newer | Tested with 2.4.9. |
| Unprivileged user namespaces | The Gate refuses to start without them. `docs/setup.md` shows how to check. |

## Install

From a release: download the tarball and `SHA256SUMS` from the [releases page](https://github.com/ppalazon/sereno/releases), then verify and install.

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify sereno-vX.Y.Z-x86_64-linux.tar.gz --repo ppalazon/sereno
tar -xzf sereno-vX.Y.Z-x86_64-linux.tar.gz
install -m755 sereno-vX.Y.Z-x86_64-linux/sereno-* ~/.local/bin/
```

From source, with Rust 1.100.1 (the version pinned in `mise.toml`):

```sh
cargo build --release
install -m755 target/release/{sereno-gate,sereno-pinentry,sereno-pin-prompt} ~/.local/bin/
```

The three programs must sit in one directory.

## Use

[docs/setup.md](docs/setup.md) takes you from the install to `git commit -S`, `ssh` and `git push` asking for the Access PIN. Its "Quick path" section has the short version. Setup changes how `gpg` finds its agent, so read the steps before you run them.

## Documentation

| Document | What it covers |
|---|---|
| [docs/setup.md](docs/setup.md) | Run the Gate in front of `gpg-agent`, the opt-in Sockets and the known limits. |
| [docs/security-tests.md](docs/security-tests.md) | What the Gate's Sockets are tested against, and the results. |
| [docs/testing.md](docs/testing.md) | Coverage and mutation testing of the test suite. |
| [docs/adr/](docs/adr/) | Why the design is what it is. |
| [GLOSSARY.md](GLOSSARY.md) | The vocabulary used everywhere. |

## Open risks

Two weaknesses of the Gate's isolation are not resolved. They are recorded in [the open risks document](backlog/docs/01-sereno/doc-04%20-%20Sereno-open-risks.md). The user namespace may weaken the agent's memory protection (R1), and the X11 bind-mount requirement has no effect without `pivot_root` (R2). R1 was not reproduced on the two kernels tested, and a test checks it on every CI run.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
