# Contributing

Bug reports, questions and patches are welcome. Report vulnerabilities as [SECURITY.md](SECURITY.md) says, not in an issue.

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Report a bug or propose a change

Open a GitHub issue and fill in the template. For a larger change, open an issue first so the design is agreed before you write code.

`backlog/` holds the maintainer's roadmap, specs and design record. Contributors do not need it. If you read it, do not edit its files by hand: they are managed by the `backlog` CLI.

## Set up

Install [mise](https://mise.jdx.dev/), then run:

```sh
mise install
```

This installs the pinned Rust toolchain and tools, and sets up the git hooks. All commands go through `mise run <task>`. `mise tasks` lists them.

## Check a change

```sh
mise run check
```

It runs the linters (`cargo fmt`, `clippy`, secret and whitespace checks) and then the whole test suite. The tests start real `gpg-agent`, `Xvfb` and `sshd` processes and need unprivileged user namespaces. [docs/testing.md](docs/testing.md) lists the prerequisites. A test whose prerequisite is missing prints `SKIPPED:` and passes. Set `SERENO_REQUIRE_SECURITY_TESTS=1` to make it fail, as CI does.

`mise run deny` checks dependency licenses and advisories. `mise run lint-workflows` checks the GitHub workflows.

## What a change needs

- A change to what the Gate allows or refuses comes with a test that fails without it. Use the existing differential and end-to-end suites where you can.
- The code fails closed: parsers and the Gate return an error and never panic. The workspace lints warn on `unwrap`, `expect`, `panic` and indexing.
- `unsafe` is denied. Only `sereno-secmem` and syscall wrappers opt in, with a module-level `#![allow(unsafe_code)]` and a `// SAFETY:` comment on each block.
- Terms follow [GLOSSARY.md](GLOSSARY.md). If you need a new term, add it there.
- A decision that is hard to reverse, surprising and the result of a real trade-off gets an ADR in `docs/adr/`.
- User-visible behavior changes update `docs/`.

## License of contributions

Sereno is Apache-2.0. By submitting a contribution you license it under the same terms. There is no CLA.

## Release (maintainers)

1. Set `version` in `[workspace.package]` of `Cargo.toml` and run `cargo update --workspace`.
2. Merge to `main` and wait for CI to pass.
3. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.

The `Release` workflow checks that the tag matches the workspace version, builds the three binaries, writes `SHA256SUMS`, attests the build and publishes the GitHub Release. A tag with a suffix such as `v0.2.0-rc.1` publishes a prerelease.
