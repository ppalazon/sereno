# 14: Run the PIN dialog helper under a syscall filter

**What to build:** The Gate's PIN-prompt helper process runs with a syscall filter and no filesystem or network access.

**Blocked by:** 06 (Unlock a protected key through the passphrase dialog), 07 (Require the Access PIN from a second Requester)

**Status:** resolved

- [x] The helper still collects the PIN in the real session.
- [x] A forbidden syscall or file open from the helper is blocked.

## Answer

Merged implementation `cf1b0d7226c1ef05cf297c64d658e50d4fadab67` in `c44318d453428cb2ab98a4cf3eb445a13017cdfe`. The merge retains the configured inactivity timeout and requires the confined X11 provider before event handling.

With `RUSTUP_TOOLCHAIN=1.100.1`, `cargo test -p sp-pinentry --features seccomp-probe --test pin_prompt -- --test-threads=1` passed all 8 tests (0 failed). The actual helper collected four digits and cancelled on Escape under Xvfb with the filter installed. Four separate helper processes died with SIGSYS for file open, socket creation, execve and ptrace probes. `cargo test -p sp-secmem pin_filter -- --test-threads=1` passed but selected no tests (15 filtered out).

`cargo fmt --all --check` passed. Strict clippy passed for the changed crates with `cargo clippy -p sp-secmem -p sp-dialog -p sp-pinentry --lib --bins --features sp-pinentry/seccomp-probe -- -D warnings`. An additional `--all-targets` run failed on `uninlined_format_args` in `crates/pinentry/tests/pin_prompt.rs:88`. This test-only lint is outside the merge-conflict changes.

`cargo build -p sp-pinentry --bin sp-pin-prompt` passed without test features. A `strings` scan of `target/debug/sp-pin-prompt` found none of `SP_PIN_PROMPT_SECCOMP_PROBE`, `SP_PIN_PROMPT_TEST_SCRIPT` or `SP_PINENTRY_TEST_LOG`.

The audited filter supports only Linux native x86_64. Other architectures fail closed with Unsupported; that path was not cross-compiled or executed. These checks do not prove namespace isolation or the private-agent transport.

## Comments

From ticket 06 (pinentry dialog): the helper binary must also call `harden_process` first. `sp-dialog` has a `test-support` feature (`sp_dialog::testing`: `Xvfb`, XTest typing, capture) for headless tests.

From ticket 07: `sp-pin-prompt` is a bin in `crates/pinentry`. The Gate finds it next to itself or via `--pin-prompt-program`.
