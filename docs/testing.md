# Testing the tests: coverage and mutation testing

This document says how to run two tools that check the test suite itself, and how to read what they report. `cargo-llvm-cov` shows which code the tests run. `cargo-mutants` shows whether the tests fail when the code changes. A test can run code and still check nothing. Only the second tool finds that.

It does not say how to run the tests themselves, or what they prove about the Gate. See `crates/gate/README.md` and `docs/security-tests.md`.

Status: draft. Neither tool has run on this repository yet. The settings in `mise.toml` and `.cargo/mutants.toml` come from the tools' documentation, not from a run. The first run sets the baseline, and its numbers go into the first change that adjusts a setting. There is no coverage threshold, because nobody has measured one.

All steps are safe: they write only under `target/`, `mutants.out/` (ignored by git) and the temporary directory. Both tools run the whole test suite, which starts real `gpg-agent`, `Xvfb` and `sshd` processes.

## Prerequisites

| Need | Check |
|---|---|
| `mise` with the tools of `mise.toml` | `mise install`, then `cargo mutants --version` and `cargo llvm-cov --version` |
| GnuPG 2.4 (`gpg`, `gpg-agent`, `gpgconf`) | `gpg --version` |
| `scdaemon`, so that the reference agent answers `SCD` commands as the checked-in matrix records | `ls /usr/lib/gnupg/scdaemon /usr/libexec/scdaemon` shows one |
| `Xvfb` | `command -v Xvfb` |
| `sshd`, run without privileges by the tests | `ls /usr/sbin/sshd /usr/bin/sshd` shows one |
| `ssh`, `ssh-add`, `git`, `openssl` | `command -v ssh ssh-add git openssl` |
| Unprivileged user namespaces | `unshare --user --mount true && echo namespaces ok` |
| Room for a second build tree: mutation testing copies the workspace into `$TMPDIR` and builds and runs the tests there | `df -h "${TMPDIR:-/tmp}"` shows several GB free, and `findmnt -T "${TMPDIR:-/tmp}"` shows no `noexec` |

If `/tmp` is a small or `noexec` filesystem, point `TMPDIR` at a short directory on a larger one before step 4, for example `export TMPDIR=$HOME/.t && mkdir -p $TMPDIR`. Keep the path short: Unix socket paths are limited to 108 bytes, and the tests put sockets under it. The tests that hard-link their own executable do it inside the target directory (`CARGO_TARGET_TMPDIR`), so the target directory and `$TMPDIR` need not share a filesystem.

## Steps

1. Install the tools. This installs `cargo-mutants` and `cargo-llvm-cov` at the versions pinned in `mise.toml`, and the `llvm-tools` component of Rust. Without `cargo-binstall` on the host, `mise` compiles both from source.

   ```sh
   mise install
   ```

2. Check that the baseline passes in the real tree. A skipped test must fail here. See [Skipped tests](#skipped-tests).

   ```sh
   cargo build --workspace
   SERENO_REQUIRE_SECURITY_TESTS=1 cargo test --workspace
   ```

   If a test fails or skips, fix the host or the test first. Both tools give meaningless results on a failing suite.

3. Run coverage.

   ```sh
   mise run coverage
   ```

   The task cleans old profiles, runs every test of the workspace instrumented, prints a summary, and writes two reports:

   - `target/llvm-cov/html/index.html`, one page per source file with the lines that no test ran.
   - `target/llvm-cov/lcov.info`, for an editor or a coverage service.

   The integration tests start the real `sereno-gate` and `sereno-pinentry` programs. `cargo-llvm-cov` builds them instrumented and the processes write their profiles through the environment they inherit. The task runs `cargo llvm-cov --no-report` once and then `cargo llvm-cov report` three times, so the tests run once. `--continuous-mode` keeps the profile of a process that a test kills, such as the Gate. `--no-fail-fast` runs every test target even after one fails; a test that fails under coverage is a real test failure, so report it and do not rerun without coverage to make it pass.

4. List what mutation testing will examine, then run it.

   ```sh
   cargo mutants --list-files
   cargo mutants --list | wc -l
   mise run mutants
   ```

   Each mutant costs one build and one run of the tests of three crates (`sereno-gate`, `sereno-pinentry`, `sereno-control`). The run time is the number printed by the second command, times the time of one test run. Run it in a terminal that stays open, or under `tmux`.

   The task examines the files listed in `.cargo/mutants.toml`: the Gate's `ssh`, `command_policy`, `sessions`, `fingerprint`, `requester`, `access`, `policy`, `relay`, `audit`, `config` and `gate` modules, and the `sereno-control` crate (`SocketKind` and the control socket's wire format). It runs one job at a time.

5. For the whole workspace, with the tests of every crate against every mutant:

   ```sh
   mise run mutants-all
   ```

6. To examine one file again after you changed it, or a part of it:

   ```sh
   mise run mutants -- --file crates/gate/src/ssh.rs
   mise run mutants -- --re 'SocketKind'
   ```

   Arguments after `--` go to `cargo mutants`. A `--file` option replaces the file list of the configuration.

## Skipped tests

A test that finds a missing prerequisite (`gpg-agent`, `Xvfb`, user namespaces) prints `SKIPPED:` and passes. To `cargo-mutants` and `cargo-llvm-cov` a skip is a pass, so mutants in code that only skipped tests reach would look caught, and the coverage of that code would look empty for no reason. With `SERENO_REQUIRE_SECURITY_TESTS=1` a skip fails the test. Both mise tasks set it. The meaning of the variable is in `docs/security-tests.md`.

One case stays a pass under the variable: a test that prints `NOT APPLICABLE:` (the refusals of `crates/gate/tests/namespace.rs`) has nothing to observe on a host that allows user namespaces. Mutants in the refusal paths can only be missed on such a host. Treat them as unobserved, not as a gap in the tests.

## Reading the coverage report

1. Open `target/llvm-cov/html/index.html`. Start with the files of the default mutation scope.
2. For each uncovered line, decide whether a test through a Socket should reach it. A refusal branch that no test provokes is the usual finding.
3. Do not read a high number as a good test suite. A line counts as covered when a test runs it, whether or not the test checks the result.

Code that only a process with a cleared environment runs can show as uncovered although tests run it. `sereno-gate` starts `sereno-pin-prompt` with a cleared environment (`crates/gate/src/prompter.rs`), and several tests do the same with the programs they run. Such a process does not inherit the profile location of `cargo-llvm-cov`. It writes a `default_*.profraw` file into its working directory, which the report ignores. Git ignores those files. This is expected from how `LLVM_PROFILE_FILE` works, not an observed result.

## Reading the mutation report

`cargo mutants` prints the missed mutants and the timeouts. `mutants.out/` holds the rest: `missed.txt`, `caught.txt`, `timeout.txt`, `unviable.txt`, `outcomes.json`, one diff per mutant in `diff/` and one log per mutant in `logs/`. A new run renames `mutants.out` to `mutants.out.old` and deletes the older `mutants.out.old`. The exit code is 0 when every mutant was caught, 2 when some were missed, 3 on timeouts and 4 when the baseline fails.

| Outcome | Meaning | Action |
|---|---|---|
| caught | A test failed with the change applied. | None. |
| missed | Every test passed with the change applied. The test suite does not check this behaviour, or the change is equivalent to the original. | See below. |
| timeout | The tests ran past the limit. The change may hang the code, or the limit is too low for this host. | Read `logs/` for the mutant. If it hangs, a test that bounds the wait is a candidate. Otherwise raise `minimum_test_timeout` in `.cargo/mutants.toml`. |
| unviable | The change does not compile. | None. |

### What to do with a missed mutant

1. Read its diff in `mutants.out/diff/` and its line in `missed.txt`.
2. Decide what behaviour a client or an operator would see if the code did what the diff says. If you cannot name one, go to the next section.
3. Write a test for that behaviour through the Socket seam: a client connects to a Gate Socket, sends a request, and the test checks the answer, the audit entry or the dialog. Do not assert on a private function or on the mutated line itself.
4. Run `mise run mutants -- --file <the file>`. The mutant must now be caught. If it still is not, the test does not reach the code, so read the coverage report for that line.

### A mutant that is equivalent

A mutant is equivalent when no input can tell it from the original, for example a changed value that the next line overwrites. Do not leave it unlisted and do not ignore it in a review. Record it:

1. Add a pattern to `exclude_re` in `.cargo/mutants.toml` that matches only this mutant. Use the function name and the replacement from `missed.txt`.
2. Write the reason above the pattern, in one sentence that says why no input tells the two apart.
3. Put the change in a pull request of its own, so a reviewer can challenge the reason.

## Why the tasks have these settings

| Setting | Reason |
|---|---|
| `SERENO_REQUIRE_SECURITY_TESTS=1` | A skip is a pass for both tools. See [Skipped tests](#skipped-tests). |
| `cargo build --workspace` in step 2 | The Gate looks for `sereno-pinentry` and `sereno-pin-prompt` next to its own executable. `cargo test --workspace` and the `test_package` list build them in the same target directory. |
| `--jobs 1` | Tests start `gpg-agent` processes whose sockets live under `/run/user/<uid>/gnupg/d.*`, and `Xvfb` servers. Parallel mutant runs multiply that and slow every test. |
| No `--baseline=skip` | `cargo-mutants` runs the tests on the unmutated copy first and stops with exit code 4 when they fail. Without that check a failing suite would make every mutant look caught. |
| `test_package` and `minimum_test_timeout` in `.cargo/mutants.toml` | See the comments there. The timeout values are guesses. |
| The copy in `$TMPDIR` | `cargo-mutants` builds and tests a copy of the workspace there, so the original `target/` is untouched and the copy needs its own space. |

## Limits

- Mutation testing shows that a test fails when the code changes. It does not show that the test checks the right thing, or that every behaviour has a test. A caught mutant means some test failed, for any reason. The log of a caught mutant shows which test failed.
- `cargo-mutants` makes simple changes: a return value, an operator, a removed call. It does not make a bug that depends on the order of two requests, on timing, or on what the agent behind the Gate does.
- Coverage counts code that ran. It says nothing about what the tests asserted.
- The exclusions in `.cargo/mutants.toml` are judgements. `sys.rs` is excluded because its mutants say nothing about the tests, not because its code is safe.

## Troubleshooting

### The baseline fails

**Symptom**: `cargo mutants` ends with exit code 4 and `mutants.out/logs/baseline.log` shows a failing test.

**Cause**: The tests fail in the copied tree, for example for a missing prerequisite (a skip is a failure here), or no room or `noexec` in `$TMPDIR`.

**Fix**: run step 2 in the checkout. If it passes there, read the first failing test in `mutants.out/logs/baseline.log` and compare the copy's environment with the checkout's: `$TMPDIR`, free space, `noexec`.

### Many timeouts

**Symptom**: `timeout.txt` lists many mutants that are not loops.

**Cause**: The limit is the larger of `minimum_test_timeout` and `timeout_multiplier` times the baseline. A host that is busy during the baseline and idle afterwards, or the reverse, gives a wrong limit.

**Fix**: run on an idle host, or raise `minimum_test_timeout` in `.cargo/mutants.toml`.
