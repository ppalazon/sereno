---
id: TASK-15
title: Verify end to end with real gpg and git, and write setup notes
status: Done
assignee: []
created_date: '2026-12-17T13:01:03Z'
updated_date: '2026-12-17T13:42:17Z'
labels: []
milestone: m-0
dependencies:
  - TASK-08
  - TASK-09
  - TASK-10
  - TASK-11
  - TASK-12
  - TASK-13
  - TASK-14
documentation:
  - backlog/docs/01-sereno/doc-01 - Sereno-spec.md
ordinal: 15000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The full flow works on the user's X11 session with real gpg and git commit -S, with a short setup guide.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 First use asks for Passphrase and PIN; a second program is asked for the PIN; Lockout works.
- [x] #2 git commit -S in a row does not re-prompt within an Access Session.
- [x] #3 Setup notes cover namespaces, starting the Gate and the opt-in phrase.
<!-- AC:END -->

## Comments

<!-- COMMENTS:BEGIN -->
author: scratch-import
created: 2026-12-17T13:01:09Z

---

From TASK-08: Gate timing flags are `--cache-ttl` (8h), `--session-idle-timeout` (5m), `--session-hard-cap` (30m), and `--dialog-timeout` (60s). Values accept seconds or s/m/h/d suffixes, with separate or equals syntax. Zero, overflow, fractions, and a hard cap below idle are rejected.

---

author: scratch-import
created: 2026-12-17T13:01:09Z

---

From TASK-04 (Gate relay): the `real_namespace_*` tests (`crates/gate/tests/namespace.rs`, `lifetime.rs`) print SKIPPED without user namespaces. Run them on a host with user namespaces. They are the only check of the real isolation, kill-with-Gate and non-dumpable `/proc/self/uid_map` handling. See `open-risks.md` R1.

---
<!-- COMMENTS:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
All three checks pass on this host, which refuses user namespaces: the runs below use the agent without namespaces. Nothing here verified the isolation itself.

**What ran.** `crates/pinentry/tests/gpg_e2e.rs` drives real `gpg` 2.4.9 and real `git commit -S` through the Gate, the real `sereno-pinentry` and `sereno-pin-prompt`, and real dialogs on Xvfb. XTest typing stands in for the user. Three scenarios cover the acceptance list: `first_use_and_a_second_program` (Passphrase and PIN at first use, the triggering program not asked again, a second program asked for the PIN alone, a wrong PIN refused), `git_commits_in_a_row` (three `git commit -S` from one shell open one dialog and all verify; another shell is asked for the PIN) and `lockout` (three wrong PINs from a second program, then the approved program needs the Passphrase again and the old PIN is worthless). Each scenario runs in process (the Gate library, agent without namespaces) and through the real `sereno-gate` program. `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` pass (44 test binaries, 0 failures).

**What was skipped.** This host refuses unprivileged user namespaces (`unshare --user --mount true` fails with `No space left on device`), so the `through_the_gate_program` variants and the three `real_namespace_*` tests print `SKIPPED:` and pass without running. Real isolation, the agent dying with the Gate under the real launcher, and the program variants of the three scenarios are not verified. The program variants were run once with `sereno-gate` temporarily built to start the agent unisolated (a local patch, not kept) and the namespace probe forced to true: all three passed, including the Lockout entry in a fake journal socket. That shows the flags, the journal and shutdown by `SIGTERM` work. It does not show namespaces.

**Bug found and fixed.** `git commit -S` in a row asked for the PIN every time. The Requester was `git`, a new process per commit, so no Access Session could cover the next commit. `git` is now a forwarder in `requester.rs`: skipped when finding the Requester (the program that ran `git` is the Requester) and kept in the displayed chain (`git ← bash ← kitty`). `GLOSSARY.md` states the rule. A process that is orphaned below a `git` falls back to the connecting process and is marked weak, as for any broken chain.

**Setup notes.** `docs/setup.md`: user namespaces, building, starting the Gate with every flag, pointing `gpg` at the Gate (standard socket, `no-autostart`), the opt-in Verification Phrase, troubleshooting, rollback and known limits. Its first section says which steps ran. The `systemctl` commands and `journalctl --user -t sereno-gate` have not run.

**Still open.** Open risk R1 (the user namespace may weaken the non-dumpable protection) can only be tested on a host with namespaces; the `real_namespace_*` tests and the program variants should be run on one before the feature is called done.
<!-- SECTION:FINAL_SUMMARY:END -->
