---
id: TASK-09
title: Lock out after three wrong PINs
status: Done
assignee: []
created_date: '2026-12-17T13:01:02Z'
updated_date: '2026-12-17T13:42:16Z'
labels: []
milestone: m-0
dependencies:
  - TASK-07
documentation:
  - backlog/docs/01-sereno/doc-01 - Sereno-spec.md
ordinal: 9000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Three wrong Access PIN attempts trigger a Lockout: the PIN is discarded, the cache is flushed and the user is notified.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 After the third wrong PIN the Passphrase is needed again.
- [x] #2 A desktop notification is sent on Lockout.
- [x] #3 The PIN is also discarded when the Cached Key expires or the Gate stops.
<!-- AC:END -->

## Comments

<!-- COMMENTS:BEGIN -->
author: scratch-import
created: 2026-12-17T13:01:08Z

---

From TASK-07: do not use `RELOADAGENT` (it drops the command line, so the stock pinentry runs afterwards). Use `AgentLink::clear_passphrase` (`CLEAR_PASSPHRASE --mode=normal GRIP`).
There is no attempt counter yet. `AccessControl::reset` is the place for Lockout: it clears all known grips plus the one at hand and drops all PIN state.
A wrong PIN currently fails only that request, with ERR 67108951.

---
<!-- COMMENTS:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Three wrong PINs trigger one Lockout across Requesters and sign/decrypt requests. Attempts belong to the PIN record, including keys covered by agent last-passphrase reuse. A correct PIN resets the count. Cancellation and timeout do not count.

Lockout discards PINs, pending PINs, pinentry registrations and sessions. `CLEAR_PASSPHRASE --mode=normal` clears all known keygrips and last-passphrase reuse without `RELOADAGENT`. Notification failure does not undo Lockout.

The listener's 100 ms maintenance tick wipes expired PINs and sessions while idle, without a new connection or gated request. It clears at most one queued agent cache entry per tick. Failed clears retain only public keygrips and deny key use until cleared. Maintenance uses `try_lock` and bounded agent I/O so a stalled agent cannot hold shutdown indefinitely. Gate shutdown drops the remaining access state.

The production notifier launches `notify-send` directly, limits its environment, escapes process-name markup and bounds child cleanup. Tests use an injected delivery recorder or stand-in executable. Delivery to a real desktop notification daemon was not verified.

Evidence: implementation commits `061a3e179a` and `8eb3b31850`, integrated by merge `a6167aceaf0d5f4346ea3821573db87dbf34bf8d`. Focused checks after the formatting and normal-build import fix in `f71555d6a8` used `RUSTUP_TOOLCHAIN=1.100.1`:

- `cargo test -p sereno-pinentry --test lockout --test access_pin`: exit 0, 28 passed, including idle expiry and bounded shutdown with a stalled agent.
- `cargo test -p sereno-gate --test policy --test lifetime --test notify -- --nocapture`: exit 0, 18 executed cases passed. The real-namespace lifetime case printed `SKIPPED` because this host refuses unprivileged user namespaces. That case is not a verified pass.
- `cargo test -p sereno-gate --lib access::tests`: exit 0, 2 passed.
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy -p sereno-gate -p sereno-pinentry --lib --bins -- -D warnings`: exit 0.

The seam tests use real agents, throwaway keys, real helper binaries, scripted dialogs, Xvfb and ManualClock with the test-only unisolated launcher. Real namespace isolation and kill-with-Gate behavior remain unverified.
<!-- SECTION:FINAL_SUMMARY:END -->
