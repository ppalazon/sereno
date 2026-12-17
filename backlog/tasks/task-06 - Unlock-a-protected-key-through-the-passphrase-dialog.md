---
id: TASK-06
title: Unlock a protected key through the passphrase dialog
status: Done
assignee: []
created_date: '2026-12-17T13:01:02Z'
updated_date: '2026-12-17T13:42:15Z'
labels: []
milestone: m-0
dependencies:
  - TASK-04
documentation:
  - backlog/docs/01-sereno/doc-01 - Sereno-spec.md
ordinal: 6000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The agent spawns the new pinentry, which shows an X11 dialog and returns the Passphrase; a protected key then works through the Gate.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The dialog grabs keyboard and pointer, masks input and never echoes secrets.
- [x] #2 60 s with no input counts as a cancel, not a failed attempt; cancel gives gpg a clean error.
- [x] #3 No usable X11 display, or a Wayland-only session, fails closed with an Assuan error.
- [x] #4 Seams: pinentry over stdio Assuan with a scripted prompt provider; the dialog under a headless X server.
<!-- AC:END -->

## Comments

<!-- COMMENTS:BEGIN -->
author: scratch-import
created: 2026-12-17T13:01:08Z

---

From TASK-01 findings (findings.md §4, §7, §8): the pinentry must answer `CLEARPASSPHRASE` with `OK` (the agent sends it on `CLEAR_PASSPHRASE`), ignore `OPTION no-grab` and the `--display` argument, and always grab.
Ignore key events with `send_event` set.
Add a user-triggered 'yield grabs' key so KeePassXC auto-type can work: a held grab blocks its hotkey; the dialog releases both grabs on the key and re-grabs after a timeout (prototype `x11/g3.c`, §7).

---

author: scratch-import
created: 2026-12-17T13:01:08Z

---

From TASK-04 (Gate relay): the agent runs `--supervised` with `--keep-display`. The X11 bind mounts were not implemented: the agent sees the whole filesystem (no `pivot_root`), so it can already reach the X11 socket. See `open-risks.md` R2.

---

author: scratch-import
created: 2026-12-17T13:01:08Z

---

From TASK-05 (gate policy): `crates/gate/tests/policy.rs` has reusable `Xvfb::start()` (`-displayfd 1`, parallel-safe) and `StubPinentry` (sh script that logs argv/env/commands and answers GETPIN with a fixed passphrase) helpers.

---
<!-- COMMENTS:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
- `sereno-dialog` (X11 dialog) and `sereno-pinentry` (Assuan pinentry over stdio) are built; `sereno-gate` defaults `--pinentry-program` to the `sereno-pinentry` next to it.
- Keyboard and pointer grabs and input masking are verified under Xvfb, including a pixel-identical render test showing typed secrets never reach the screen.
- The 60 s inactivity timeout counts as a cancel; tested only with a short timeout. Cancel gives gpg a clean "Operation cancelled" error.
- No display, Wayland-only, and dialog failures return distinct Assuan errors (fail closed).
- End to end with real gpg behind the Gate, real `CommandPolicy`, unisolated launcher: sign succeeds after typing the passphrase into the real dialog; cancel fails cleanly.
- F2 yields both grabs for a timeout so auto-type can work, then re-grabs; key events with `send_event` are ignored in the dialog.
- The shipping `sereno-pinentry` binary has no scripted provider; it exists only behind a feature enabled by the crate's own dev-dependency.
<!-- SECTION:FINAL_SUMMARY:END -->
