---
id: TASK-13
title: Write an audit journal
status: Done
assignee: []
created_date: '2026-12-17T13:01:03Z'
updated_date: '2026-12-17T13:42:16Z'
labels: []
milestone: m-0
dependencies:
  - TASK-05
  - TASK-09
documentation:
  - backlog/docs/01-sereno/doc-01 - Sereno-spec.md
ordinal: 13000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Every Gate decision (allowed, denied, Lockout, blocked command, paste) goes to the user journal without secrets.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Each decision type produces a journal entry.
- [x] #2 No Passphrase, PIN or phrase ever appears in a log line.
<!-- AC:END -->

## Comments

<!-- COMMENTS:BEGIN -->
author: scratch-import
created: 2026-12-17T13:01:09Z

---

From TASK-11 (paste): the dialog's `Answer` does not report whether a paste happened. A small API addition is needed so the journal can record paste events.

---

author: scratch-import
created: 2026-12-17T13:01:09Z

---

From TASK-09 (Lockout): `AccessControl::lockout(request, keygrip)` is the single transition. It has Requester, operation and keygrip available. Emit the Lockout audit event there before the best-effort desktop notification, even if clearing the agent cache fails.

---

author: scratch-import
created: 2026-12-17T13:01:09Z

---

`demand_pin` distinguishes wrong PIN, correct PIN, cancellation, timeout and helper failure. Never log `SecretBuf`, entered PINs or pending PINs. Ordinary wrong PIN and Lockout both return BAD_PIN code `67108951`. Record the transition explicitly instead of inferring it from that code.

---
<!-- COMMENTS:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Every Gate decision is one entry in the user's systemd journal (`journalctl --user -t sereno-gate`). `Journal` writes the native protocol to `/run/systemd/journal/socket` with a plain datagram socket, so there is no new dependency. `sereno-gate --journal-socket PATH` moves the socket; the tests bind their own where `journald` would be. A journal that cannot be written never fails a decision: the first loss is reported on standard error.

| `SERENO_EVENT` | Written by | Fields |
|---|---|---|
| `allowed` | `CommandPolicy`, a `PKSIGN`/`PKDECRYPT` that goes on to the agent | requester, operation, keygrip |
| `denied` | `CommandPolicy`, a gated command that is refused (wrong PIN, cancel, Lockout, no display) | the same, error code, reason |
| `blocked` | `CommandPolicy`, a command that is refused or dropped | requester, command name, option name for `OPTION`, action |
| `lockout` | `AccessControl::lockout`, before the desktop notification | requester, keygrip |
| `paste` | `AccessControl`, on a notice from the pinentry | requester, keygrip |

No entry holds a Passphrase, PIN, phrase or command parameter. A blocked command is logged by name only, and an `OPTION` by the name before `=`. Process names and client text are stripped of control and direction characters and cut to 200 characters, so a Requester cannot forge a field. A paste entry carries neither the text nor its length.

Paste reaches the Gate through a new control-socket request (`sereno_control::PASTE_NOTICE`: one type byte and the keygrip). The dialog's `Answer::Secrets` now has a `pasted` flag, set when a paste was accepted into a field; `sereno-pinentry` sends the notice when it is set. The Gate accepts the notice only from the pinentry of the request in flight, for that request's key. The scripted provider has a `pasted-secrets` word for tests.

Tests: `crates/gate/tests/audit.rs` (the journal writer against a fake `journald`), `crates/pinentry/tests/audit.rs` (seam 1: each decision type through the real Gate, the Lockout entry present when the notification is sent, a scan of all entries for the planted passphrase, PIN, wrong PIN and secrets hidden in blocked commands), `crates/pinentry/tests/stdio.rs` (seam 2: paste notice sent and not sent), `crates/control/tests/frame.rs`, and `the_answer_says_whether_text_was_pasted` in `crates/dialog/tests/paste.rs` (Xvfb).

Not verified: delivery to a real `journald`; the paste notice from the real X11 dialog through a real pinentry (the dialog flag and the notice are tested separately).
<!-- SECTION:FINAL_SUMMARY:END -->
