---
id: TASK-07
title: Require the Access PIN from a second Requester
status: Done
assignee: []
created_date: '2026-12-17T13:01:02Z'
updated_date: '2026-12-17T13:42:16Z'
labels: []
milestone: m-0
dependencies:
  - TASK-05
  - TASK-06
documentation:
  - backlog/docs/01-sereno/doc-01 - Sereno-spec.md
ordinal: 7000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The first dialog also takes the Access PIN (entered once). It is pending, then active after the agent reports success for that key. A different Requester must then enter the PIN.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The Requester is the nearest non-GnuPG-client ancestor, identified by PID, start time and executable path; a broken chain falls back to the connecting process.
- [x] #2 The PIN prompt runs in a separate helper process; the Gate does the comparison; the PIN lives only in locked memory.
- [x] #3 The program that triggered the first prompt gets an Access Session automatically.
- [x] #4 A wrong passphrase discards the pending PIN.
- [x] #5 Seam: the Gate's socket with a scripted dialog.
<!-- AC:END -->

## Comments

<!-- COMMENTS:BEGIN -->
author: scratch-import
created: 2026-12-17T13:01:08Z

---

From TASK-01 findings (findings.md §3, §1, §6): the agent sends `INQUIRE PINENTRY_LAUNCHED <pid>`; match that pid to the pinentry's control socket (`SO_PEERCRED`) to tie a request to a pinentry.
Silent reuse: a key that shares the passphrase of an unlocked key is reused with no pinentry, so it is covered by the active PIN of the most recent unlock; if `KEYINFO` shows it cached but the Gate holds no PIN, flush it with `CLEAR_PASSPHRASE`.
`/proc/<pid>/exe` is unreadable for non-dumpable same-user processes: identify the Requester by PID + start time + comm when the exe path is unavailable.

---

author: scratch-import
created: 2026-12-17T13:01:08Z

---

From TASK-04 (Gate relay): the policy seam has no hook yet for the agent's final OK/ERR. `relay::run` has the `Outcome` after `transact`; TASK-07 must add the hook there.
`Gate::start` must run on a long-lived thread: `PR_SET_PDEATHSIG` is bound to the launching thread, so the agent dies when that thread exits.

---

author: scratch-import
created: 2026-12-17T13:01:08Z

---

From TASK-05 (gate policy): `GatedRequest` has only the operation (Sign|Decrypt): no peer/Requester info and no keygrip. The session policy cannot see the agent's replies. Ticket 07 must add those hooks in `relay::run`.
`GETINFO pid` is denied by the real `CommandPolicy`; tests needing the agent pid read it from the greeting or use `AllowAll`.
The Assuan parser strips leading spaces from parameters before the policy sees them; the relay forwards the parsed form.

---

author: scratch-import
created: 2026-12-17T13:01:08Z

---

From TASK-06 (pinentry dialog): the pending PIN and Verification Phrase are not wired into `Prompter`, which builds the form only from the Assuan request. The Gate must supply them (control socket); the `Form` already has two logical fields (`Form::secrets`, PIN field digits-only, max 4) and `InfoKind` lines (`VerificationPhrase`, `UntrustedText`, ...).
x11rb event loop caveat: call `poll_for_event()` after `flush()` and before `poll(2)`, or queued events sit unseen (see `Session::next_event`).

---
<!-- COMMENTS:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
- The Requester is resolved from `/proc` (`ProcFs::resolve`): the nearest non-GnuPG-client ancestor, identified by PID, start time and exe path (comm when the exe is unreadable). A broken or unreadable chain falls back to the connecting process and is marked weak (`Requester::is_weak`); `chain`/`describe` ("git ← bash ← kitty") are kept for TASK-10.
- The first dialog (`sereno-pinentry`) takes passphrase and PIN. The PIN is pending, becomes active through the relay's reply hook when the agent reports success for that key, and the trigger gets its Access Session at once. A wrong passphrase, cancel or abandoned unlock discards the pending PIN.
- A second Requester is prompted by the `sereno-pin-prompt` helper (bin in `crates/pinentry`, own process, hardened). The Gate compares with `SecretBuf::ct_eq`; the PIN lives only in locked memory. A wrong PIN fails only that request (ERR 67108951); there is no attempt counter yet.
- `AccessControl` is the `GateDecision`. Time comes from an injectable `Clock` (`ManualClock` in tests); `SessionTimings` holds 5 min idle and 30 min hard cap. The PIN ends with the cached key.
- The relay answers `INQUIRE PINENTRY_LAUNCHED` itself and holds the agent's final OK/ERR until `completed` ran. A control socket `<runtime>/control` (crate `sereno-control`) carries pending PINs to the pinentry; it only accepts the pid the agent announced.
- Keys that share a passphrase are covered by the latest PIN; a cached key without a Gate PIN is flushed with `CLEAR_PASSPHRASE`; unprotected keys need no PIN.
- Caveat: all tests use the unisolated agent launcher; behaviour inside the namespace sandbox is not verified.
<!-- SECTION:FINAL_SUMMARY:END -->
