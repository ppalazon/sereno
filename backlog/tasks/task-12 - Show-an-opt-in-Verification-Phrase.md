---
id: TASK-12
title: Show an opt-in Verification Phrase
status: Done
assignee: []
created_date: '2026-12-17T13:01:03Z'
updated_date: '2026-12-17T13:42:16Z'
labels: []
milestone: m-0
dependencies:
  - TASK-07
documentation:
  - backlog/docs/01-sereno/doc-01 - Sereno-spec.md
ordinal: 12000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
At Gate start the user can opt in to a Verification Phrase from a command (for example fortune) or an inherited fd; it appears in every genuine dialog.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The Gate runs the command itself with no shell; output sanitized to printable text, about 200 characters at most.
- [x] #2 If the command fails the Gate refuses to start.
- [x] #3 The phrase never appears in argv, environment or files; it reaches pinentry and the dialog over the private control socket.
<!-- AC:END -->

## Comments

<!-- COMMENTS:BEGIN -->
author: scratch-import
created: 2026-12-17T13:01:09Z

---

From TASK-07: the control socket is at `<runtime>/control` (0600, env `SERENO_GATE_CONTROL` for the agent); its wire format lives in the `sereno-control` crate.

---
<!-- COMMENTS:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
The Gate takes the phrase at start from `--verification-phrase=COMMAND` or `--verification-phrase-fd N` (N >= 3, mutually exclusive) and holds it in locked memory.

- The command is split into argv by the Gate and run directly: no shell, no expansion, stdin closed, stderr dropped, 2 second limit, process group killed afterwards. Only stdout is read (8 KiB).
- The text is sanitized to printable ASCII: ANSI sequences, controls and non-ASCII bytes are removed, whitespace is collapsed, and at most 200 characters are kept.
- A failed command, a non-zero exit, a timeout, empty output or oversized output makes the Gate refuse to start. The message names no command text or output.
- The inherited fd is closed after reading.
- The phrase is never in argv, environment or files. The agent's pinentry fetches it over the private control socket (`PHRASE_REQUEST`), answered only to the pinentry the Gate launched. The PIN dialog helper reads it from a private stdin pipe after the dialog context.
- It is shown in a highlighted block in every dialog: passphrase, confirm, message and the Access PIN prompt. The block is sized to the phrase. The form's `Debug` output never prints it.
- Limit: an X11 screen capture can still copy the displayed phrase.

Seams: sanitizing, parsing and failure cases; CLI option errors and fd handoff; the control-socket exchange and a stranger refused (`access_pin`); all four dialog kinds through a scripted provider; real X11 pixel comparison of the pinentry and the helper dialogs; no phrase in argv, environment, runtime files or logs.
<!-- SECTION:FINAL_SUMMARY:END -->
