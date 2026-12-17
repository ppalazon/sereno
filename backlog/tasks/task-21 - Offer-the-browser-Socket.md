---
id: TASK-21
title: Offer the browser Socket
status: To Do
assignee: []
created_date: '2026-12-17T17:27:23Z'
labels:
  - ready-for-agent
milestone: m-1
dependencies:
  - TASK-18
documentation:
  - backlog/docs/02-gate-sockets/doc-05 - Gate-sockets-spec.md
ordinal: 21000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Some tools open the browser socket of the agent directly, and an unguarded one lets any program use my keys with the restrictions of a web page request but without the Access PIN. The browser Socket uses the extra command table and differs only in how the dialog and journal name it. gpg 2.4.9 never connects to it, so only clients that open its path use it.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The flag --enable-browser-socket starts a Gate listener at the gpgconf agent-browser-socket path; without it no such socket exists, and the Gate refuses to start when another process listens there
- [ ] #2 The browser Socket answers exactly as the extra Socket does, including GETINFO restricted answering OK and KEYINFO --list refused
- [ ] #3 The dialog, the PIN prompt and the journal name the Socket as web browser; an Access Session on the browser Socket grants nothing on extra or OpenPGP
- [ ] #4 The differential tests against the stock agent browser socket pass with the same enumeration, deviation tests and Lockout scenario as extra
<!-- AC:END -->
