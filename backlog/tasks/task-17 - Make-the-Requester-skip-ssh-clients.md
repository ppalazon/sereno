---
id: TASK-17
title: Make the Requester skip ssh clients
status: Done
assignee: []
created_date: '2026-12-17T17:06:12Z'
updated_date: '2026-12-17T19:55:23Z'
labels:
  - ready-for-agent
milestone: m-1
dependencies: []
documentation:
  - backlog/docs/02-gate-sockets/doc-05 - Gate-sockets-spec.md
ordinal: 17000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Each ssh run is a new process, so without skipping it every ssh connection would be a new Requester and ask for the Access PIN. The Requester already skips GnuPG clients and git; the ssh family needs the same treatment so the program that ran ssh is the Requester and the dialog still shows ssh in the chain.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 ssh, scp, sftp, ssh-add and ssh-keygen are skipped when finding the Requester, matched by executable path in /usr/bin, /bin and /usr/local/bin
- [x] #2 A copy of ssh at another path, a process that only calls itself ssh, and a replaced ssh whose path ends in (deleted) behave as the existing git cases do (tests)
- [x] #3 The chain shown in the dialog keeps the skipped ssh client, for example ssh <- bash <- kitty
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
The Requester now skips ssh, scp, sftp, ssh-add and ssh-keygen, matched by executable path in /usr/bin, /bin and /usr/local/bin, and the dialog chain keeps the skipped client. Tests cover a copy at another path, a process that only calls itself ssh, and a replaced binary whose path ends in (deleted), as for git.
<!-- SECTION:FINAL_SUMMARY:END -->
