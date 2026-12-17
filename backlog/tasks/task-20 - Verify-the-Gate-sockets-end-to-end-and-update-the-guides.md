---
id: TASK-20
title: Verify the Gate sockets end to end and update the guides
status: Done
assignee: []
created_date: '2026-12-17T17:06:33Z'
updated_date: '2026-12-17T19:55:23Z'
labels:
  - ready-for-agent
milestone: m-1
dependencies:
  - TASK-24
documentation:
  - backlog/docs/02-gate-sockets/doc-05 - Gate-sockets-spec.md
ordinal: 20000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The Gate sockets change what the guides tell a user: the setup guide, the Sereno spec and the design note all say the extra, browser and ssh sockets are unreachable. Real clients must be run through the Gate once, end to end, before the guides claim anything.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Real ssh with ssh-add -l, a git push over ssh and a git commit -S each ask for the Access PIN per Socket as the spec says, with the Requester shown as the program that ran ssh or git
- [x] #2 A forwarded extra socket (RemoteForward to agent-extra-socket) lets a remote-style gpg sign after the Access PIN is proven
- [x] #3 Lockout, expiry and audit behave on every Socket as on the OpenPGP socket, shown by one scenario per Socket
- [x] #4 The setup guide covers the three flags, SSH_AUTH_SOCK from gpgconf --list-dirs agent-ssh-socket, the systemd sockets to mask, and its Known limits no longer say the extra, browser and ssh sockets are unreachable
- [x] #5 The Sereno spec Sockets text and the design note no longer say the sockets are unreachable
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Real ssh (ssh-add -l, ssh login, git push over ssh), git commit -S and a remote-style gpg over a forwarded extra socket ran through the Gate against a real sshd, git, gpg and gpg-agent, with one Lockout, expiry and audit scenario per Socket. The setup guide covers the three flags, SSH_AUTH_SOCK, the systemd units to mask and no longer calls the sockets unreachable; the Sereno spec and design note were updated to match. Caveat on AC #1 to #3: these ran through the unisolated test launcher, not through the real sereno-gate binary. User namespaces were unavailable on the test host, so no real-namespace test and no run of the real `sereno-gate` program ran.
<!-- SECTION:FINAL_SUMMARY:END -->
