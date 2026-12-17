---
id: TASK-20
title: Verify the Gate sockets end to end and update the guides
status: To Do
assignee: []
created_date: '2026-12-17T17:06:33Z'
updated_date: '2026-12-17T17:27:44Z'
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
- [ ] #1 Real ssh with ssh-add -l, a git push over ssh and a git commit -S each ask for the Access PIN per Socket as the spec says, with the Requester shown as the program that ran ssh or git
- [ ] #2 A forwarded extra socket (RemoteForward to agent-extra-socket) lets a remote-style gpg sign after the Access PIN is proven
- [ ] #3 Lockout, expiry and audit behave on every Socket as on the OpenPGP socket, shown by one scenario per Socket
- [ ] #4 The setup guide covers the three flags, SSH_AUTH_SOCK from gpgconf --list-dirs agent-ssh-socket, the systemd sockets to mask, and its Known limits no longer say the extra, browser and ssh sockets are unreachable
- [ ] #5 The Sereno spec Sockets text and the design note no longer say the sockets are unreachable
<!-- AC:END -->
