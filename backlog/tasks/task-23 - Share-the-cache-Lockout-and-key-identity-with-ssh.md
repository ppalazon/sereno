---
id: TASK-23
title: Share the cache, Lockout and key identity with ssh
status: To Do
assignee: []
created_date: '2026-12-17T17:27:35Z'
labels:
  - ready-for-agent
milestone: m-1
dependencies:
  - TASK-19
documentation:
  - backlog/docs/02-gate-sockets/doc-05 - Gate-sockets-spec.md
ordinal: 23000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The agent keeps one passphrase cache for the standard and ssh sockets but ages it with its own, shorter ssh lifetimes, and an ssh key may not be in the OpenPGP keyring the dialog reads. Without this, an ssh unlock could expire on a different clock than the Access PIN, and a Lockout or the dialog could miss an ssh-only key.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The agent is started with --default-cache-ttl-ssh and --max-cache-ttl-ssh equal to --cache-ttl
- [ ] #2 A passphrase cached by an ssh sign is flushed by a Lockout and shows as not cached afterwards; the next use through any Socket asks for the Passphrase
- [ ] #3 When the key is not in the OpenPGP keyring the dialog shows the ssh fingerprint and comment
- [ ] #4 A key the agent flags confirm keeps the agent own confirmation dialog after the Access PIN check
- [ ] #5 Expiry of the Cached Key ends the Access PIN for ssh use as for the OpenPGP socket (test with a short cache-ttl)
<!-- AC:END -->
