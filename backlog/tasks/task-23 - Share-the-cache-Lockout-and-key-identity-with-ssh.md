---
id: TASK-23
title: Share the cache, Lockout and key identity with ssh
status: Done
assignee: []
created_date: '2026-12-17T17:27:35Z'
updated_date: '2026-12-17T19:55:23Z'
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
- [x] #1 The agent is started with --default-cache-ttl-ssh and --max-cache-ttl-ssh equal to --cache-ttl
- [x] #2 A passphrase cached by an ssh sign is flushed by a Lockout and shows as not cached afterwards; the next use through any Socket asks for the Passphrase
- [x] #3 When the key is not in the OpenPGP keyring the dialog shows the ssh fingerprint and comment
- [x] #4 A key the agent flags confirm keeps the agent own confirmation dialog after the Access PIN check
- [x] #5 Expiry of the Cached Key ends the Access PIN for ssh use as for the OpenPGP socket (test with a short cache-ttl)
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
The agent starts with --default-cache-ttl-ssh and --max-cache-ttl-ssh equal to --cache-ttl. A Lockout flushes a passphrase cached by an ssh sign, expiry of the Cached Key ends the Access PIN for ssh, the dialog shows the ssh fingerprint and comment for a key outside the OpenPGP keyring, and the agent's own confirm dialog stays. Caveat: the key comment path was exercised only with the agent's (none) comment.
<!-- SECTION:FINAL_SUMMARY:END -->
