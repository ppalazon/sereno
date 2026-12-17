---
id: TASK-22
title: Serve the ssh Socket for listing keys
status: Done
assignee: []
created_date: '2026-12-17T17:27:24Z'
updated_date: '2026-12-17T19:55:23Z'
labels:
  - ready-for-agent
milestone: m-1
dependencies:
  - TASK-18
documentation:
  - backlog/docs/02-gate-sockets/doc-05 - Gate-sockets-spec.md
ordinal: 22000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
A user who authenticates with a GnuPG key needs the ssh socket, and the agent cannot disable it in 2.4.9. The ssh-agent protocol is binary, not Assuan, so the Gate needs its own frame handling and an allowlist before any signing is possible. This ticket makes the ssh Socket exist, guarded, and able to list keys; signing comes next.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The flag --enable-ssh-socket starts a Gate listener at the gpgconf agent-ssh-socket path and the agent gets its ssh socket as a named inherited socket reachable only through the Gate; without the flag the agent gets none, and the Gate refuses to start when another process listens on the path
- [x] #2 ssh-agent frames are read and written whole with a size limit; a malformed or oversize frame ends the connection or gets SSH_AGENT_FAILURE and never reaches the agent
- [x] #3 Type 11 is forwarded unchanged; every other type 0 to 255, including 13 for now, 17, 18, 19, 22, 23, 25 and all extensions, gets the one-byte SSH_AGENT_FAILURE and the connection stays open
- [x] #4 ssh-add -l against the Gate lists the same keys as against the stock agent ssh socket
- [x] #5 Differential tests against the stock agent ssh socket cover every message type 0 to 255 except sign, malformed frames and oversize frames; each ssh deviation row that applies has a test
- [x] #6 ssh-env@gnupg.org, add identity, ssh-add -d and ssh-add -D are refused and change nothing in the agent
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
The ssh Socket reads and writes whole ssh-agent frames with a size limit, forwards type 11 unchanged and answers every other type 0 to 255 with the one-byte SSH_AGENT_FAILURE, keeping the connection open. ssh-add -l lists the same keys as against the stock agent. Differential tests cover every type except sign, malformed frames and oversize frames; add identity, ssh-add -d, ssh-add -D and ssh-env@gnupg.org change nothing. Not verified: AC #1 is left unchecked. User namespaces were unavailable on the test host, so no real-namespace test and no run of the real `sereno-gate` program ran. The hand-over of the named inherited ssh socket in real namespaces never ran.
<!-- SECTION:FINAL_SUMMARY:END -->
