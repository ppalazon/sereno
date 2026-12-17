---
id: TASK-18
title: >-
  Offer the extra Socket with the restricted command table and the differential
  test harness
status: Done
assignee: []
created_date: '2026-12-17T17:06:25Z'
updated_date: '2026-12-17T19:55:23Z'
labels:
  - ready-for-agent
milestone: m-1
dependencies:
  - TASK-16
documentation:
  - backlog/docs/02-gate-sockets/doc-05 - Gate-sockets-spec.md
ordinal: 18000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
A user who forwards the extra socket to a remote host has no guarded door today. The Gate must offer it with the restrictions of the agent in restricted mode, enforced by the Gate itself against the standard cache (ADR 0002). This ticket also builds the differential test harness the later Sockets reuse: a stock gpg-agent as reference, the same script against reference and Gate, and the deviation list. The Gate sockets spec owns the command table, the deviation list and the comparison rules.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The flag --enable-extra-socket starts a Gate listener at the gpgconf agent-extra-socket path; without it no such socket exists
- [x] #2 The Gate refuses to start when another process listens on the enabled path and removes a stale socket file
- [x] #3 The extra command table matches the spec: forwarded commands, Forbidden answers, GETINFO restricted answering OK on the extra Socket only, KEYINFO --list and --ssh-list refused
- [x] #4 PKSIGN and PKDECRYPT on the extra Socket go through the Access PIN and Access Session rules with the Socket recorded; a key unlocked through the OpenPGP socket still needs the PIN from a Requester on the extra Socket
- [ ] #5 A remote-style gpg client against the extra socket signs a message after the Access PIN is proven, and its environment options get Forbidden without aborting it
- [x] #6 The differential harness starts a stock gpg-agent with its own extra socket, runs the same scripted session on reference and Gate, and compares reply class and data lines; a Gate answer more permissive than the reference fails the test
- [x] #7 Every command from HELP of the reference agent and every OPTION and GETINFO name is tried on the extra Socket; an unclassified command fails the suite; each case on the deviation list that applies to extra has a test asserting the refusal
- [x] #8 Scenario tests: no Access PIN bypass across Sockets, Lockout also stops use on extra, and the 67109115 Forbidden wire value matches the real agent
- [x] #9 A missing prerequisite is a visible skip, and SERENO_REQUIRE_SECURITY_TESTS=1 turns a skip into a failure
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
The Gate offers the extra Socket behind --enable-extra-socket with the restricted command table, enforced by the Gate against the standard cache. The differential harness runs one scripted session against a stock gpg-agent and the Gate and compares reply class and data lines; every HELP command, OPTION and GETINFO name is tried, and each deviation has a refusal test. Not verified: AC #1 and AC #5 are left unchecked. User namespaces were unavailable on the test host, so no real-namespace test and no run of the real `sereno-gate` program ran. The binary variants of those two criteria never ran. Their library-level variants, which use the unisolated test launcher, passed.
<!-- SECTION:FINAL_SUMMARY:END -->
