---
id: TASK-24
title: Publish the security tests document
status: Done
assignee: []
created_date: '2026-12-17T17:27:35Z'
updated_date: '2026-12-17T19:55:23Z'
labels:
  - ready-for-agent
milestone: m-1
dependencies:
  - TASK-21
  - TASK-23
documentation:
  - backlog/docs/02-gate-sockets/doc-05 - Gate-sockets-spec.md
ordinal: 24000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The Gate sockets are only trusted if a reader can see what was compared with an unmodified agent, on which host, and what did not run. The document must be generated from the test run so it cannot drift from the code.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The document has hand-written prose: purpose, comparison rules, how to run, and why each deviation exists
- [x] #2 The document has a results matrix generated between marker comments: Socket, command or type, reference answer, Gate answer, verdict, and not run for skipped rows
- [x] #3 A test fails when the checked-in matrix differs from the generated one; SERENO_UPDATE_DOCS=1 regenerates it
- [ ] #4 The document names the GnuPG version, kernel and user namespace availability of the last full run and claims nothing that did not run
- [x] #5 A run with SERENO_REQUIRE_SECURITY_TESTS=1 fails if any row is not run
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
docs/security-tests.md holds the hand-written prose and a results matrix generated between marker comments; a test fails when the checked-in matrix differs from the generated one, SERENO_UPDATE_DOCS=1 regenerates it, and SERENO_REQUIRE_SECURITY_TESTS=1 fails a run with any row not run. Not met: AC #4 is left unchecked. The document records a run that was NOT full (762 rows ran, 8 did not run), because User namespaces were unavailable on the test host, so no real-namespace test and no run of the real `sereno-gate` program ran. The document says so and claims nothing for the 8 rows. A full run on a host with user namespaces is still needed to complete AC #4.
<!-- SECTION:FINAL_SUMMARY:END -->
