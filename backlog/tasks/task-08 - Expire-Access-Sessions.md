---
id: TASK-08
title: Expire Access Sessions
status: Done
assignee: []
created_date: '2026-12-17T13:01:02Z'
updated_date: '2026-12-17T13:42:16Z'
labels: []
milestone: m-0
dependencies:
  - TASK-07
documentation:
  - backlog/docs/01-sereno/doc-01 - Sereno-spec.md
ordinal: 8000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
An Access Session ends after 5 minutes idle and after 30 minutes regardless of activity; timings are configurable.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 After idle expiry the same Requester is asked for the PIN again.
- [x] #2 The hard cap applies even with continuous use.
- [x] #3 Cache lifetime, session expiry and dialog timeout are configurable.
<!-- AC:END -->

## Comments

<!-- COMMENTS:BEGIN -->
author: scratch-import
created: 2026-12-17T13:01:08Z

---

From TASK-07: `Clock` is injectable (`ManualClock` for tests). `SessionTimings` already holds 5 min idle and 30 min hard cap, and expiry is implemented and tested. Only configurability is missing.

---
<!-- COMMENTS:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Merged implementation `8ddcb15070` in `b090d3180edaf9e2a25b97b101f2756d050cbff7`. Focused tests on the merged state verified activity refresh and exact 300-second idle expiry, the exact 1800-second hard cap despite continuous successful use, custom session timings, the default 8-hour cache lifetime and configured agent cache TTL, CLI validation, and configured cancellation through both real dialog paths. Gate timing/prompter/CLI tests passed (10); configured/idle/hard-cap Access PIN tests passed (4); PIN-prompt and stdio tests passed (29). These use the existing test-only unisolated launcher; they do not prove namespace isolation.
<!-- SECTION:FINAL_SUMMARY:END -->
