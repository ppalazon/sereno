---
id: TASK-02
title: Build the Assuan protocol core
status: Done
assignee: []
created_date: '2026-12-17T13:01:01Z'
updated_date: '2026-12-17T13:42:15Z'
labels: []
milestone: m-0
dependencies: []
documentation:
  - backlog/docs/01-sereno/doc-01 - Sereno-spec.md
ordinal: 2000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
A strict Assuan parser and responder used by the Gate, pinentry and dialog helper: escaping, line and size limits, the pinentry command subset and the proxy-side client.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Well-formed input round-trips.
- [x] #2 Malformed, oversized or truncated input returns an error, never a panic.
- [x] #3 A fuzz target exists and runs clean for a short smoke run.
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Merged `ticket/02-assuan-core` into `integration/sereno` (crate `sereno-assuan`: escaping, limits, pinentry server subset, agent client).
Well-formed input round-trips; covered by wire tests and proptest properties.
Malformed, oversized and truncated input returns an error, never a panic.
Fuzz: a real libFuzzer smoke run (~1.2M execs) was clean; a seeded std-only harness also runs in `cargo test`.
Raw NUL is allowed only in D payloads, because gpg-agent 2.4.9 emits it in PKSIGN data.
Parameters and D payloads stay escaped so they can be relayed verbatim.
<!-- SECTION:FINAL_SUMMARY:END -->
