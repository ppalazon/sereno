---
id: TASK-11
title: Paste a passphrase into the dialog
status: Done
assignee: []
created_date: '2026-12-17T13:01:03Z'
updated_date: '2026-12-17T13:42:16Z'
labels: []
milestone: m-0
dependencies:
  - TASK-06
documentation:
  - backlog/docs/01-sereno/doc-01 - Sereno-spec.md
ordinal: 11000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Paste into the passphrase field only, under the paste policy from the spec.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Only Ctrl+V or Shift+Insert triggers it; CLIPBOARD only; text types only; INCR rejected; about 1 s owner wait.
- [x] #2 256-byte cap; control characters rejected; property deleted right after reading.
- [x] #3 The dialog shows 'Pasted N characters' and never the text.
- [x] #4 Seam: the dialog under a headless X server.
<!-- AC:END -->

## Comments

<!-- COMMENTS:BEGIN -->
author: scratch-import
created: 2026-12-17T13:01:08Z

---

From TASK-06 (pinentry dialog): `render::Dynamic.note` is the unused slot for "Pasted N characters". Paste is not implemented.

---
<!-- COMMENTS:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
- `crates/dialog/src/paste.rs` implements the paste policy: only Ctrl+V or Shift+Insert, CLIPBOARD only, text types only, INCR rejected, about 1 s owner wait, 256-byte cap, control characters rejected, property deleted right after reading.
- The dialog shows "Pasted N characters" in `render::Dynamic.note` and never the text.
- A PIN field is refused through `FieldKind::pasteable`; only the passphrase field accepts paste.
- `crates/dialog/tests/paste.rs` holds 17 paste tests on Xvfb, each with a scripted clipboard owner.
- A pixel comparison proves the pasted text is never rendered.
- Merged as `Merge ticket/11-paste`; fmt, clippy `-D warnings` and `cargo test --workspace` pass.
<!-- SECTION:FINAL_SUMMARY:END -->
