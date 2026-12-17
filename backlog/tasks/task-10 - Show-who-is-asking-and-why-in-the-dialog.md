---
id: TASK-10
title: Show who is asking and why in the dialog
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
ordinal: 10000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The dialog names the Requester and its parent chain, the key's user ID and fingerprint, the operation, the agent's text labelled untrusted, and the cache time left.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The chain reads like git <- bash <- kitty.
- [x] #2 A broken-chain fallback shows a visible warning.
- [x] #3 Agent-supplied text is labelled as coming from the agent.
<!-- AC:END -->

## Comments

<!-- COMMENTS:BEGIN -->
author: scratch-import
created: 2026-12-17T13:01:08Z

---

From TASK-01 findings (findings.md §1): the agent does not expose the remaining cache time (`KEYINFO` has a cached flag only), so the Gate must track the unlock start time itself and compute time left from the configured cache TTLs.

---

author: scratch-import
created: 2026-12-17T13:01:08Z

---

From TASK-07: `AccessControl::cache_time_left(&Keygrip)` exists. The `Requester` (chain, `is_weak`, `describe`) is available from the Gate's resolution in `GatedRequest`.

---
<!-- COMMENTS:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Merged in `79c0a52`. Both dialogs now show the Gate's own information about the request:

- The Gate resolves a `DialogContext` per in-flight request: the Requester chain (`git <- bash <- kitty`), operation, key user ID, fingerprint and cache time left (`AccessControl::cache_time_left`). A broken chain shows a visible weak-identity warning.
- The agent's pinentry asks for it over the private control socket (`CONTEXT_REQUEST`). The Gate answers only the pinentry it launched for that keygrip. The PIN dialog helper gets it on stdin (`--context-stdin`).
- All text passes through `display_text`: controls and invisible or bidirectional characters are removed and the length is bounded. The agent's `SETDESC` is shown in its own block, labelled as untrusted.
- Seams: control wire round trip, scripted pinentry and helper, and real X11 pixel comparison of both layouts.
<!-- SECTION:FINAL_SUMMARY:END -->
