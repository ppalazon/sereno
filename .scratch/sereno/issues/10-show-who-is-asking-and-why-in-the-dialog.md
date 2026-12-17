# 10: Show who is asking and why in the dialog

**What to build:** The dialog names the Requester and its parent chain, the key's user ID and fingerprint, the operation, the agent's text labelled untrusted, and the cache time left.

**Blocked by:** 07 (Require the Access PIN from a second Requester)

**Status:** resolved

- [x] The chain reads like git <- bash <- kitty.
- [x] A broken-chain fallback shows a visible warning.
- [x] Agent-supplied text is labelled as coming from the agent.

## Answer

Merged in `79c0a52`. Both dialogs now show the Gate's own information about the request:

- The Gate resolves a `DialogContext` per in-flight request: the Requester chain (`git <- bash <- kitty`), operation, key user ID, fingerprint and cache time left (`AccessControl::cache_time_left`). A broken chain shows a visible weak-identity warning.
- The agent's pinentry asks for it over the private control socket (`CONTEXT_REQUEST`). The Gate answers only the pinentry it launched for that keygrip. The PIN dialog helper gets it on stdin (`--context-stdin`).
- All text passes through `display_text`: controls and invisible or bidirectional characters are removed and the length is bounded. The agent's `SETDESC` is shown in its own block, labelled as untrusted.
- Seams: control wire round trip, scripted pinentry and helper, and real X11 pixel comparison of both layouts.

## Comments

From ticket 01 findings (findings.md §1): the agent does not expose the remaining cache time (`KEYINFO` has a cached flag only), so the Gate must track the unlock start time itself and compute time left from the configured cache TTLs.

From ticket 07: `AccessControl::cache_time_left(&Keygrip)` exists. The `Requester` (chain, `is_weak`, `describe`) is available from the Gate's resolution in `GatedRequest`.
