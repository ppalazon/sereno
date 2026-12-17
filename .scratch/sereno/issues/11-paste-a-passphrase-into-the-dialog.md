# 11: Paste a passphrase into the dialog

**What to build:** Paste into the passphrase field only, under the paste policy from the spec.

**Blocked by:** 06 (Unlock a protected key through the passphrase dialog)

**Status:** resolved

- [x] Only Ctrl+V or Shift+Insert triggers it; CLIPBOARD only; text types only; INCR rejected; about 1 s owner wait.
- [x] 256-byte cap; control characters rejected; property deleted right after reading.
- [x] The dialog shows 'Pasted N characters' and never the text.
- [x] Seam: the dialog under a headless X server.

## Answer

- `crates/dialog/src/paste.rs` implements the paste policy: only Ctrl+V or Shift+Insert, CLIPBOARD only, text types only, INCR rejected, about 1 s owner wait, 256-byte cap, control characters rejected, property deleted right after reading.
- The dialog shows "Pasted N characters" in `render::Dynamic.note` and never the text.
- A PIN field is refused through `FieldKind::pasteable`; only the passphrase field accepts paste.
- `crates/dialog/tests/paste.rs` holds 17 paste tests on Xvfb, each with a scripted clipboard owner.
- A pixel comparison proves the pasted text is never rendered.
- Merged as `Merge ticket/11-paste`; fmt, clippy `-D warnings` and `cargo test --workspace` pass.

## Comments

From ticket 06 (pinentry dialog): `render::Dynamic.note` is the unused slot for "Pasted N characters". Paste is not implemented.
