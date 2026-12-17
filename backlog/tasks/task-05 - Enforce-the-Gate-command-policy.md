---
id: TASK-05
title: Enforce the Gate command policy
status: Done
assignee: []
created_date: '2026-12-17T13:01:02Z'
updated_date: '2026-12-17T13:42:15Z'
labels: []
milestone: m-0
dependencies:
  - TASK-01
  - TASK-04
documentation:
  - backlog/docs/01-sereno/doc-01 - Sereno-spec.md
ordinal: 5000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Default-deny allowlist of Assuan commands, OPTION filtering by name, and a fixed DISPLAY and XAUTHORITY from the Gate's own environment.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 PKSIGN and PKDECRYPT are marked as gated (PKAUTH dropped: not an agent command in 2.4.9); listed harmless commands pass through.
- [x] #2 GET_PASSPHRASE, PRESET_PASSPHRASE, EXPORT_KEY, IMPORT_KEY, DELETE_KEY, KILLAGENT, RELOADAGENT and unlisted commands get an ERR.
- [x] #3 OPTION putenv, display, xauthority, ttyname, ttytype and unlisted names are blocked.
- [x] #4 A client-supplied DISPLAY or XAUTHORITY has no effect.
<!-- AC:END -->

## Comments

<!-- COMMENTS:BEGIN -->
author: scratch-import
created: 2026-12-17T13:01:08Z

---

From TASK-01 findings (findings.md §2, §4, §8): `PKAUTH` is not an agent command in 2.4.9, so drop it from the gated set.
OPTION handling: `ttyname`, `ttytype`, `display`, `xauthority` and `pinentry-user-data` must be answered `OK` and dropped (an `ERR` makes gpg fail); `putenv` must get the unknown-option error (`ERR 67109038`); `pinentry-mode` (loopback) stays blocked. See the OPTION table in §2.
The full command table with a recommendation per command (pass, gate, block; `GETINFO version` only; `SCD` answers an error) is in §2.

---

author: scratch-import
created: 2026-12-17T13:01:08Z

---

From TASK-04 (Gate relay): the seam is `Policy::open_session() -> Box<dyn SessionPolicy>`; `SessionPolicy::check(&mut self, &Command) -> Verdict::{Forward, Swallow, Deny(ErrorCode)}`. `AllowAll` is a placeholder that `main.rs` uses; replace it.
Blocking `GETINFO pid` is safe only because the agent runs with `--disable-check-own-socket`. Without that flag the agent probes its own socket about 60 s after start and shuts down if the probe fails.

---
<!-- COMMENTS:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
`CommandPolicy` (crates/gate/src/command_policy.rs) is the shipping `Policy`; `AllowAll` is compiled only with the `unisolated-agent` feature, so the real policy denies `GETINFO pid` and `SCD` answers an error.
Error codes (source GPG_AGENT): blocked command `Forbidden`, unlisted command `Unknown IPC command`, unlisted or `putenv` option `Unknown option`, `SCD` `Not supported`. `Verdict::DenyWith` carries a custom text.
OPTION: `ttyname`, `ttytype`, `display`, `xauthority`, `pinentry-user-data` get `OK` and are dropped; `putenv`, `pinentry-mode` and unlisted names get `Unknown option`.
DISPLAY and XAUTHORITY come only from `GateConfig.display` (`DisplayEnv`, default the process env); a client value has no effect.
Each PKSIGN/PKDECRYPT checks the X11 socket; no X11 or a Wayland-only session fails closed with `ERR <gpg-agent,85 No pinentry>` and a reason.
The `GateDecision` hook defaults to `ForwardGated`; TASK-07 replaces it.
<!-- SECTION:FINAL_SUMMARY:END -->
