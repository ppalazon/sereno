---
id: TASK-01
title: Verify GnuPG 2.4.9 assumptions
status: Done
assignee: []
created_date: '2026-12-17T13:01:01Z'
updated_date: '2026-12-17T13:42:15Z'
labels: []
milestone: m-0
dependencies: []
documentation:
  - backlog/docs/01-sereno/doc-01 - Sereno-spec.md
ordinal: 1000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Confirm the assumptions the design rests on, against GnuPG 2.4.9 and this host, and correct the spec where one is wrong.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A cache hit in gpg-agent never calls pinentry (source or trace).
- [x] #2 Allowlist and OPTION names checked against the agent docs; confirm whether OPTION putenv exists.
- [x] #3 A real ptrace attach to a non-dumpable same-user process is refused.
- [x] #4 Keyboard grab together with KeePassXC auto-type (XTest) works.
- [x] #5 Findings written down and the spec corrected where an assumption was wrong.
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
All five checks are met. Evidence and per-command tables are in `doc-03`; doc-01 and doc-02 are corrected.
Headline corrections: `PKAUTH` does not exist in 2.4.9; `ttyname`/`ttytype`/`display`/`xauthority` must be answered `OK` and dropped (an `ERR` makes gpg fail) while `putenv` gets an unknown-option error.
The SSH socket cannot be disabled (only extra and browser can), and `PR_SET_DUMPABLE` cannot be set on the agent from outside (`execve` resets it; the agent sets it itself).
A keyboard grab blocks KeePassXC's hotkey, so the dialog needs a yield-grabs key; XRecord/XI2 still see grabbed keys.
The agent silently reuses the last passphrase for another key, `/proc/<pid>/exe` is unreadable for non-dumpable processes, and remaining cache time is not exposed.
<!-- SECTION:FINAL_SUMMARY:END -->
