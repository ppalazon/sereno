---
id: TASK-19
title: Sign over ssh through the Access PIN
status: Done
assignee: []
created_date: '2026-12-17T17:06:25Z'
updated_date: '2026-12-17T19:55:23Z'
labels:
  - ready-for-agent
milestone: m-1
dependencies:
  - TASK-22
  - TASK-17
documentation:
  - backlog/docs/02-gate-sockets/doc-05 - Gate-sockets-spec.md
ordinal: 19000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
A user who authenticates with a GnuPG key through the ssh socket must not let any program on the machine sign with it. The agent signs with any key in its store when the client names the public key, so the Gate must check the key is an ssh key, find its keygrip, and put the signature behind the Access PIN as an authentication, not a document signature (ADR 0002). The Gate sockets spec owns the checks and the deviation list.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A sign request is forwarded only when its blob equals a blob in the agent own type 11 answer; a blob of a key that is not an ssh key is refused with SSH_AGENT_FAILURE and no signature is produced
- [x] #2 The keygrip comes from KEYINFO --list --with-ssh --ssh-fpr=sha256 matched on the SHA-256 of the blob; a blob with no match is refused
- [x] #3 A sign request goes through the Access PIN and Access Session rules as operation authenticate, shown in the dialog as authenticate (ssh) and journaled with the Socket; a Requester without an Access Session on the ssh Socket is asked for the PIN
- [x] #4 sereno-pinentry ties the Access PIN to the keygrip from SETKEYINFO s/<keygrip> as it does for n/<keygrip>
- [x] #5 Real ssh logs in to a test server through the Gate after the Access PIN is proven, with ssh shown in the dialog chain and the program that ran it as the Requester
- [x] #6 Differential tests against the stock agent cover the cross-protocol attempt (the blob of an OpenPGP-only key produces no signature) and sign flags 0x02 and 0x04 passing through
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
The ssh Socket forwards a sign request only when the blob is in the agent's own type 11 answer, finds the keygrip through KEYINFO --list --with-ssh --ssh-fpr=sha256, and decides the request as operation authenticate (shown as authenticate (ssh), journaled with the Socket). sereno-pinentry ties the Access PIN to s/<keygrip>. Real ssh logged in to a test sshd after the Access PIN; this ran through the unisolated test launcher, not the real binary. Differential tests cover the cross-protocol blob and sign flags 0x02 and 0x04. Caveat on AC #2: the no-match refusal path is tested, but a listed blob with no matching keygrip could not be constructed, so that case is untested.
<!-- SECTION:FINAL_SUMMARY:END -->
