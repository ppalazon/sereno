---
id: TASK-16
title: >-
  Tag every connection with its Socket and key Access Sessions by Requester and
  Socket
status: Done
assignee: []
created_date: '2026-12-17T17:06:12Z'
updated_date: '2026-12-17T19:55:22Z'
labels:
  - ready-for-agent
milestone: m-1
dependencies: []
documentation:
  - backlog/docs/02-gate-sockets/doc-05 - Gate-sockets-spec.md
ordinal: 16000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The Gate will serve more than the OpenPGP socket, and a PIN proven through one Socket must not grant use through another: on extra, browser and ssh the Requester is only a relay for a remote site, a web page or a forwarded agent. Today an Access Session belongs to a Requester alone and the dialog and journal know no Socket. This slice adds the Socket to the connection and to every place that decides or reports, with the OpenPGP socket as the only Socket, so the later slices add Sockets without touching the rules.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A connection carries its Socket kind (OpenPGP, extra, browser, ssh) from accept through the relay, the policy, the Access Session lookup, the dialog and the audit journal
- [x] #2 An Access Session is found by Requester and Socket; a session created on one Socket is not found from another (unit test with two Socket kinds on one Requester)
- [x] #3 The passphrase dialog and the PIN prompt name the Socket in the text a person reads, and the journal entry for each decision carries the Socket
- [x] #4 Behaviour on the OpenPGP socket is unchanged: the existing gate, policy, access and pinentry tests pass without edits to their expectations except the added Socket field
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Every connection now carries its Socket kind from accept to the relay, the policy, the Access Session lookup, the dialog and the journal. An Access Session is keyed by Requester and Socket, and the dialog, the PIN prompt and the journal name the Socket. The OpenPGP socket behaves as before; its existing tests pass with only the added Socket field. Only the OpenPGP socket exists as a Socket in this slice.
<!-- SECTION:FINAL_SUMMARY:END -->
