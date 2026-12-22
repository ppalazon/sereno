---
id: TASK-25
title: Prepare the repository for open-source publication
status: In Progress
assignee: []
created_date: '2026-12-22T08:28:31Z'
updated_date: '2026-12-22T08:33:14Z'
labels: []
dependencies: []
ordinal: 25000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Sereno is a security tool that has only been used by its author. Publishing it needs a license, an outsider-ready README and community files, CI that runs the real-namespace security tests on a clean host, a tag-driven release with provenance, and an honest statement of what is unverified (R1 and R2 in doc-04). The plan was settled in a grilling session on 2026-12-21/22: Apache-2.0, GitHub Releases only (no crates.io), GitHub Issues for the public with Backlog as the maintainer roadmap, publish as alpha v0.1.0 with R1 and R2 disclosed.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 LICENSE (Apache-2.0), NOTICE (DejaVu attribution) and SPDX license, repository and authors in the workspace Cargo.toml agree; the workspace version is 0.1.0
- [ ] #2 README.md, SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md, .editorconfig and issue and pull request templates exist and a fresh clone builds as the README says
- [ ] #3 CI runs mise run check with SERENO_REQUIRE_SECURITY_TESTS=1 on ubuntu-24.04, plus cargo deny, actionlint and zizmor; actions are pinned to commit SHAs and workflows start from permissions: {}
- [ ] #4 A vX.Y.Z tag builds the three binaries, writes SHA256SUMS, attests provenance and publishes a GitHub Release
- [ ] #5 Dependabot covers cargo and github-actions with grouped updates and a 7-day cooldown
- [ ] #6 A real-namespace test asserts a same-uid process cannot open /proc/<agent>/mem of the Gate agent
- [ ] #7 doc-04 records that R1 was not reproduced on Linux 7.3.9 with ptrace_scope 0 and 1 and that the claim "Yama=1 does not prevent it" is removed; the README states R1 and R2 as known limits
- [ ] #8 A gh checklist for repository creation, ruleset, secret scanning, private vulnerability reporting, labels and topics is handed to the maintainer
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. Metadata: Apache-2.0 LICENSE, NOTICE, workspace version 0.1.0, license/repository/authors in every crate.
2. Community files: README, SECURITY, CONTRIBUTING, CODE_OF_CONDUCT, .editorconfig, issue and PR templates.
3. CI (check, cargo deny, workflow lint), tag-driven release with provenance, Dependabot; deny.toml and mise tasks.
4. R1: real-namespace test of the agent memory, doc-04 corrected.
5. Hand the maintainer a gh checklist for repo creation and settings.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
R1 probe on Linux 7.3.9 / GnuPG 2.4.9: /proc/<agent>/mem and environ denied to the same uid with ptrace_scope 0 and 1; maps readable (stock agent: denied). Full suite on the maintainer host: all pass, SKIPPED rows are the harness self-test only.
Not verified here: cargo-deny, zizmor and actionlint config (tools not installed, mise dir read-only), the workflows, and the new namespace test body (this sandbox refuses user namespaces).
<!-- SECTION:NOTES:END -->
