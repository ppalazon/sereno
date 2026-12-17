# 02: Build the Assuan protocol core

**What to build:** A strict Assuan parser and responder used by the Gate, pinentry and dialog helper: escaping, line and size limits, the pinentry command subset and the proxy-side client.

**Blocked by:** None (can start immediately)

**Status:** resolved

- [x] Well-formed input round-trips.
- [x] Malformed, oversized or truncated input returns an error, never a panic.
- [x] A fuzz target exists and runs clean for a short smoke run.

## Answer

Merged `ticket/02-assuan-core` into `integration/secure-pinentry` (crate `sp-assuan`: escaping, limits, pinentry server subset, agent client).
Well-formed input round-trips; covered by wire tests and proptest properties.
Malformed, oversized and truncated input returns an error, never a panic.
Fuzz: a real libFuzzer smoke run (~1.2M execs) was clean; a seeded std-only harness also runs in `cargo test`.
Raw NUL is allowed only in D payloads, because gpg-agent 2.4.9 emits it in PKSIGN data.
Parameters and D payloads stay escaped so they can be relayed verbatim.
