# 02: Build the Assuan protocol core

**What to build:** A strict Assuan parser and responder used by the Gate, pinentry and dialog helper: escaping, line and size limits, the pinentry command subset and the proxy-side client.

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

- [ ] Well-formed input round-trips.
- [ ] Malformed, oversized or truncated input returns an error, never a panic.
- [ ] A fuzz target exists and runs clean for a short smoke run.
