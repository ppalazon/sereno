# 08: Expire Access Sessions

**What to build:** An Access Session ends after 5 minutes idle and after 30 minutes regardless of activity; timings are configurable.

**Blocked by:** 07 (Require the Access PIN from a second Requester)

**Status:** resolved

- [x] After idle expiry the same Requester is asked for the PIN again.
- [x] The hard cap applies even with continuous use.
- [x] Cache lifetime, session expiry and dialog timeout are configurable.

## Answer

Merged implementation `8ddcb15070` in `b090d3180edaf9e2a25b97b101f2756d050cbff7`. Focused tests on the merged state verified activity refresh and exact 300-second idle expiry, the exact 1800-second hard cap despite continuous successful use, custom session timings, the default 8-hour cache lifetime and configured agent cache TTL, CLI validation, and configured cancellation through both real dialog paths. Gate timing/prompter/CLI tests passed (10); configured/idle/hard-cap Access PIN tests passed (4); PIN-prompt and stdio tests passed (29). These use the existing test-only unisolated launcher; they do not prove namespace isolation.

## Comments

From ticket 07: `Clock` is injectable (`ManualClock` for tests). `SessionTimings` already holds 5 min idle and 30 min hard cap, and expiry is implemented and tested. Only configurability is missing.
