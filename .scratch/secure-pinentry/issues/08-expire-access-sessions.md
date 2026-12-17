# 08: Expire Access Sessions

**What to build:** An Access Session ends after 5 minutes idle and after 30 minutes regardless of activity; timings are configurable.

**Blocked by:** 07 (Require the Access PIN from a second Requester)

**Status:** ready-for-agent

- [ ] After idle expiry the same Requester is asked for the PIN again.
- [ ] The hard cap applies even with continuous use.
- [ ] Cache lifetime, session expiry and dialog timeout are configurable.
