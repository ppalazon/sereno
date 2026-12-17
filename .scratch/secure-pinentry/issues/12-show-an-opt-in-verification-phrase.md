# 12: Show an opt-in Verification Phrase

**What to build:** At Gate start the user can opt in to a Verification Phrase from a command (for example fortune) or an inherited fd; it appears in every genuine dialog.

**Blocked by:** 07 (Require the Access PIN from a second Requester)

**Status:** ready-for-agent

- [ ] The Gate runs the command itself with no shell; output sanitized to printable text, about 200 characters at most.
- [ ] If the command fails the Gate refuses to start.
- [ ] The phrase never appears in argv, environment or files; it reaches pinentry and the dialog over the private control socket.
