# 15: Verify end to end with real gpg and git, and write setup notes

**What to build:** The full flow works on the user's X11 session with real gpg and git commit -S, with a short setup guide.

**Blocked by:** 08 (Expire Access Sessions), 09 (Lock out after three wrong PINs), 10 (Show who is asking and why in the dialog), 11 (Paste a passphrase into the dialog), 12 (Show an opt-in Verification Phrase), 13 (Write an audit journal), 14 (Run the PIN dialog helper under a syscall filter)

**Status:** ready-for-agent

- [ ] First use asks for Passphrase and PIN; a second program is asked for the PIN; Lockout works.
- [ ] git commit -S in a row does not re-prompt within an Access Session.
- [ ] Setup notes cover namespaces, starting the Gate and the opt-in phrase.
