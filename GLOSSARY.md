# Sereno

Named after the *sereno*, the Spanish night watchman who held the street-door keys and let residents in.

A passphrase-entry and key-use authorization system for GnuPG on X11. It tells the user who is asking for a private key and why, and it requires an extra check each time a different program wants to use a cached key.

## Language

**Passphrase**:
The secret that unlocks a private key, entered once when the key is not yet cached.
_Avoid_: Password, key password

**Access PIN**:
A temporary four-digit number the user enters once, together with the **Passphrase**, and that is required afterwards to authorize use of the **Cached Key**. It is discarded on **Lockout** or when the **Cached Key** expires.
_Avoid_: PIN code, security number, second factor

**Cached Key**:
A private key whose **Passphrase** has been supplied and is held unlocked for a limited lifetime.
_Avoid_: Loaded key, unlocked key

**Gate**:
The component that receives every request to use a **Cached Key** and decides whether the **Requester** may proceed.
_Avoid_: Proxy, wrapper, firewall

**Socket**:
One of the four endpoints through which a client reaches the **Gate**: the OpenPGP socket, the extra socket (for a remote site), the browser socket and the ssh socket. Only the OpenPGP socket is always offered; the others are opt-in. Every **Socket** applies the same **Access PIN** rules.
_Avoid_: Door, port, proxy, channel

**Requester**:
The program on whose behalf a **Cached Key** is used: the nearest ancestor of the connecting client that is not itself a GnuPG client, an ssh client (`ssh`, `scp`, `sftp`, `ssh-add`, `ssh-keygen`) or `git`, identified by the operating system's report of its process and executable. `git` starts one `gpg` per signature and ends with it, so the program that ran `git` is the Requester and the dialog still shows `git` in the chain. On the extra, browser and ssh **Sockets** the Requester is only the local program that relays for a remote site, a web page or a forwarded agent; the Gate cannot see beyond it.
_Avoid_: Client, caller, application

**Access Session**:
The period during which one **Requester** may use a **Cached Key** through one **Socket** after proving the **Access PIN**, ending after a short idle time. A session on one **Socket** grants nothing on another.
_Avoid_: Login, unlock window

**Verification Phrase**:
An optional text chosen each time the **Gate** starts and shown in every genuine dialog until it stops, so the user can tell a genuine dialog from a fake one.
_Avoid_: Secret phrase, anti-phishing code, banner

**Lockout**:
The invalidation of a **Cached Key** and its **Access PIN** after three wrong **Access PIN** attempts, so the **Passphrase** is needed again.
_Avoid_: Ban, block
