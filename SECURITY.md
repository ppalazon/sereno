# Security policy

## Supported versions

Only the latest release receives security fixes. Sereno is alpha software and has not been audited.

## Report a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/ppalazon/sereno/security/advisories/new). Do not open a public issue.

If you cannot use GitHub, write to git@ppalazon.dev.

Include the version, the steps to reproduce, and what a same-user program or remote peer gains. Sereno has one maintainer, so replies are on a best-effort basis. A fix and its advisory are published together, and you are credited unless you ask otherwise.

## Scope

In scope: anything that lets a program run as you, or a peer on the extra, browser or ssh Socket, use a Cached Key without the Access PIN, read a Passphrase or Access PIN, or tell a fake dialog from a genuine one.

Known and documented, so not new findings by themselves:

- The limits listed in [docs/setup.md](docs/setup.md#known-limits). Sereno does not protect against root, the kernel or physical access to an unlocked session.
- The open risks R1 and R2 in [the open risks document](backlog/docs/01-sereno/doc-04%20-%20Sereno-open-risks.md). A working exploit for either is welcome.
