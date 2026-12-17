//! Gate: authorizes use of Cached Keys in front of the real gpg-agent.
//!
//! The Gate owns the public `OpenPGP` socket (`S.gpg-agent` in `GnuPG`'s socket directory) and
//! relays every Assuan session to a private `gpg-agent` that it started itself in a private
//! user and mount namespace. It can offer more [`SocketKind`]s next to it: the extra socket
//! ([`GateConfig::extra_socket`]) answers like the agent's restricted mode, from a table of the
//! Gate's own, and reaches the same agent socket. The ssh socket ([`GateConfig::ssh_socket`])
//! speaks the ssh-agent protocol and reaches an ssh socket the agent gets for it alone.
//!
//! # Why clients cannot reach the agent
//!
//! The agent is started with `--supervised` and gets one listening socket, created inside its
//! own mount namespace on a private `tmpfs`. No path in the host's file system leads to it. The
//! Gate, outside the namespace, holds a descriptor of that directory and connects through
//! `/proc/self/fd`. `--supervised` also means the agent serves nothing but the sockets the Gate
//! hands it: the standard one and, with the ssh Socket, a named ssh one (`LISTEN_FDNAMES` is
//! `std:ssh`) in that same private directory. The agent's own browser and extra sockets do not
//! exist at all, and its ssh socket only when the Gate offers the ssh Socket: one passphrase
//! cache, one Access PIN record and one Lockout cover every Socket the Gate offers.
//!
//! # Extending the relay
//!
//! A [`Policy`] sees every command before it reaches the agent and may forward, swallow or deny
//! it. [`CommandPolicy`] is the default-deny allowlist the Gate runs with. Requests that use a
//! key (`PKSIGN`, `PKDECRYPT`, and an ssh sign request, the operation `authenticate`) go through
//! a [`GateDecision`]; the one the Gate runs with is
//! [`AccessControl`] (Access PIN and Access Sessions). The relay tells the policy what the agent
//! answered ([`SessionPolicy::completed`]) and which pinentry it started
//! ([`SessionPolicy::pinentry_launched`]). Who asks comes from the operating system
//! ([`Requester`]); through which endpoint comes from the Socket the client connected to
//! ([`SocketKind`]), which an Access Session, the dialogs and the journal all distinguish. Every
//! decision is written to the user's journal ([`Audit`], [`Journal`]).

mod access;
mod agent;
mod audit;
mod bounded;
mod command_policy;
mod config;
mod display;
mod error;
mod fingerprint;
mod gate;
mod notify;
mod policy;
mod prompter;
mod relay;
mod requester;
mod sessions;
mod ssh;
mod sync;
mod sys;
pub mod verification_phrase;

pub use access::{AccessConfig, AccessControl, PinPromptError, PinPrompter, PinRequest};
#[cfg(any(test, feature = "unisolated-agent"))]
#[doc(hidden)]
pub use agent::UnisolatedLauncher;
pub use agent::{Agent, AgentLauncher, AgentLink, KeyInfo, LaunchSpec, NamespaceLauncher};
pub use audit::{
    Audit, AuditEvent, Blocked, IDENTIFIER as AUDIT_IDENTIFIER, JOURNAL_SOCKET, Journal, NoAudit,
};
pub use command_policy::{
    CommandPolicy, ForwardGated, GateDecision, GatedOperation, GatedRequest, SshKey,
};
pub use config::{GateConfig, MAX_SPAN, parse_span};
pub use display::{DisplayEnv, DisplayError};
pub use error::Error;
pub use gate::Gate;
pub use notify::{NoNotifier, Notification, Notifier, NotifySend, escape_markup};
#[cfg(any(test, feature = "unisolated-agent"))]
#[doc(hidden)]
pub use policy::AllowAll;
pub use policy::{
    Command, Peer, PeerCred, Policy, SessionPolicy, SshFrameFault, SshRequest, SshSessionPolicy,
    SshVerdict, Verdict,
};
pub use prompter::HelperPrompter;
pub use requester::{Executable, ProcFs, ProcessInfo, Requester, RequesterId};
pub use sereno_control::{Keygrip, PinVerdict, SocketKind};
#[doc(hidden)]
#[cfg(any(test, feature = "unisolated-agent"))]
pub use sessions::ManualClock;
pub use sessions::{Clock, SessionTimings, SystemClock};
pub use sys::{install_termination_handlers, termination_requested};
