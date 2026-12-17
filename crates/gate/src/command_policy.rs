//! The Gate's command policy: a default-deny allowlist of Assuan commands.
//!
//! Every command a client sends is classified by its name and parameters before it can reach
//! the agent. Anything not listed here is refused. The table follows the verified behaviour of
//! `gpg-agent` 2.4.9, including what `gpg` tolerates: it aborts when `OPTION ttyname`, `ttytype`,
//! `display` or `xauthority` fail, and accepts only the "unknown option" error for `putenv`.
//!
//! | Command | Action |
//! |---|---|
//! | `NOP` `BYE` `RESET` `HAVEKEY` `KEYINFO` `READKEY` `SETKEYDESC` `SETHASH` | forwarded |
//! | `GETINFO version` | forwarded; every other `GETINFO` is refused (it leaks the agent's environment, pid and socket) |
//! | `PKSIGN` `PKDECRYPT` | **gated**: see [`GateDecision`] |
//! | `SIGKEY` `SETKEY` | forwarded when the parameter is exactly one keygrip; the session remembers it |
//! | `OPTION agent-awareness`, `lc-ctype`, `lc-messages` | forwarded |
//! | `OPTION ttyname`, `ttytype`, `display`, `xauthority`, `pinentry-user-data`, `allow-pinentry-notify` | answered `OK`, dropped |
//! | `OPTION putenv` and any unlisted name | `ERR` unknown option |
//! | `OPTION pinentry-mode` and the other options that change cache or key semantics | `ERR` forbidden |
//! | `SCD` | `ERR` not supported (the agent runs without a smartcard daemon; `gpg` tolerates it) |
//! | known dangerous commands (see the source) | `ERR` forbidden |
//! | anything else | `ERR` unknown IPC command |
//!
//! The relay itself handles `END` and `CAN`: they are only valid inside an open inquiry.
//!
//! # The extra and browser Sockets
//!
//! These two answer like the agent's restricted mode, from a table of the Gate's own: the agent
//! behind them is the standard one, so it cannot enforce the restriction. Everything the table
//! above refuses stays refused, and these change as follows.
//!
//! | Command | Action |
//! |---|---|
//! | `NOP` `BYE` `RESET` `SETKEYDESC` `SETHASH` | forwarded |
//! | `SIGKEY` `SETKEY` `PKSIGN` `PKDECRYPT` | as above |
//! | `HAVEKEY <keygrips>`, `KEYINFO <keygrip>` | forwarded; `--list`, `--ssh-list` and every other option are refused |
//! | `GETINFO version` | forwarded |
//! | `GETINFO restricted` | answered `OK` by the Gate; every other `GETINFO` is refused |
//! | `OPTION agent-awareness` | forwarded; every other `OPTION` is refused as forbidden |
//! | `READKEY` and every command refused above | `ERR` forbidden |
//!
//! A remote `gpg` treats "forbidden" for its environment options as success only after it got
//! `OK` for `GETINFO restricted`.
//!
//! # The ssh Socket
//!
//! The ssh-agent protocol is binary, so the Assuan tables above do not apply: the relay frames
//! it ([`SshSessionPolicy`]) and this policy allows messages by type.
//!
//! | Message type | Action |
//! |---|---|
//! | 11 request identities, nothing after the type | forwarded unchanged |
//! | 13 sign request | **gated** as `authenticate`, when every check below holds; otherwise the one-byte `SSH_AGENT_FAILURE` |
//! | every other type 0 to 255: add (17, 25), remove (18, 19), lock and unlock (22, 23), every extension (27), unlisted types | the one-byte `SSH_AGENT_FAILURE`; the connection stays open |
//!
//! A request identities frame with bytes after its type is not what a client sends and not
//! forwarded: the agent ignores them, and the Gate forwards only text it understood.
//!
//! The agent's ssh handler signs with any key in its store when the client names the public key:
//! it checks neither `sshcontrol` nor `Use-for-ssh`. So an `OpenPGP` signing key could sign bytes a
//! client chose. A sign request is therefore forwarded only if all of this holds:
//!
//! 1. It is exactly a key blob, the data and the flags. The Gate does not read the flags: the
//!    agent takes `0x02` and `0x04` for RSA and refuses every other bit.
//! 2. The blob equals one in the agent's own answer to request identities.
//! 3. The agent's `KEYINFO --list --with-ssh --ssh-fpr=sha256` has a key with the `SHA256:`
//!    fingerprint of the blob. That is the keygrip.
//! 4. The [`GateDecision`] allows the operation `authenticate` with that keygrip, for this
//!    Requester and Socket. It runs before the request reaches the agent, so a refusal never lets
//!    the agent open a passphrase dialog.
//!
//! The agent parses its input more leniently than the Gate: it skips leading spaces, accepts
//! `--name` and `name = value`. The policy accepts exactly one spelling of everything it forwards,
//! so that the text it checked is the text the agent acts on.

use std::os::unix::net::UnixStream;
use std::sync::{Arc, OnceLock};

use sereno_assuan::{Code, ErrorCode, Outcome, Source};
use sereno_control::{Keygrip, SocketKind};

use crate::agent::AgentLink;
use crate::audit::{Audit, AuditEvent, Blocked, NoAudit};
use crate::display::{DisplayEnv, DisplayError};
use crate::fingerprint::ssh_fingerprint;
use crate::policy::{
    Command, Peer, PeerCred, Policy, SessionPolicy, SshFrameFault, SshRequest, SshSessionPolicy,
    SshVerdict, Verdict,
};
use crate::requester::Requester;
use crate::ssh;

const SOURCE: Source = Source::GPG_AGENT;

const FORBIDDEN: ErrorCode = ErrorCode::new(SOURCE, Code::FORBIDDEN);
const UNKNOWN_COMMAND: ErrorCode = ErrorCode::new(SOURCE, Code::ASS_UNKNOWN_CMD);
const UNKNOWN_OPTION: ErrorCode = ErrorCode::new(SOURCE, Code::UNKNOWN_OPTION);
const NOT_SUPPORTED: ErrorCode = ErrorCode::new(SOURCE, Code::NOT_SUPPORTED);
const NO_PIN_ENTRY: ErrorCode = ErrorCode::new(SOURCE, Code::NO_PIN_ENTRY);
const BAD_PARAMETER: ErrorCode = ErrorCode::new(SOURCE, Code::ASS_PARAMETER);
const GENERAL: ErrorCode = ErrorCode::new(SOURCE, Code::GENERAL);

/// Commands the policy refuses with "forbidden" instead of "unknown command". Refusing is the
/// default for every other name too; this list only keeps the answer for commands the agent
/// really has.
const BLOCKED_COMMANDS: &[&str] = &[
    "GENKEY",
    "PASSWD",
    "IMPORT_KEY",
    "EXPORT_KEY",
    "DELETE_KEY",
    "KEYATTR",
    "KEYTOCARD",
    "KEYTOTPM",
    "GET_PASSPHRASE",
    "PRESET_PASSPHRASE",
    "CLEAR_PASSPHRASE",
    "GET_CONFIRMATION",
    "GET_SECRET",
    "PUT_SECRET",
    "GETVAL",
    "PUTVAL",
    "KEYWRAP_KEY",
    "UPDATESTARTUPTTY",
    "KILLAGENT",
    "RELOADAGENT",
    "ISTRUSTED",
    "LISTTRUSTED",
    "MARKTRUSTED",
    "LEARN",
    "GETEVENTCOUNTER",
    "INPUT",
    "OUTPUT",
    "HELP",
];

/// Options a client may set. The value reaches the agent's and the pinentry's locale.
const FORWARDED_OPTIONS: &[&str] = &["agent-awareness", "lc-ctype", "lc-messages"];

/// Options that name a session setting the Gate owns. The client gets `OK`; nothing reaches the
/// agent.
const DROPPED_OPTIONS: &[&str] = &[
    "ttyname",
    "ttytype",
    "display",
    "xauthority",
    "pinentry-user-data",
    "allow-pinentry-notify",
];

/// Options the agent has that must not be reachable.
const BLOCKED_OPTIONS: &[&str] = &[
    "pinentry-mode",
    "use-cache-for-signing",
    "cache-ttl-opt-preset",
    "s2k-count",
    "pretend-request-origin",
    "ephemeral",
];

/// The one option a restricted Socket still takes.
const RESTRICTED_OPTION: &str = "agent-awareness";

const MAX_OPTION_VALUE: usize = 64;

/// What a gated command does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatedOperation {
    /// `PKSIGN`: sign with a secret key.
    Sign,
    /// `PKDECRYPT`: decrypt with a secret key.
    Decrypt,
    /// An ssh sign request: prove who the user is to a server. It is no signature on a document,
    /// and the user must not take it for one.
    Authenticate,
}

impl GatedOperation {
    /// The operation as the journal and the dialog helper name it: `sign`, `decrypt` or
    /// `authenticate`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Decrypt => "decrypt",
            Self::Authenticate => "authenticate",
        }
    }

    /// The operation as a dialog shows it: `authenticate (ssh)` says what protocol it is, so
    /// that it is never mistaken for signing a document.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Decrypt => "decrypt",
            Self::Authenticate => "authenticate (ssh)",
        }
    }

    /// The request that asks for it: an Assuan command, or the ssh-agent message.
    #[must_use]
    pub const fn command_name(self) -> &'static str {
        match self {
            Self::Sign => "PKSIGN",
            Self::Decrypt => "PKDECRYPT",
            Self::Authenticate => "SSH_AGENTC_SIGN_REQUEST",
        }
    }
}

/// A command that uses a secret key and so needs the Gate's authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatedRequest {
    /// What the client asks for.
    pub operation: GatedOperation,
    /// The key the client selected with `SIGKEY` or `SETKEY` and the agent accepted. `None` when
    /// it selected none; the agent then fails the command.
    pub keygrip: Option<Keygrip>,
    /// The program that asks.
    pub requester: Requester,
    /// The Socket the request came through.
    pub socket: SocketKind,
    /// Client text, never trusted as key metadata.
    pub description: String,
    /// How the agent names the key on the ssh Socket. `None` on the other Sockets.
    pub ssh_key: Option<SshKey>,
}

/// An ssh key as the agent lists it: the only description of a key that is not in the `OpenPGP`
/// keyring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKey {
    /// `SHA256:` and the unpadded base64 of the SHA-256 of the public key.
    pub fingerprint: String,
    /// The comment of the agent's listing of the key.
    pub comment: String,
}

/// Decides whether a gated command may go on to the agent, and follows what becomes of it.
///
/// The policy has already checked the command's syntax and that a display exists. This is the
/// seam for the Access PIN: an implementation answers [`Verdict::Forward`] to let the command
/// through, or a denial to stop it. It runs before the command reaches the agent, so a refusal
/// never lets the agent open a passphrase dialog.
///
/// After a [`Verdict::Forward`] the other methods report what happened to that request, in this
/// order: [`pinentry_launched`](Self::pinentry_launched) at most once or twice, then exactly one
/// of [`completed`](Self::completed) and [`abandoned`](Self::abandoned).
pub trait GateDecision: Send + Sync {
    /// Called for each gated command, in the order the client sent them.
    fn decide(&self, request: &GatedRequest) -> Verdict;

    /// The agent started a pinentry for the forwarded `request`; `pid` is the pinentry's.
    fn pinentry_launched(&self, _request: &GatedRequest, _pid: u32) {}

    /// The agent's final answer to the forwarded `request`, before the client gets it.
    fn completed(&self, _request: &GatedRequest, _outcome: Outcome) {}

    /// The client went away before the agent answered the forwarded `request`.
    fn abandoned(&self, _request: &GatedRequest) {}

    /// The agent runs. See [`Policy::agent_ready`].
    fn agent_ready(&self, _agent: AgentLink) {}

    /// Runs on the Gate's idle poll tick. See [`Policy::maintain`].
    fn maintain(&self) {}

    /// A connection arrived on the control socket. See [`Policy::control_connection`].
    fn control_connection(&self, _peer: PeerCred, _stream: UnixStream) {}
}

/// A decision that forwards every gated command without a check.
///
/// Whoever can reach the public socket gets the agent's own behaviour: a passphrase dialog for
/// a locked key and no check for a Cached Key. The Gate binary does not run with it; it runs
/// with [`AccessControl`](crate::AccessControl). This one serves [`CommandPolicy::new`] callers
/// that need the command policy alone.
#[derive(Debug, Clone, Copy, Default)]
pub struct ForwardGated;

impl GateDecision for ForwardGated {
    fn decide(&self, _request: &GatedRequest) -> Verdict {
        Verdict::Forward
    }
}

/// The allowlist, as a [`Policy`].
#[derive(Clone)]
pub struct CommandPolicy {
    display: DisplayEnv,
    decision: Arc<dyn GateDecision>,
    audit: Arc<dyn Audit>,
    /// The Gate's own link to the agent, for the questions about a client's ssh key. Shared by
    /// every clone: the Gate hands it over once, when the agent runs.
    agent: Arc<OnceLock<AgentLink>>,
}

impl std::fmt::Debug for CommandPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandPolicy")
            .field("display", &self.display)
            .finish_non_exhaustive()
    }
}

impl CommandPolicy {
    /// A policy that forwards gated commands ([`ForwardGated`]) while `display` is usable.
    ///
    /// `display` must be the one the agent was started with: see
    /// [`GateConfig::display`](crate::GateConfig::display).
    #[must_use]
    pub fn new(display: DisplayEnv) -> Self {
        Self {
            display,
            decision: Arc::new(ForwardGated),
            audit: Arc::new(NoAudit),
            agent: Arc::default(),
        }
    }

    /// Writes every blocked command and every decision about a key use to `audit`.
    #[must_use]
    pub fn with_audit(mut self, audit: Arc<dyn Audit>) -> Self {
        self.audit = audit;
        self
    }

    /// Replaces the decision about gated commands.
    #[must_use]
    pub fn with_gate_decision(mut self, decision: Arc<dyn GateDecision>) -> Self {
        self.decision = decision;
        self
    }
}

impl Policy for CommandPolicy {
    fn open_session(&self, peer: &Peer) -> Box<dyn SessionPolicy> {
        Box::new(CommandSession {
            policy: self.clone(),
            requester: peer.requester.clone(),
            socket: peer.socket,
            keygrip: None,
            selecting: None,
            in_flight: None,
            description: String::new(),
        })
    }

    fn open_ssh_session(&self, peer: &Peer) -> Box<dyn SshSessionPolicy> {
        Box::new(SshSession {
            policy: self.clone(),
            requester: peer.requester.clone(),
            socket: peer.socket,
            in_flight: None,
        })
    }

    fn agent_ready(&self, agent: AgentLink) {
        let _ = self.agent.set(agent.clone());
        self.decision.agent_ready(agent);
    }

    fn maintain(&self) {
        self.decision.maintain();
    }

    fn control_connection(&self, peer: PeerCred, stream: UnixStream) {
        self.decision.control_connection(peer, stream);
    }
}

/// One client connection on the ssh Socket under the [`CommandPolicy`].
struct SshSession {
    policy: CommandPolicy,
    requester: Requester,
    socket: SocketKind,
    /// The sign request the agent is working on.
    in_flight: Option<GatedRequest>,
}

impl Drop for SshSession {
    fn drop(&mut self) {
        if let Some(request) = self.in_flight.take() {
            self.policy.decision.abandoned(&request);
        }
    }
}

impl SshSession {
    /// The one-byte failure, journaled.
    fn refuse(&self, request: &SshRequest<'_>) -> SshVerdict {
        self.policy.audit.record(&AuditEvent::Blocked {
            requester: self.requester.to_string(),
            socket: self.socket,
            command: format!("ssh-agent request {}", request.kind),
            option: None,
            action: Blocked::SshFailure,
        });
        SshVerdict::Failure
    }

    /// The checks of a sign request. `None` when it fails one before the decision: it is not
    /// whole, or the key is not one the agent lists as an ssh key, or the Gate cannot ask the
    /// agent. `Some` is the decision, already journaled.
    fn sign(&mut self, body: &[u8]) -> Option<SshVerdict> {
        let blob = ssh::sign_request_blob(body)?;
        let agent = self.policy.agent.get()?;
        let comment = agent.ssh_comment(blob).ok()??;
        let keygrip = agent.ssh_keygrip(blob).ok()??;
        let request = GatedRequest {
            operation: GatedOperation::Authenticate,
            keygrip: Some(keygrip),
            requester: self.requester.clone(),
            socket: self.socket,
            description: String::new(),
            ssh_key: Some(SshKey {
                fingerprint: ssh_fingerprint(blob),
                comment,
            }),
        };
        let verdict = match self.policy.display.check() {
            Ok(()) => self.policy.decision.decide(&request),
            Err(e) => Verdict::DenyWith(NO_PIN_ENTRY, display_reason(&e)),
        };
        audit_decision(self.policy.audit.as_ref(), &request, verdict);
        Some(if verdict == Verdict::Forward {
            self.in_flight = Some(request);
            SshVerdict::Forward
        } else {
            SshVerdict::Failure
        })
    }
}

impl SshSessionPolicy for SshSession {
    fn check(&mut self, request: &SshRequest<'_>) -> SshVerdict {
        match (request.kind, request.body) {
            (ssh::REQUEST_IDENTITIES, []) => SshVerdict::Forward,
            (ssh::SIGN_REQUEST, body) => self.sign(body).unwrap_or_else(|| self.refuse(request)),
            _ => self.refuse(request),
        }
    }

    fn refused(&mut self, fault: SshFrameFault) {
        let (what, action) = match fault {
            SshFrameFault::Empty => ("empty frame", Blocked::SshFailure),
            SshFrameFault::Oversize => ("oversize frame", Blocked::Closed),
            SshFrameFault::Truncated => ("truncated frame", Blocked::Closed),
        };
        self.policy.audit.record(&AuditEvent::Blocked {
            requester: self.requester.to_string(),
            socket: self.socket,
            command: format!("ssh-agent {what}"),
            option: None,
            action,
        });
    }

    fn completed(&mut self, request: &SshRequest<'_>, reply: &[u8]) {
        if request.kind != ssh::SIGN_REQUEST {
            return;
        }
        if let Some(request) = self.in_flight.take() {
            let outcome = if reply.first() == Some(&ssh::SIGN_RESPONSE) {
                Outcome::Ok
            } else {
                Outcome::Err(GENERAL)
            };
            self.policy.decision.completed(&request, outcome);
        }
    }
}

/// Records what became of a command that uses a key.
fn audit_decision(audit: &dyn Audit, request: &GatedRequest, verdict: Verdict) {
    let requester = request.requester.to_string();
    let socket = request.socket;
    let operation = request.operation;
    let keygrip = request.keygrip.clone();
    let event = match verdict {
        Verdict::Forward => AuditEvent::Allowed {
            requester,
            socket,
            operation,
            keygrip,
        },
        Verdict::Deny(code) => AuditEvent::Denied {
            requester,
            socket,
            operation,
            keygrip,
            code,
            reason: None,
        },
        Verdict::DenyWith(code, why) => AuditEvent::Denied {
            requester,
            socket,
            operation,
            keygrip,
            code,
            reason: Some(why.to_owned()),
        },
        Verdict::Swallow => AuditEvent::Blocked {
            requester,
            socket,
            command: operation.command_name().to_owned(),
            option: None,
            action: Blocked::Dropped,
        },
    };
    audit.record(&event);
}

/// One client connection under the [`CommandPolicy`].
struct CommandSession {
    policy: CommandPolicy,
    requester: Requester,
    socket: SocketKind,
    /// The key the agent holds for this connection (`SIGKEY`/`SETKEY` accepted, no `RESET` since).
    keygrip: Option<Keygrip>,
    /// A `SIGKEY` or `SETKEY` the agent has not answered yet.
    selecting: Option<Keygrip>,
    /// The gated command the agent is working on.
    in_flight: Option<GatedRequest>,
    description: String,
}

impl Drop for CommandSession {
    fn drop(&mut self) {
        if let Some(request) = self.in_flight.take() {
            self.policy.decision.abandoned(&request);
        }
    }
}

impl CommandSession {
    /// Records a command the policy did not let through. The entry names the command, never its
    /// parameters: `PRESET_PASSPHRASE` carries a passphrase in them. Only an `OPTION`'s name
    /// (the text before `=`) is kept.
    fn blocked(&self, command: &Command<'_>, action: Blocked) {
        let option = (command.name == "OPTION").then(|| {
            let name = command
                .params
                .split(|b| matches!(b, b'=' | b' ' | b'\t'))
                .next()
                .unwrap_or_default();
            String::from_utf8_lossy(name).into_owned()
        });
        self.policy.audit.record(&AuditEvent::Blocked {
            requester: self.requester.to_string(),
            socket: self.socket,
            command: command.name.to_owned(),
            option,
            action,
        });
    }
}

impl SessionPolicy for CommandSession {
    fn check(&mut self, command: &Command<'_>) -> Verdict {
        let class = classify(self.socket, command);
        if command.name == "SETKEYDESC" {
            let escaped: Vec<_> = command
                .params
                .iter()
                .map(|&byte| if byte == b'+' { b' ' } else { byte })
                .collect();
            let decoded = sereno_assuan::unescape_text(&escaped).unwrap_or_default();
            self.description = sereno_control::display_text(&String::from_utf8_lossy(&decoded));
        }
        if matches!(class, Class::Forward) && matches!(command.name, "SIGKEY" | "SETKEY") {
            // The agent forgets the key as soon as it starts on a new selection.
            self.keygrip = None;
            self.selecting = Keygrip::parse(command.params);
        }
        match class {
            Class::Forward => Verdict::Forward,
            Class::Answer => Verdict::Swallow,
            Class::Drop => {
                self.blocked(command, Blocked::Dropped);
                Verdict::Swallow
            }
            Class::Deny(code) => {
                self.blocked(command, Blocked::Refused(code));
                Verdict::Deny(code)
            }
            Class::DenyWith(code, why) => {
                self.blocked(command, Blocked::Refused(code));
                Verdict::DenyWith(code, why)
            }
            Class::Gated(operation) => {
                let request = GatedRequest {
                    operation,
                    keygrip: self.keygrip.clone(),
                    requester: self.requester.clone(),
                    socket: self.socket,
                    description: self.description.clone(),
                    ssh_key: None,
                };
                let verdict = match self.policy.display.check() {
                    Ok(()) => self.policy.decision.decide(&request),
                    Err(e) => Verdict::DenyWith(NO_PIN_ENTRY, display_reason(&e)),
                };
                audit_decision(self.policy.audit.as_ref(), &request, verdict);
                if verdict == Verdict::Forward {
                    self.in_flight = Some(request);
                }
                verdict
            }
        }
    }

    fn pinentry_launched(&mut self, pid: u32) {
        if let Some(request) = &self.in_flight {
            self.policy.decision.pinentry_launched(request, pid);
        }
    }

    fn completed(&mut self, command: &Command<'_>, outcome: Outcome) {
        match command.name {
            "PKSIGN" | "PKDECRYPT" => {
                self.description.clear();
                if let Some(request) = self.in_flight.take() {
                    self.policy.decision.completed(&request, outcome);
                }
            }
            "SIGKEY" | "SETKEY" => {
                let selected = self.selecting.take();
                if outcome == Outcome::Ok {
                    self.keygrip = selected;
                }
            }
            "RESET" if outcome == Outcome::Ok => {
                self.keygrip = None;
                self.description.clear();
            }
            _ => {}
        }
    }
}

fn display_reason(error: &DisplayError) -> &'static str {
    match error {
        DisplayError::WaylandOnly => "Wayland-only session: no X11 display",
        DisplayError::NoDisplay => "No X11 display",
        DisplayError::Malformed(_) => "Malformed X11 display",
        DisplayError::Unreachable(_) => "X11 display unreachable",
    }
}

/// The policy's classification of one command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Forward,
    /// Answered `OK` by the Gate, not forwarded and not a refusal.
    Answer,
    Drop,
    Gated(GatedOperation),
    Deny(ErrorCode),
    DenyWith(ErrorCode, &'static str),
}

fn classify(socket: SocketKind, command: &Command<'_>) -> Class {
    match socket {
        SocketKind::Extra | SocketKind::Browser => classify_restricted(command),
        SocketKind::OpenPgp | SocketKind::Ssh => classify_openpgp(command),
    }
}

/// The restricted table of the extra and browser Sockets. What it does not name is the
/// `OpenPGP` table's.
fn classify_restricted(command: &Command<'_>) -> Class {
    match command.name {
        "NOP" | "BYE" | "RESET" | "SETKEYDESC" | "SETHASH" => Class::Forward,
        "HAVEKEY" => restricted_havekey(command.params),
        "KEYINFO" if Keygrip::parse(command.params).is_some() => Class::Forward,
        "KEYINFO" if is_listing(command.params) => Class::Deny(FORBIDDEN),
        "KEYINFO" => Class::Deny(BAD_PARAMETER),
        "READKEY" => Class::Deny(FORBIDDEN),
        "GETINFO" => match command.params {
            b"version" => Class::Forward,
            b"restricted" => Class::Answer,
            _ => Class::Deny(FORBIDDEN),
        },
        "OPTION" => restricted_option(command.params),
        _ => classify_openpgp(command),
    }
}

/// `HAVEKEY` takes keygrips and, as an option, a listing of every key.
fn restricted_havekey(params: &[u8]) -> Class {
    if params.starts_with(b"--") {
        return Class::Deny(FORBIDDEN);
    }
    let keygrips = !params.is_empty()
        && params
            .split(|&b| b == b' ')
            .all(|token| Keygrip::parse(token).is_some());
    if keygrips {
        Class::Forward
    } else {
        Class::Deny(BAD_PARAMETER)
    }
}

/// `KEYINFO --list` and `--ssh-list`, which list every key.
fn is_listing(params: &[u8]) -> bool {
    [&b"--list"[..], b"--ssh-list"].iter().any(|option| {
        params.strip_prefix(*option).is_some_and(|rest| {
            rest.first()
                .is_none_or(|b| matches!(b, b' ' | b'=' | b'\t'))
        })
    })
}

/// Only `agent-awareness` is set; the agent forbids the rest on a restricted connection.
fn restricted_option(params: &[u8]) -> Class {
    let name = params.split(|&b| b == b'=').next();
    if name == Some(RESTRICTED_OPTION.as_bytes()) {
        classify_option(params)
    } else {
        Class::Deny(FORBIDDEN)
    }
}

fn classify_openpgp(command: &Command<'_>) -> Class {
    match command.name {
        "NOP" | "BYE" | "RESET" | "HAVEKEY" | "KEYINFO" | "READKEY" | "SETKEYDESC" | "SETHASH" => {
            Class::Forward
        }
        // The agent takes exactly one keygrip. Accepting nothing else keeps the key the Gate
        // thinks is meant and the key the agent uses the same.
        "SIGKEY" | "SETKEY" if Keygrip::parse(command.params).is_some() => Class::Forward,
        "SIGKEY" | "SETKEY" => Class::Deny(BAD_PARAMETER),
        "GETINFO" if command.params == b"version" => Class::Forward,
        "GETINFO" => Class::Deny(FORBIDDEN),
        "PKSIGN" => gated(GatedOperation::Sign, command.params),
        "PKDECRYPT" => gated(GatedOperation::Decrypt, command.params),
        "OPTION" => classify_option(command.params),
        "SCD" => Class::Deny(NOT_SUPPORTED),
        name if BLOCKED_COMMANDS.contains(&name) => Class::Deny(FORBIDDEN),
        _ => Class::Deny(UNKNOWN_COMMAND),
    }
}

/// `PKSIGN` and `PKDECRYPT` take options and, for `PKSIGN`, an optional cache nonce after them. A
/// nonce makes the agent unlock a key without asking anyone, so only options are accepted.
fn gated(operation: GatedOperation, params: &[u8]) -> Class {
    let only_options = params
        .split(|b| matches!(b, b' ' | b'\t'))
        .filter(|token| !token.is_empty())
        .all(is_plain_option);
    if only_options {
        Class::Gated(operation)
    } else {
        Class::DenyWith(FORBIDDEN, "Only options are allowed")
    }
}

/// `--name` or `--name=value`, with a short, plain value.
fn is_plain_option(token: &[u8]) -> bool {
    let Some(rest) = token.strip_prefix(b"--") else {
        return false;
    };
    let (name, value) = match rest.iter().position(|&b| b == b'=') {
        Some(at) => (rest.get(..at), rest.get(at + 1..)),
        None => (Some(rest), None),
    };
    let name_ok = name.is_some_and(|n| {
        !n.is_empty() && n.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-')
    });
    let value_ok = value.is_none_or(|v| !v.is_empty() && v.iter().copied().all(is_value_byte));
    name_ok && value_ok
}

/// What a locale name, a version or an option value is made of.
fn is_value_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'@' | b'+' | b':' | b'-')
}

fn classify_option(params: &[u8]) -> Class {
    let (name, value) = match params.iter().position(|&b| b == b'=') {
        Some(at) => (params.get(..at), params.get(at + 1..)),
        None => (Some(params), None),
    };
    // Only the spelling that cannot be read two ways: lower case letters and `-`, then an
    // optional `=value` with no space around the `=`.
    let name = name
        .filter(|n| !n.is_empty() && n.iter().all(|&b| b.is_ascii_lowercase() || b == b'-'))
        .and_then(|n| std::str::from_utf8(n).ok());
    let Some(name) = name else {
        return Class::Deny(FORBIDDEN);
    };
    if value.is_some_and(|v| v.first().is_some_and(|b| matches!(b, b' ' | b'\t'))) {
        return Class::Deny(FORBIDDEN);
    }

    if FORWARDED_OPTIONS.contains(&name) {
        let plain = value.is_some_and(|v| {
            !v.is_empty() && v.len() <= MAX_OPTION_VALUE && v.iter().copied().all(is_value_byte)
        });
        if plain {
            Class::Forward
        } else {
            Class::DenyWith(FORBIDDEN, "Unsupported option value")
        }
    } else if DROPPED_OPTIONS.contains(&name) {
        Class::Drop
    } else if BLOCKED_OPTIONS.contains(&name) {
        Class::Deny(FORBIDDEN)
    } else {
        // `putenv` and every name the Gate does not know. `gpg` tolerates exactly this error.
        Class::Deny(UNKNOWN_OPTION)
    }
}
