//! The audit trail: every decision of the Gate goes to the user's journal, with no secret in it.
//!
//! A decision is one of: a key use allowed, a key use denied, a command blocked, a Lockout, a paste
//! into the passphrase dialog. [`AuditEvent`] is the vocabulary. It carries who asked (the
//! [`Requester`](crate::Requester) as the Gate resolved it), what for and which key, and never a
//! Passphrase, an Access PIN, a Verification Phrase or the parameters of a command: the parameters
//! of `PRESET_PASSPHRASE` or `GET_PASSPHRASE` are exactly where a secret would be. For a blocked
//! command the entry names the command, and for `OPTION` the option's name.
//!
//! [`Journal`] writes each event to the systemd journal with the native protocol: one datagram per
//! event on `/run/systemd/journal/socket`. `journald` stores it in the journal of the sending
//! user, so `journalctl --user -t sereno-gate` shows it. The protocol needs no library, and tests
//! redirect the socket ([`Journal::at`]).
//!
//! Recording never blocks a decision for long and never fails one: an entry that cannot be written
//! is lost and the first loss is reported on standard error.
//!
//! Every value is made safe before it is written: a process name is chosen by the process, so
//! control characters and invisible direction marks are dropped and the length is bounded.

use std::fmt;
use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use sereno_assuan::ErrorCode;
use sereno_control::{Keygrip, SocketKind};

use crate::command_policy::GatedOperation;

/// The socket `journald` listens on for the native protocol.
pub const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";
/// The identifier the entries carry (`journalctl -t`).
pub const IDENTIFIER: &str = "sereno-gate";

/// The longest value written for a field. Longer text is cut.
const MAX_VALUE_CHARS: usize = 200;
/// How long a write may wait for a full journal socket.
const WRITE_TIMEOUT: Duration = Duration::from_secs(1);

/// What happened to a command that never reached the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocked {
    /// The client got an error.
    Refused(ErrorCode),
    /// The client got `OK` and the Gate dropped the command.
    Dropped,
    /// The client got `SSH_AGENT_FAILURE`, the ssh-agent protocol's one refusal.
    SshFailure,
    /// The Gate closed the connection: what the client sent was not a whole, acceptable frame.
    Closed,
}

/// A decision of the Gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditEvent {
    /// A command that uses a key went on to the agent.
    Allowed {
        /// Who asked.
        requester: String,
        /// Through which Socket.
        socket: SocketKind,
        /// Sign, decrypt or authenticate.
        operation: GatedOperation,
        /// The key, if the client selected one.
        keygrip: Option<Keygrip>,
    },
    /// A command that uses a key was refused.
    Denied {
        /// Who asked.
        requester: String,
        /// Through which Socket.
        socket: SocketKind,
        /// Sign, decrypt or authenticate.
        operation: GatedOperation,
        /// The key, if the client selected one.
        keygrip: Option<Keygrip>,
        /// The error the client got.
        code: ErrorCode,
        /// The text the client got with it, if the Gate wrote one.
        reason: Option<String>,
    },
    /// A command the policy does not allow.
    Blocked {
        /// Who sent it.
        requester: String,
        /// Through which Socket.
        socket: SocketKind,
        /// Its name, as the client wrote it. Never its parameters. For ssh, `ssh-agent request`
        /// and the message type.
        command: String,
        /// For `OPTION`: the option's name. Never its value.
        option: Option<String>,
        /// What the client got.
        action: Blocked,
    },
    /// The third wrong Access PIN: every PIN and session is gone and the cache is flushed.
    Lockout {
        /// Who entered the last wrong PIN.
        requester: String,
        /// Through which Socket the last wrong PIN was asked for.
        socket: SocketKind,
        /// The key the request was for.
        keygrip: Keygrip,
    },
    /// The user pasted text into the passphrase dialog. The text and its length are not reported.
    Paste {
        /// Who the dialog was for, when the Gate still knows.
        requester: Option<String>,
        /// Through which Socket, when the Gate still knows.
        socket: Option<SocketKind>,
        /// The key the dialog unlocks.
        keygrip: Keygrip,
    },
}

impl AuditEvent {
    /// The `SERENO_EVENT` field.
    fn kind(&self) -> &'static str {
        match self {
            Self::Allowed { .. } => "allowed",
            Self::Denied { .. } => "denied",
            Self::Blocked { .. } => "blocked",
            Self::Lockout { .. } => "lockout",
            Self::Paste { .. } => "paste",
        }
    }

    /// The syslog priority: warning for a Lockout, notice for a refusal, info otherwise.
    fn priority(&self) -> &'static str {
        match self {
            Self::Lockout { .. } => "4",
            Self::Denied { .. } | Self::Blocked { .. } => "5",
            Self::Allowed { .. } | Self::Paste { .. } => "6",
        }
    }

    /// The Socket the decision is about. A paste is the one event the Gate may no longer know it
    /// for.
    fn socket(&self) -> Option<SocketKind> {
        match self {
            Self::Allowed { socket, .. }
            | Self::Denied { socket, .. }
            | Self::Blocked { socket, .. }
            | Self::Lockout { socket, .. } => Some(*socket),
            Self::Paste { socket, .. } => *socket,
        }
    }

    /// The fields of the journal entry, values made safe.
    fn fields(&self) -> Vec<(&'static str, String)> {
        let mut fields = vec![
            ("PRIORITY", self.priority().to_owned()),
            ("SYSLOG_IDENTIFIER", IDENTIFIER.to_owned()),
            ("SERENO_EVENT", self.kind().to_owned()),
        ];
        let on = self.socket().map_or_else(String::new, |socket| {
            fields.push(("SERENO_SOCKET", socket.as_str().to_owned()));
            format!(" on the {} socket", socket.label())
        });
        let mut add = |name: &'static str, value: &str| fields.push((name, safe(value)));
        let message;
        match self {
            Self::Allowed {
                requester,
                operation,
                keygrip,
                ..
            } => {
                message = format!(
                    "allowed {} with key {} for {requester}{on}",
                    operation.describe(),
                    key_text(keygrip.as_ref()),
                );
                add("SERENO_REQUESTER", requester);
                add("SERENO_OPERATION", operation.as_str());
                add("SERENO_KEYGRIP", &key_text(keygrip.as_ref()));
            }
            Self::Denied {
                requester,
                operation,
                keygrip,
                code,
                reason,
                ..
            } => {
                let why = reason.clone().unwrap_or_else(|| code.description());
                message = format!(
                    "denied {} with key {} for {requester}{on}: {why}",
                    operation.describe(),
                    key_text(keygrip.as_ref()),
                );
                add("SERENO_REQUESTER", requester);
                add("SERENO_OPERATION", operation.as_str());
                add("SERENO_KEYGRIP", &key_text(keygrip.as_ref()));
                add("SERENO_ERROR_CODE", &code.raw().to_string());
                add("SERENO_REASON", &why);
            }
            Self::Blocked {
                requester,
                command,
                option,
                action,
                ..
            } => {
                let target = option
                    .as_ref()
                    .map_or_else(|| command.clone(), |name| format!("{command} {name}"));
                let result = match action {
                    Blocked::Refused(_) | Blocked::SshFailure => "refused",
                    Blocked::Dropped => "dropped",
                    Blocked::Closed => "closed",
                };
                message = format!("blocked {target} from {requester}{on}: {result}");
                add("SERENO_REQUESTER", requester);
                add("SERENO_COMMAND", command);
                if let Some(option) = option {
                    add("SERENO_OPTION", option);
                }
                add("SERENO_ACTION", result);
                if let Blocked::Refused(code) = action {
                    add("SERENO_ERROR_CODE", &code.raw().to_string());
                }
            }
            Self::Lockout {
                requester, keygrip, ..
            } => {
                message = format!(
                    "lockout after three wrong Access PINs for key {keygrip}, the last by {requester}{on}"
                );
                add("SERENO_REQUESTER", requester);
                add("SERENO_KEYGRIP", keygrip.as_str());
            }
            Self::Paste {
                requester, keygrip, ..
            } => {
                message = format!(
                    "text pasted into the passphrase dialog for key {keygrip}{}{on}",
                    requester
                        .as_ref()
                        .map_or_else(String::new, |who| format!(" requested by {who}")),
                );
                if let Some(requester) = requester {
                    add("SERENO_REQUESTER", requester);
                }
                add("SERENO_KEYGRIP", keygrip.as_str());
            }
        }
        fields.push(("MESSAGE", safe(&message)));
        fields
    }
}

fn key_text(keygrip: Option<&Keygrip>) -> String {
    keygrip.map_or_else(|| "(none)".to_owned(), ToString::to_string)
}

/// `text` without control and invisible direction characters, cut to a bounded length.
fn safe(text: &str) -> String {
    sereno_control::display_text(text)
        .chars()
        .take(MAX_VALUE_CHARS)
        .collect()
}

/// Where the Gate writes its decisions.
pub trait Audit: Send + Sync {
    /// Writes `event`. Never fails the decision it reports.
    fn record(&self, event: &AuditEvent);
}

/// An audit trail that records nothing. What the Gate's parts start with.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoAudit;

impl Audit for NoAudit {
    fn record(&self, _event: &AuditEvent) {}
}

/// Writes events to the systemd journal.
pub struct Journal {
    socket: UnixDatagram,
    path: PathBuf,
    /// Whether the last write failed, so that a broken journal is reported once, not for every
    /// decision.
    failing: AtomicBool,
}

impl fmt::Debug for Journal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Journal")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Journal {
    /// The system's journal, at [`JOURNAL_SOCKET`].
    pub fn native() -> io::Result<Self> {
        Self::at(JOURNAL_SOCKET)
    }

    /// A journal whose entries go to the datagram socket at `path`, which speaks the native
    /// protocol. For tests and for hosts that keep the socket elsewhere.
    pub fn at(path: impl Into<PathBuf>) -> io::Result<Self> {
        let socket = UnixDatagram::unbound()?;
        socket.set_write_timeout(Some(WRITE_TIMEOUT))?;
        Ok(Self {
            socket,
            path: path.into(),
            failing: AtomicBool::new(false),
        })
    }

    /// The socket the entries go to.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Audit for Journal {
    fn record(&self, event: &AuditEvent) {
        let datagram = encode(&event.fields());
        match self.socket.send_to(&datagram, &self.path) {
            Ok(_) => {
                self.failing.store(false, Ordering::Relaxed);
            }
            Err(e) => {
                if !self.failing.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "sereno-gate: cannot write the audit journal at {}: {e}",
                        self.path.display()
                    );
                }
            }
        }
    }
}

/// The native protocol: `NAME=value\n` per field. A value with a newline would need the binary
/// form (`NAME\n`, a 64-bit little-endian length, the value, `\n`); [`safe`] has removed every
/// newline, so the simple form always applies.
fn encode(fields: &[(&str, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields {
        out.extend_from_slice(name.as_bytes());
        out.push(b'=');
        out.extend_from_slice(value.as_bytes());
        out.push(b'\n');
    }
    out
}
