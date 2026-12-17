//! Errors of the Gate.

use std::fmt;
use std::io;
use std::path::PathBuf;

/// Why the Gate could not start or stopped.
///
/// Every variant is a reason to stop: the Gate never continues without its
/// isolation or without its agent.
#[derive(Debug)]
pub enum Error {
    /// The kernel refuses unprivileged user namespaces. The Gate will not run the agent
    /// without isolation.
    UserNamespacesUnavailable(io::Error),
    /// The agent could not be started; `stage` names the failed step.
    AgentLaunch {
        /// The step of the launch that failed.
        stage: &'static str,
        /// The operating system's reason.
        source: io::Error,
    },
    /// The agent started but did not greet like a `gpg-agent`.
    AgentNotReady(String),
    /// The agent process exited while the Gate was running.
    AgentExited,
    /// The agent program is not in `PATH`.
    AgentProgramNotFound(String),
    /// Something already listens on the public socket path.
    AlreadyListening(PathBuf),
    /// The public socket path exists and is not a socket.
    NotASocket(PathBuf),
    /// `gpgconf` did not report the agent socket.
    Gpgconf(String),
    /// No directory for the Gate's private files.
    NoRuntimeDir,
    /// A setting makes no sense, for example a zero lifetime.
    InvalidConfig(String),
    /// File or socket failure, with what was being done.
    Io {
        /// What the Gate was doing.
        context: String,
        /// The operating system's reason.
        source: io::Error,
    },
}

impl Error {
    pub(crate) fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UserNamespacesUnavailable(e) => write!(
                f,
                "unprivileged user namespaces are unavailable ({e}); refusing to start the \
                 agent without isolation"
            ),
            Self::AgentLaunch { stage, source } => {
                write!(f, "cannot start the agent: {stage}: {source}")
            }
            Self::AgentNotReady(why) => write!(f, "the agent is not ready: {why}"),
            Self::AgentExited => f.write_str("the agent exited"),
            Self::AgentProgramNotFound(name) => {
                write!(f, "agent program `{name}` not found in PATH")
            }
            Self::AlreadyListening(path) => {
                write!(f, "another agent already listens on {}", path.display())
            }
            Self::NotASocket(path) => {
                write!(
                    f,
                    "{} exists and is not a socket; not touching it",
                    path.display()
                )
            }
            Self::Gpgconf(why) => write!(f, "gpgconf: {why}"),
            Self::NoRuntimeDir => f.write_str(
                "no runtime directory: XDG_RUNTIME_DIR is not set and none was configured",
            ),
            Self::InvalidConfig(why) => write!(f, "invalid configuration: {why}"),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::UserNamespacesUnavailable(e)
            | Self::AgentLaunch { source: e, .. }
            | Self::Io { source: e, .. } => Some(e),
            _ => None,
        }
    }
}
