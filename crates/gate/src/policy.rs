//! The seam where the command policy plugs into the relay.
//!
//! The relay asks the policy about every command a peer sends before the command reaches the
//! agent. [`CommandPolicy`](crate::CommandPolicy) is the policy the Gate ships.

use std::os::unix::net::UnixStream;

use sereno_assuan::{ErrorCode, Outcome};
use sereno_control::SocketKind;

use crate::agent::AgentLink;
use crate::requester::Requester;

/// A command as the peer sent it. The parameters are still percent-escaped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Command<'a> {
    /// The command name, upper case.
    pub name: &'a str,
    /// The escaped parameters, as on the wire.
    pub params: &'a [u8],
}

/// What the relay does with a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Send it to the agent and relay the reply.
    Forward,
    /// Answer `OK` to the peer and do not send anything to the agent.
    Swallow,
    /// Answer `ERR` with this code and do not send anything to the agent.
    Deny(ErrorCode),
    /// Like [`Deny`](Self::Deny), with a description of the reason instead of the code's
    /// standard text.
    DenyWith(ErrorCode, &'static str),
}

/// A request on the ssh Socket, as the peer sent it: one whole frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshRequest<'a> {
    /// The message type, the first byte of the frame.
    pub kind: u8,
    /// The rest of the frame.
    pub body: &'a [u8],
}

/// A frame on the ssh Socket the relay refused before there was a request to decide on. The
/// agent saw none of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshFrameFault {
    /// The frame has no message type. The relay answers `SSH_AGENT_FAILURE`.
    Empty,
    /// The announced length is over the limit. The relay closes the connection.
    Oversize,
    /// The stream ended in the middle of the frame. The relay closes the connection.
    Truncated,
}

/// What the relay does with an ssh request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshVerdict {
    /// Send the frame, unchanged, to the agent and relay its reply.
    Forward,
    /// Answer `SSH_AGENT_FAILURE` to the peer and do not send anything to the agent.
    Failure,
}

/// What the operating system says about the process on the other end of a socket
/// (`SO_PEERCRED`). The process cannot lie about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    /// The process ID.
    pub pid: u32,
    /// The user ID.
    pub uid: u32,
}

/// A connected client, as the Gate resolved it when the connection was accepted.
#[derive(Debug, Clone)]
pub struct Peer {
    /// The connecting process.
    pub cred: PeerCred,
    /// The program on whose behalf it connects.
    pub requester: Requester,
    /// The Socket it connected to.
    pub socket: SocketKind,
}

/// Creates the per-connection state of the policy.
pub trait Policy: Send + Sync {
    /// Called once for each accepted connection.
    fn open_session(&self, peer: &Peer) -> Box<dyn SessionPolicy>;

    /// Called once for each connection accepted on the ssh Socket.
    fn open_ssh_session(&self, peer: &Peer) -> Box<dyn SshSessionPolicy>;

    /// Called once, when the agent runs and before the first connection. `agent` reaches the
    /// agent for the Gate's own questions.
    fn agent_ready(&self, _agent: AgentLink) {}

    /// Runs on the Gate's idle poll tick, including when no client connects. Implementations
    /// must bound their work so socket service and shutdown remain responsive.
    fn maintain(&self) {}

    /// Called for each connection to the Gate's private control socket. The policy owns the
    /// stream; dropping it refuses the connection. The default refuses.
    fn control_connection(&self, _peer: PeerCred, _stream: UnixStream) {}
}

/// The policy's view of one connection.
pub trait SessionPolicy: Send {
    /// Decides what happens to `command`. Called in the order the peer sent them.
    fn check(&mut self, command: &Command<'_>) -> Verdict;

    /// The agent started a pinentry for the command in flight. `pid` is the pinentry's process
    /// ID as the pinentry itself reported it. The relay answers the agent's inquiry; the peer
    /// never sees it.
    fn pinentry_launched(&mut self, _pid: u32) {}

    /// The agent's final answer to a forwarded `command`. Called before the peer gets that
    /// answer, so whatever the policy records is in place by the time the peer acts on it.
    fn completed(&mut self, _command: &Command<'_>, _outcome: Outcome) {}
}

/// The policy's view of one connection on the ssh Socket.
pub trait SshSessionPolicy: Send {
    /// Decides what happens to `request`. Called in the order the peer sent them, and only for
    /// whole frames that have a type.
    fn check(&mut self, request: &SshRequest<'_>) -> SshVerdict;

    /// The relay refused a frame by itself, so [`check`](Self::check) never saw it.
    fn refused(&mut self, _fault: SshFrameFault) {}

    /// The agent's whole answer to a `request` the policy forwarded: the message type and the
    /// message. Called before the peer gets it, so whatever the policy records is in place by the
    /// time the peer acts on it.
    fn completed(&mut self, _request: &SshRequest<'_>, _reply: &[u8]) {}
}

/// Forwards every command. Only for tests of the relay: it ships with no policy at all.
#[cfg(any(test, feature = "unisolated-agent"))]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAll;

#[cfg(any(test, feature = "unisolated-agent"))]
impl Policy for AllowAll {
    fn open_session(&self, _peer: &Peer) -> Box<dyn SessionPolicy> {
        Box::new(Self)
    }

    fn open_ssh_session(&self, _peer: &Peer) -> Box<dyn SshSessionPolicy> {
        Box::new(Self)
    }
}

#[cfg(any(test, feature = "unisolated-agent"))]
impl SshSessionPolicy for AllowAll {
    fn check(&mut self, _request: &SshRequest<'_>) -> SshVerdict {
        SshVerdict::Forward
    }
}

#[cfg(any(test, feature = "unisolated-agent"))]
impl SessionPolicy for AllowAll {
    fn check(&mut self, _command: &Command<'_>) -> Verdict {
        Verdict::Forward
    }
}
