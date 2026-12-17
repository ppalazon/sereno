//! Starting and holding the real `gpg-agent`.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sereno_assuan::{AgentClient, Outcome};
use sereno_control::Keygrip;

use crate::Error;
use crate::fingerprint::ssh_fingerprint;
use crate::ssh;
use crate::sys::{self, Isolation, SpawnError, SpawnRequest};

/// File name of the agent's socket inside its private directory.
const AGENT_SOCKET_NAME: &str = "S.gpg-agent";
/// File name of the agent's ssh socket in the same directory.
const AGENT_SSH_SOCKET_NAME: &str = "S.gpg-agent.ssh";

/// How long the Gate's own questions to the agent may take. They must not hold maintenance or
/// shutdown hostage to a stalled agent or its pinentry. Client operations use their own separate
/// connections.
const OWN_TIMEOUT: Duration = Duration::from_secs(1);

/// How long the questions about a client's ssh key may take. The client waits for them, and a
/// stalled agent must not hold its connection for ever.
const SSH_KEY_TIMEOUT: Duration = Duration::from_secs(5);

/// How to start the agent.
#[derive(Debug, Clone)]
pub struct LaunchSpec {
    /// Absolute path of the agent program.
    pub program: PathBuf,
    /// Arguments after the program name.
    pub args: Vec<OsString>,
    /// The agent's whole environment.
    pub env: Vec<(OsString, OsString)>,
    /// Empty directory the Gate created. The agent's socket lives here, and only in the agent's
    /// private mount namespace.
    pub socket_dir: PathBuf,
    /// Give the agent a second socket, named `ssh` for it (`GateConfig::agent_env` sets
    /// `LISTEN_FDNAMES` to match), in the same private directory.
    pub ssh_socket: bool,
}

/// Starts the agent. Implementations decide how isolated it is.
pub trait AgentLauncher {
    /// Starts the agent listening on a socket that only the returned [`Agent`] can reach.
    ///
    /// The agent is tied to the calling *thread* with `PR_SET_PDEATHSIG`: it is killed when that
    /// thread exits. Call this from the thread that lives as long as the Gate, before any worker
    /// thread exists.
    fn launch(&self, spec: &LaunchSpec) -> Result<Agent, Error>;
}

/// Starts the agent in a private user and mount namespace. The only launcher the Gate binary has.
///
/// Fails with [`Error::UserNamespacesUnavailable`] when the kernel refuses to create the
/// namespaces, and never falls back to running the agent in the host namespaces.
#[derive(Debug, Clone, Copy, Default)]
pub struct NamespaceLauncher;

impl AgentLauncher for NamespaceLauncher {
    fn launch(&self, spec: &LaunchSpec) -> Result<Agent, Error> {
        launch(spec, Isolation::UserMountNamespace)
    }
}

/// Starts the agent in the host namespaces, listening on a plain directory.
///
/// For tests only: it offers none of the isolation. It exists only when the crate is built with
/// the `unisolated-agent` feature, which `cargo test` enables and the shipped binary does not.
#[cfg(any(test, feature = "unisolated-agent"))]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UnisolatedLauncher;

#[cfg(any(test, feature = "unisolated-agent"))]
impl AgentLauncher for UnisolatedLauncher {
    fn launch(&self, spec: &LaunchSpec) -> Result<Agent, Error> {
        launch(spec, Isolation::None)
    }
}

fn launch(spec: &LaunchSpec, isolation: Isolation) -> Result<Agent, Error> {
    let spawned = sys::spawn_agent(&SpawnRequest {
        program: &spec.program,
        args: &spec.args,
        env: &spec.env,
        socket_dir: &spec.socket_dir,
        socket_name: OsStr::new(AGENT_SOCKET_NAME),
        ssh_socket_name: spec.ssh_socket.then(|| OsStr::new(AGENT_SSH_SOCKET_NAME)),
        isolation,
    })
    .map_err(launch_error)?;
    Ok(Agent {
        pid: spawned.pid,
        socket_dir: spawned.socket_dir,
    })
}

fn launch_error(error: SpawnError) -> Error {
    match error.stage {
        // Any failing namespace step means the host does not really allow them (a kernel
        // switch, a nesting limit, or a security module that strips the capabilities).
        Some(stage) if stage.is_namespace_step() => {
            let reason = format!("{}: {}", stage.name(), error.source);
            Error::UserNamespacesUnavailable(io::Error::new(error.source.kind(), reason))
        }
        Some(stage) => Error::AgentLaunch {
            stage: stage.name(),
            source: error.source,
        },
        None => Error::AgentLaunch {
            stage: "prepare the agent process",
            source: error.source,
        },
    }
}

/// A running agent, killed when dropped.
#[derive(Debug)]
pub struct Agent {
    pid: libc::pid_t,
    /// Descriptor of the agent's socket directory. Holding it is the only way to reach the agent
    /// from outside its mount namespace.
    socket_dir: OwnedFd,
}

impl Agent {
    /// The agent's process ID.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid.unsigned_abs()
    }

    /// Opens a new connection to the agent.
    pub fn connect(&self) -> io::Result<UnixStream> {
        UnixStream::connect(format!(
            "/proc/self/fd/{}/{AGENT_SOCKET_NAME}",
            self.socket_dir.as_raw_fd()
        ))
    }

    /// Opens a new connection to the agent's ssh socket. It exists only when the agent was
    /// started with one ([`LaunchSpec::ssh_socket`]).
    pub fn connect_ssh(&self) -> io::Result<UnixStream> {
        UnixStream::connect(format!(
            "/proc/self/fd/{}/{AGENT_SSH_SOCKET_NAME}",
            self.socket_dir.as_raw_fd()
        ))
    }

    /// A handle for the Gate's own questions to the agent. It does not keep the agent alive.
    pub fn link(&self) -> io::Result<AgentLink> {
        Ok(AgentLink {
            pid: self.pid(),
            socket_dir: Arc::new(self.socket_dir.try_clone()?),
            keyring: None,
        })
    }

    /// True once the agent process has exited.
    #[must_use]
    pub fn has_exited(&self) -> bool {
        sys::has_exited(self.pid)
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        sys::kill_and_wait(self.pid);
    }
}

/// What the agent says about a key (`KEYINFO`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyInfo {
    /// The key's passphrase is in the agent's cache.
    pub cached: bool,
    /// The key is protected by a passphrase. Anything but the agent's explicit "not protected"
    /// counts as protected.
    pub protected: bool,
}

/// The Gate's own connection to the agent, separate from any client's. Cloning is cheap.
#[derive(Debug, Clone)]
pub struct AgentLink {
    pid: u32,
    socket_dir: Arc<OwnedFd>,
    pub(crate) keyring: Option<PathBuf>,
}

impl AgentLink {
    /// The agent's process ID.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Connects to `name` in the agent's socket directory. A full Unix listener backlog must
    /// fail immediately rather than block connect, and a stalled agent must not hold the caller
    /// for longer than `timeout`.
    fn stream(&self, name: &str, timeout: Duration) -> io::Result<UnixStream> {
        let socket = rustix::net::socket_with(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
            rustix::net::SocketFlags::NONBLOCK | rustix::net::SocketFlags::CLOEXEC,
            None,
        )?;
        let address = rustix::net::SocketAddrUnix::new(format!(
            "/proc/self/fd/{}/{name}",
            self.socket_dir.as_raw_fd()
        ))?;
        rustix::net::connect(&socket, &address)?;
        let stream = UnixStream::from(socket);
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        Ok(stream)
    }

    fn connect(
        &self,
        timeout: Duration,
    ) -> Result<AgentClient<std::io::BufReader<UnixStream>, UnixStream>, sereno_assuan::Error> {
        let stream = self.stream(AGENT_SOCKET_NAME, timeout)?;
        let mut client = AgentClient::new(std::io::BufReader::new(stream.try_clone()?), stream);
        client.read_greeting()?;
        Ok(client)
    }

    /// The comment the agent's own answer to the ssh request identities message (`sshcontrol`,
    /// `Use-for-ssh` or a card key) gives the public key `blob`. `None` when it does not list the
    /// key.
    pub(crate) fn ssh_comment(&self, blob: &[u8]) -> io::Result<Option<String>> {
        let mut stream = self.stream(AGENT_SSH_SOCKET_NAME, SSH_KEY_TIMEOUT)?;
        ssh::write_frame(&mut stream, &[ssh::REQUEST_IDENTITIES])?;
        let mut answer = Vec::new();
        if !ssh::read_frame(&mut stream, ssh::MAX_REPLY, &mut answer)? {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(ssh::identity_comment(&answer, blob)?
            .map(|comment| String::from_utf8_lossy(&comment).into_owned()))
    }

    /// The keygrip of the ssh key with the public key `blob`, from the agent's own listing of
    /// ssh keys (`KEYINFO --list --with-ssh --ssh-fpr=sha256`), matched on the SHA-256
    /// fingerprint of the blob. `Ok(None)` when no listed key has it.
    pub(crate) fn ssh_keygrip(&self, blob: &[u8]) -> Result<Option<Keygrip>, sereno_assuan::Error> {
        let wanted = ssh_fingerprint(blob);
        let mut client = self.connect(SSH_KEY_TIMEOUT)?;
        let reply = client.request("KEYINFO", b"--list --with-ssh --ssh-fpr=sha256")?;
        match reply.outcome {
            Outcome::Ok => {}
            Outcome::Err(code) => return Err(sereno_assuan::Error::Refused(code)),
        }
        // `KEYINFO <grip> <type> <serialno> <idstr> <cached> <protection> <fpr> <ttl> <flags>`;
        // a key that is not an ssh key has `-` for the fingerprint.
        Ok(reply
            .status
            .iter()
            .filter(|(keyword, _)| keyword == "KEYINFO")
            .find_map(|(_, text)| {
                let mut fields = text.split(|&b| b == b' ');
                let keygrip = fields.next()?;
                (fields.nth(5)? == wanted.as_bytes())
                    .then(|| Keygrip::parse(keygrip))
                    .flatten()
            }))
    }

    /// `KEYINFO` for `keygrip`. `Ok(None)` when the agent does not know the key.
    pub fn key_info(&self, keygrip: &Keygrip) -> Result<Option<KeyInfo>, sereno_assuan::Error> {
        let mut client = self.connect(OWN_TIMEOUT)?;
        let reply = client.request("KEYINFO", keygrip.as_str().as_bytes())?;
        match reply.outcome {
            Outcome::Ok => {}
            Outcome::Err(_) => return Ok(None),
        }
        // `KEYINFO <grip> <type> <serialno> <idstr> <cached> <protection> <fpr> <ttl> <flags>`
        let info = reply
            .status
            .iter()
            .find(|(keyword, _)| keyword == "KEYINFO")
            .and_then(|(_, text)| {
                let mut fields = text.split(|&b| b == b' ');
                let cached = fields.nth(4)?;
                let protection = fields.next()?;
                Some(KeyInfo {
                    cached: cached == b"1",
                    protected: protection != b"C",
                })
            })
            .ok_or(sereno_assuan::Error::UnexpectedLine)?;
        Ok(Some(info))
    }

    /// Makes the agent forget the cached passphrase of `keygrip` (`CLEAR_PASSPHRASE`). The agent
    /// also forgets the "last passphrase" it would reuse for another key, so a key that shares the
    /// passphrase needs a pinentry again too. A pinentry is started to be told, and shows nothing.
    ///
    /// `RELOADAGENT` is no substitute: it re-reads the configuration and drops the agent's command
    /// line (pinentry program, no loopback, cache lifetimes).
    pub fn clear_passphrase(&self, keygrip: &Keygrip) -> Result<(), sereno_assuan::Error> {
        let mut client = self.connect(OWN_TIMEOUT)?;
        let params = format!("--mode=normal {keygrip}");
        match client
            .request("CLEAR_PASSPHRASE", params.as_bytes())?
            .outcome
        {
            Outcome::Ok => Ok(()),
            Outcome::Err(code) => Err(sereno_assuan::Error::Refused(code)),
        }
    }
}
