//! The Gate: public socket, private agent, relay between them.

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags};
use sereno_assuan::AgentClient;
use sereno_control::SocketKind;

use crate::agent::{Agent, AgentLauncher, LaunchSpec};
use crate::config::{GateConfig, RuntimeDir};
use crate::policy::{Peer, PeerCred, Policy};
use crate::requester::ProcFs;
use crate::sync::lock;
use crate::{Error, relay, sys};

/// How long the agent has to greet the Gate after it started.
const AGENT_READY_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the accept loop looks at the stop flag and the agent.
const POLL_MS: u16 = 100;
/// The control socket's file name in the runtime directory.
const CONTROL_SOCKET_NAME: &str = "control";

/// A running Gate: the agent, and the public socket clients connect to.
///
/// The public socket appears only after the agent answered, and disappears when the Gate is
/// dropped together with the agent.
pub struct Gate {
    // Field order is drop order: the sockets go first, then the agent dies, then the directory.
    public: PublicSocket,
    /// Every other enabled Socket.
    others: Vec<(SocketKind, PublicSocket)>,
    control: PublicSocket,
    agent: Agent,
    policy: Arc<dyn Policy>,
    runtime: RuntimeDir,
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gate")
            .field("public_socket", &self.public.path)
            .field("agent_pid", &self.agent.pid())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct PublicSocket {
    listener: UnixListener,
    path: PathBuf,
}

impl Drop for PublicSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl Gate {
    /// Starts the agent with `launcher`, then creates the public `OpenPGP` socket.
    ///
    /// Fails without leaving a socket behind if the agent cannot start, in particular when the
    /// namespaces it needs are unavailable. Call this from a thread that outlives the Gate: see
    /// [`AgentLauncher::launch`].
    pub fn start(
        config: &GateConfig,
        launcher: &dyn AgentLauncher,
        policy: Arc<dyn Policy>,
    ) -> Result<Self, Error> {
        config.validate()?;
        let public_path = config.socket_path(SocketKind::OpenPgp)?;
        refuse_if_in_use(&public_path)?;
        let mut other_paths = Vec::new();
        for kind in config.other_sockets() {
            let path = config.socket_path(kind)?;
            refuse_if_in_use(&path)?;
            other_paths.push((kind, path));
        }
        let program = config.resolve_agent_program()?;
        let runtime = RuntimeDir::create(&config.runtime_base()?)?;

        // The control socket exists before the agent starts: the pinentry the agent runs finds it
        // through the agent's environment.
        let control_path = runtime.root().join(CONTROL_SOCKET_NAME);
        let control = bind_socket(&control_path)?;
        let mut env = config.agent_env();
        env.push((
            sereno_control::ENV_SOCKET.into(),
            control_path.clone().into_os_string(),
        ));

        let agent = launcher.launch(&LaunchSpec {
            program,
            args: config.agent_args(),
            env,
            socket_dir: runtime.agent_socket_dir().to_path_buf(),
            ssh_socket: config.ssh_socket,
        })?;
        wait_until_ready(&agent)?;
        let mut link = agent
            .link()
            .map_err(|e| Error::io("cannot reach the agent for the Gate's own questions", e))?;
        link.keyring = config
            .gnupg_home
            .clone()
            .or_else(|| std::env::var_os("GNUPGHOME").map(PathBuf::from))
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".gnupg")));
        policy.agent_ready(link);

        let listener = bind_socket(&public_path)?;
        let public = PublicSocket {
            listener,
            path: public_path,
        };
        let mut others = Vec::new();
        for (kind, path) in other_paths {
            let listener = bind_socket(&path)?;
            others.push((kind, PublicSocket { listener, path }));
        }
        Ok(Self {
            public,
            others,
            control: PublicSocket {
                listener: control,
                path: control_path,
            },
            agent,
            policy,
            runtime,
        })
    }

    /// The public `OpenPGP` socket.
    #[must_use]
    pub fn public_socket(&self) -> &Path {
        &self.public.path
    }

    /// The path of the Socket `kind`, or `None` when the Gate does not offer it.
    #[must_use]
    pub fn socket_path(&self, kind: SocketKind) -> Option<&Path> {
        if kind == SocketKind::OpenPgp {
            return Some(&self.public.path);
        }
        self.others
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, socket)| socket.path.as_path())
    }

    /// The Gate's private directory (it holds the mount point of the agent's socket directory).
    #[must_use]
    pub fn runtime_dir(&self) -> &Path {
        self.runtime.root()
    }

    /// The agent's process ID.
    #[must_use]
    pub fn agent_pid(&self) -> u32 {
        self.agent.pid()
    }

    /// Serves clients until `stop` is set. Returns [`Error::AgentExited`] if the agent dies.
    ///
    /// Each connection gets a thread; when this returns, they have all finished.
    pub fn serve(&self, stop: &AtomicBool) -> Result<(), Error> {
        let live = Sessions::default();
        let control = &self.control.listener;
        let listeners: Vec<(SocketKind, &UnixListener)> =
            std::iter::once((SocketKind::OpenPgp, &self.public.listener))
                .chain(self.others.iter().map(|(kind, s)| (*kind, &s.listener)))
                .collect();
        for socket in listeners.iter().map(|(_, l)| *l).chain([control]) {
            socket
                .set_nonblocking(true)
                .map_err(|e| Error::io("cannot configure a socket", e))?;
        }
        let result = std::thread::scope(|scope| {
            let mut polls = Vec::with_capacity(listeners.len() + 1);
            let result = loop {
                if stop.load(Ordering::Relaxed) || sys::termination_requested() {
                    break Ok(());
                }
                if self.agent.has_exited() {
                    break Err(Error::AgentExited);
                }
                self.policy.maintain();
                polls.clear();
                polls.push(PollFd::new(control, PollFlags::IN));
                polls.extend(
                    listeners
                        .iter()
                        .map(|(_, listener)| PollFd::new(*listener, PollFlags::IN)),
                );
                match rustix::event::poll(&mut polls, Some(&poll_timeout())) {
                    Ok(_) => {}
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => break Err(Error::io("cannot wait for clients", e.into())),
                }
                let mut ready = polls.iter().map(|poll| !poll.revents().is_empty());
                if ready.next() == Some(true)
                    && let Some(stream) = accept(control)
                    && let Some(cred) = peer_cred(&stream)
                {
                    scope.spawn(move || {
                        let timeout = Some(sereno_control::IO_TIMEOUT);
                        if stream.set_read_timeout(timeout).is_ok()
                            && stream.set_write_timeout(timeout).is_ok()
                        {
                            self.policy.control_connection(cred, stream);
                        }
                    });
                }
                let mut failure = None;
                for ((kind, listener), ready) in listeners.iter().zip(ready) {
                    if !ready {
                        continue;
                    }
                    let peer = match listener.accept() {
                        Ok((peer, _)) => peer,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) =>
                        {
                            continue;
                        }
                        Err(e) => {
                            failure = Some(Error::io("cannot accept a client", e));
                            break;
                        }
                    };
                    let Ok(handle) = peer.try_clone() else {
                        continue;
                    };
                    let id = live.add(handle);
                    let live = &live;
                    let kind = *kind;
                    scope.spawn(move || {
                        self.session(kind, peer);
                        live.remove(id);
                    });
                }
                if let Some(e) = failure {
                    break Err(e);
                }
            };
            // Blocked sessions wake up and end; the scope then joins them.
            live.shutdown_all();
            result
        });
        for socket in listeners.iter().map(|(_, l)| *l).chain([control]) {
            let _ = socket.set_nonblocking(false);
        }
        result
    }

    fn session(&self, socket: SocketKind, peer: UnixStream) {
        // Who connected comes from the kernel. Without it nothing can be authorized.
        let Some(cred) = peer_cred(&peer) else {
            return;
        };
        let connected = if socket == SocketKind::Ssh {
            self.agent.connect_ssh()
        } else {
            self.agent.connect()
        };
        let Ok(agent) = connected else {
            return;
        };
        let requester = ProcFs::default().resolve(cred.pid);
        let peer_info = Peer {
            cred,
            requester,
            socket,
        };
        // A failed session only ends that connection; the peer sees it close.
        if socket == SocketKind::Ssh {
            let mut policy = self.policy.open_ssh_session(&peer_info);
            let _ = relay::run_ssh(agent, peer, policy.as_mut());
        } else {
            let mut policy = self.policy.open_session(&peer_info);
            let _ = relay::run(agent, peer, policy.as_mut());
        }
    }
}

#[derive(Default)]
struct Sessions {
    next: Mutex<(u64, HashMap<u64, UnixStream>)>,
}

impl Sessions {
    fn add(&self, stream: UnixStream) -> u64 {
        let mut guard = lock(&self.next);
        guard.0 += 1;
        let id = guard.0;
        guard.1.insert(id, stream);
        id
    }

    fn remove(&self, id: u64) {
        let mut guard = lock(&self.next);
        guard.1.remove(&id);
    }

    fn shutdown_all(&self) {
        let guard = lock(&self.next);
        for stream in guard.1.values() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// Reads the agent's greeting, which proves the agent runs and speaks Assuan.
fn wait_until_ready(agent: &Agent) -> Result<(), Error> {
    let not_ready = |why: String| Error::AgentNotReady(why);
    let stream = agent
        .connect()
        .map_err(|e| not_ready(format!("cannot connect: {e}")))?;
    stream
        .set_read_timeout(Some(AGENT_READY_TIMEOUT))
        .map_err(|e| not_ready(e.to_string()))?;
    let reader = BufReader::new(stream.try_clone().map_err(|e| not_ready(e.to_string()))?);
    AgentClient::new(reader, stream)
        .read_greeting()
        .map_err(|e| not_ready(e.to_string()))
}

fn poll_timeout() -> rustix::event::Timespec {
    rustix::event::Timespec {
        tv_sec: 0,
        tv_nsec: i64::from(POLL_MS) * 1_000_000,
    }
}

fn accept(listener: &UnixListener) -> Option<UnixStream> {
    listener.accept().ok().map(|(stream, _)| stream)
}

/// The process on the other end of `stream`, as the kernel reports it.
fn peer_cred(stream: &UnixStream) -> Option<PeerCred> {
    let cred = rustix::net::sockopt::socket_peercred(stream).ok()?;
    Some(PeerCred {
        pid: cred.pid.as_raw_nonzero().get().unsigned_abs(),
        uid: cred.uid.as_raw(),
    })
}

/// Refuses to take over a path where another agent listens or a foreign file lies.
/// A stale socket left by a crashed Gate or agent is removed.
fn refuse_if_in_use(path: &Path) -> Result<(), Error> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::io(format!("cannot inspect {}", path.display()), e)),
    };
    if !meta.file_type().is_socket() {
        return Err(Error::NotASocket(path.to_path_buf()));
    }
    match UnixStream::connect(path) {
        Ok(_) => Err(Error::AlreadyListening(path.to_path_buf())),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            fs::remove_file(path).map_err(|e| {
                Error::io(
                    format!("cannot remove the stale socket {}", path.display()),
                    e,
                )
            })
        }
        Err(e) => Err(Error::io(format!("cannot probe {}", path.display()), e)),
    }
}

fn bind_socket(path: &Path) -> Result<UnixListener, Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| Error::io(format!("cannot create {}", parent.display()), e))?;
    }
    let listener = UnixListener::bind(path)
        .map_err(|e| Error::io(format!("cannot bind {}", path.display()), e))?;
    if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(path);
        return Err(Error::io(format!("cannot restrict {}", path.display()), e));
    }
    Ok(listener)
}
