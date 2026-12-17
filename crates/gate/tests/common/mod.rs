//! Shared test support: temporary homes, a throwaway key, a scripted Assuan client and a Gate
//! running on its own thread.
#![allow(dead_code, unreachable_pub)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod clients;
pub mod differential;
pub mod executable;
pub mod isolation;
pub mod matrix;
pub mod restricted;
pub mod ssh;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use clients::Bounded;
use sereno_gate::UnisolatedLauncher;
use sereno_gate::{
    AgentLauncher, AllowAll, DisplayEnv, Error, Gate, GateConfig, NamespaceLauncher, Policy,
    SocketKind,
};

/// A unique temporary directory, removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(label: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        // Short: the agent socket path must fit `sockaddr_un`.
        let path = std::env::temp_dir().join(format!(
            "spg-{label}-{}-{}-{nanos:x}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// How the agent is started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Launcher {
    /// The real launcher, in namespaces.
    Namespace,
    /// No isolation; works on hosts without user namespaces.
    Unisolated,
}

impl Launcher {
    pub fn get(self) -> Box<dyn AgentLauncher> {
        match self {
            Self::Namespace => Box::new(NamespaceLauncher),
            Self::Unisolated => Box::new(UnisolatedLauncher),
        }
    }
}

impl Drop for TestHome {
    fn drop(&mut self) {
        clients::discard_socket_dir(&self.home);
    }
}

/// A `GnuPG` home with a runtime directory next to it.
pub struct TestHome {
    pub dir: TempDir,
    pub home: PathBuf,
    pub runtime: PathBuf,
}

impl TestHome {
    /// A home with no keys.
    pub fn empty() -> Self {
        let dir = TempDir::new("gate");
        let home = dir.path().join("home");
        let runtime = dir.path().join("run");
        for path in [&home, &runtime] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        Self { dir, home, runtime }
    }

    /// A home with an unprotected signing key and encryption subkey.
    pub fn with_key() -> Self {
        Self::with_key_protected("")
    }

    /// A home with a signing key and encryption subkey protected by `passphrase`.
    pub fn with_key_protected(passphrase: &str) -> Self {
        Self::generated(passphrase, "default", "default")
    }

    /// A home with one unprotected RSA signing key and no subkey. An ssh client can ask for the
    /// SHA-2 signature flags of a key like this one: an ed25519 key has no use for them.
    pub fn with_rsa_signing_key() -> Self {
        Self::generated("", "rsa2048", "sign")
    }

    fn generated(passphrase: &str, algorithm: &str, usage: &str) -> Self {
        let this = Self::empty();
        let out = this
            .gpg_raw(&[
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                passphrase,
                "--quick-generate-key",
                "Gate Test <gate@example.org>",
                algorithm,
                usage,
                "never",
            ])
            .bounded_output()
            .unwrap();
        assert!(
            out.status.success(),
            "key generation failed: {}",
            text(&out)
        );
        // The agent that gpg started for key generation must not own the socket path.
        let out = clients::command("gpgconf")
            .env("GNUPGHOME", &this.home)
            .args(["--kill", "gpg-agent"])
            .bounded_output()
            .unwrap();
        assert!(
            out.status.success(),
            "gpgconf --kill failed: {}",
            text(&out)
        );
        let public = this.public_socket();
        wait_for(Duration::from_secs(10), || !public.exists());
        this
    }

    pub fn config(&self) -> GateConfig {
        GateConfig {
            gnupg_home: Some(self.home.clone()),
            runtime_dir: Some(self.runtime.clone()),
            ..GateConfig::default()
        }
    }

    /// The `OpenPGP` socket of this home: where `gpgconf` says, which is the home only when
    /// `GnuPG` has no better directory for it.
    pub fn public_socket(&self) -> PathBuf {
        self.socket_path(SocketKind::OpenPgp)
    }

    /// The path `gpgconf` reports for the Socket `kind` in this home.
    pub fn socket_path(&self, kind: SocketKind) -> PathBuf {
        clients::gpgconf_dir(&self.home, kind.gpgconf_dir())
    }

    /// Every Unix socket of this test on the host, named by [`Self::label`]: those below the
    /// test's directory, and those in the socket directory `GnuPG` chose when that is elsewhere.
    pub fn host_sockets(&self) -> Vec<PathBuf> {
        let mut all: Vec<PathBuf> = sockets_below(self.dir.path());
        let socket_dir = clients::gpgconf_dir(&self.home, "socketdir");
        if !socket_dir.starts_with(self.dir.path()) {
            all.extend(
                sockets_below(&socket_dir)
                    .into_iter()
                    .map(|name| Path::new("socketdir").join(name)),
            );
        }
        all.sort();
        all
    }

    /// The name [`Self::host_sockets`] gives the socket at `path`.
    pub fn label(&self, path: &Path) -> PathBuf {
        if let Ok(inside) = path.strip_prefix(self.dir.path()) {
            return inside.to_path_buf();
        }
        let socket_dir = clients::gpgconf_dir(&self.home, "socketdir");
        Path::new("socketdir").join(path.strip_prefix(socket_dir).unwrap())
    }

    /// `gpg` without `--no-autostart`: for preparing the home only.
    pub fn gpg_raw(&self, args: &[&str]) -> Command {
        let mut command = clients::command("gpg");
        command.arg("--homedir").arg(&self.home).args(args);
        command.stdin(Stdio::null());
        command
    }

    /// `gpg` that fails instead of starting an agent of its own, so it can only succeed through
    /// the Gate.
    pub fn gpg(&self, args: &[&str]) -> Command {
        let mut command = clients::command("gpg");
        command
            .arg("--homedir")
            .arg(&self.home)
            .args([
                "--batch",
                "--yes",
                "--no-autostart",
                "--trust-model",
                "always",
            ])
            .args(args);
        command
    }

    pub fn fingerprint(&self) -> String {
        let out = self
            .gpg_raw(&["--batch", "--with-colons", "--list-secret-keys"])
            .bounded_output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|line| line.strip_prefix("fpr:::::::::"))
            .and_then(|rest| rest.split(':').next())
            .expect("a fingerprint")
            .to_owned()
    }
}

pub fn text(out: &Output) -> String {
    format!(
        "status {}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Polls `condition` until it holds or `timeout` passes. Returns whether it held.
pub fn wait_for(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// A Gate serving on its own thread. The thread starts the agent and lives as long as the Gate,
/// as `PR_SET_PDEATHSIG` requires.
pub struct RunningGate {
    pub public_socket: PathBuf,
    /// The path of every other Socket the Gate listens on.
    pub sockets: Vec<(SocketKind, PathBuf)>,
    pub runtime_dir: PathBuf,
    pub agent_pid: u32,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<(), Error>>>,
}

impl RunningGate {
    pub fn start(config: GateConfig, launcher: Launcher) -> Result<Self, Error> {
        Self::start_with(config, launcher, Arc::new(AllowAll))
    }

    pub fn start_with(
        config: GateConfig,
        launcher: Launcher,
        policy: Arc<dyn Policy>,
    ) -> Result<Self, Error> {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || {
                let launcher = launcher.get();
                let gate = match Gate::start(&config, launcher.as_ref(), policy) {
                    Ok(gate) => gate,
                    Err(e) => {
                        tx.send(Err(e)).unwrap();
                        return Ok(());
                    }
                };
                let sockets = [SocketKind::Extra, SocketKind::Browser, SocketKind::Ssh]
                    .into_iter()
                    .filter_map(|kind| Some((kind, gate.socket_path(kind)?.to_path_buf())))
                    .collect::<Vec<_>>();
                tx.send(Ok((
                    gate.public_socket().to_path_buf(),
                    sockets,
                    gate.runtime_dir().to_path_buf(),
                    gate.agent_pid(),
                )))
                .unwrap();
                gate.serve(&stop)
            }
        });
        match rx.recv().unwrap() {
            Ok((public_socket, sockets, runtime_dir, agent_pid)) => Ok(Self {
                public_socket,
                sockets,
                runtime_dir,
                agent_pid,
                stop,
                thread: Some(thread),
            }),
            Err(e) => {
                thread.join().unwrap().unwrap();
                Err(e)
            }
        }
    }

    pub fn client(&self) -> Client {
        Client::connect(&self.public_socket)
    }

    /// The path of `kind`, if the Gate listens on it. The `OpenPGP` socket always is.
    pub fn socket(&self, kind: SocketKind) -> Option<&Path> {
        if kind == SocketKind::OpenPgp {
            return Some(&self.public_socket);
        }
        self.sockets
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, path)| path.as_path())
    }

    /// A client of the Socket `kind`, which the Gate must listen on.
    pub fn client_on(&self, kind: SocketKind) -> Client {
        Client::connect(self.socket(kind).expect("the Gate listens on that Socket"))
    }

    /// Stops serving and tears the Gate and its agent down.
    pub fn stop(mut self) {
        self.shutdown();
    }

    /// True once `serve` returned on its own (the agent died).
    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_some_and(JoinHandle::is_finished)
    }

    /// The result of `serve`. Only call after [`is_finished`](Self::is_finished).
    pub fn join(mut self) -> Result<(), Error> {
        self.thread.take().unwrap().join().unwrap()
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap().unwrap();
        }
    }
}

impl Drop for RunningGate {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// A scripted Assuan client speaking raw lines.
pub struct Client {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
}

impl Client {
    pub fn connect(path: &Path) -> Self {
        let stream = UnixStream::connect(path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        Self {
            reader: BufReader::new(stream.try_clone().unwrap()),
            writer: stream,
        }
    }

    pub fn send(&mut self, line: &str) {
        self.writer.write_all(line.as_bytes()).unwrap();
        self.writer.write_all(b"\n").unwrap();
    }

    pub fn send_raw(&mut self, bytes: &[u8]) {
        self.writer.write_all(bytes).unwrap();
    }

    /// One line without the LF, byte for byte; `None` at end of stream.
    pub fn line_bytes(&mut self) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        let n = self.reader.read_until(b'\n', &mut buf).unwrap();
        if n == 0 {
            return None;
        }
        assert_eq!(buf.pop(), Some(b'\n'), "reply line without LF");
        Some(buf)
    }

    /// One line without the LF; `None` at end of stream.
    pub fn line(&mut self) -> Option<String> {
        self.line_bytes()
            .map(|buf| String::from_utf8_lossy(&buf).into_owned())
    }

    /// Lines up to and including the final `OK` or `ERR`, or an `INQUIRE`.
    pub fn reply(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            let line = self
                .line()
                .expect("the connection closed in the middle of a reply");
            let last = line == "OK"
                || line.starts_with("OK ")
                || line.starts_with("ERR ")
                || line.starts_with("INQUIRE ");
            lines.push(line);
            if last {
                return lines;
            }
        }
    }

    pub fn command(&mut self, line: &str) -> Vec<String> {
        self.send(line);
        self.reply()
    }

    /// The decoded pid of the agent behind the session.
    pub fn agent_pid(&mut self) -> u32 {
        let reply = self.command("GETINFO pid");
        reply[0].strip_prefix("D ").unwrap().parse().unwrap()
    }
}

/// True while `pid` is a live process (a zombie does not count).
pub fn process_alive(pid: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => false,
        Ok(stat) => {
            let state = stat.rsplit(')').next().unwrap_or("").trim().chars().next();
            state != Some('Z') && state != Some('X')
        }
    }
}

/// Whether this host lets an unprivileged process create user and mount namespaces.
pub fn user_namespaces_available() -> bool {
    Command::new("unshare")
        .args(["--user", "--mount", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

// The visible skip is shared with the pinentry crate's tests, which include the file by path.
pub(crate) mod skip;
pub(crate) use skip::{security_tests_required, skipped, skipped_unless};

/// Names of every Unix socket below `root`, as paths relative to it.
pub fn sockets_below(root: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap().flatten() {
            let file_type = entry.file_type().unwrap();
            if file_type.is_dir() {
                walk(&entry.path(), root, out);
            } else if std::os::unix::fs::FileTypeExt::is_socket(&file_type) {
                out.push(entry.path().strip_prefix(root).unwrap().to_path_buf());
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// An X server on a display number the server picked, so parallel tests never collide.
pub struct Xvfb {
    child: Child,
    pub display: String,
}

impl Xvfb {
    pub fn start() -> Option<Self> {
        let mut child = match Command::new("Xvfb")
            .args([
                "-displayfd",
                "1",
                "-nolisten",
                "tcp",
                "-screen",
                "0",
                "320x200x24",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                skipped(
                    "tests that need a display",
                    &format!("Xvfb is not available: {e}"),
                );
                return None;
            }
        };
        let mut number = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut number)
            .unwrap();
        let number = number.trim();
        assert!(
            !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()),
            "Xvfb did not report a display: {number:?}"
        );
        Some(Self {
            child,
            display: format!(":{number}"),
        })
    }

    pub fn env(&self) -> DisplayEnv {
        DisplayEnv::x11(self.display.clone(), Some("/gate/xauthority".into()))
    }

    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Xvfb {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The keygrips of the secret key: the signing key first, then the encryption subkey.
pub fn keygrips(home: &TestHome) -> Vec<String> {
    let out = home
        .gpg(&["--with-colons", "--with-keygrip", "--list-secret-keys"])
        .bounded_output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.strip_prefix("grp:::::::::"))
        .map(|l| l.trim_end_matches(':').to_owned())
        .collect()
}
