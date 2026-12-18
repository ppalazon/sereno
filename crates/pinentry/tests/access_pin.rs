//! Seam 1: scripted Assuan clients against the real Gate with a real `gpg-agent` behind it, the
//! real `sereno-pinentry` and `sereno-pin-prompt` programs, and scripted dialogs standing in for the user.
//!
//! Every Requester is a real process. A client is this test binary started again in a helper mode
//! (`client_process`): started directly it is its own Requester; started under the name `gpg` it
//! is a GnuPG client, so its Requester is the process that started it; started through `sh` its
//! Requester is that shell. The agent runs without namespaces (the Gate's test launcher), so these
//! tests cover the PIN rules, not the isolation.
#![allow(
    clippy::assert_is_empty,
    clippy::doc_markdown,
    clippy::duration_suboptimal_units,
    clippy::ignored_unit_patterns,
    clippy::too_many_lines,
    clippy::unused_self,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

// The one definition of a visible skip, shared with the Gate's tests.
#[path = "../../gate/tests/common/skip.rs"]
mod skip;

// The real programs the tests run: no terminal, no waiting for a person. Shared with the
// Gate's tests.
#[path = "../../gate/tests/common/clients.rs"]
mod clients;

// How a program is written so that it can be run at once, shared with the Gate's tests.
#[path = "../../gate/tests/common/executable.rs"]
mod executable;

use clients::{Bounded, BoundedChild};
use executable::write_executable;
use sereno_dialog::testing::Xvfb;
use sereno_gate::{
    AccessConfig, AccessControl, Audit, CommandPolicy, DisplayEnv, Error, Gate, GateConfig,
    HelperPrompter, Journal, Keygrip, ManualClock, SocketKind, UnisolatedLauncher,
};
use skip::skipped;

const PINENTRY: &str = env!("CARGO_BIN_EXE_sereno-pinentry");
const PIN_PROMPT: &str = env!("CARGO_BIN_EXE_sereno-pin-prompt");
const PASSPHRASE: &str = "correct-horse-battery-staple";
const LOCKED_OUT: &str =
    "ERR 67108951 Lockout after three wrong Access PINs: the passphrase is needed again";
const CANCELLED: &str = "ERR 83886179";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "sereno-pin-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A key and its encryption subkey, by keygrip.
#[derive(Clone)]
struct Key {
    primary: String,
    sub: String,
}

/// How a client process is started, which decides who its Requester is.
#[derive(Clone, Copy)]
enum Via {
    /// The test binary itself: its own Requester.
    Direct,
    /// An executable name with controls and bidi overrides.
    Hostile,
    /// A copy named `gpg`: a GnuPG client, so the test process is the Requester.
    Gpg,
    /// A `gpg` copy started by a shell: the shell is the Requester.
    GpgUnderShell,
    /// A `gpg` copy whose parent has already exited: the chain is broken.
    GpgOrphan,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Sign,
    Decrypt,
}

/// One journal entry: its fields by name.
type Entry = HashMap<String, String>;

/// A stand-in for `journald`: a datagram socket that receives the native protocol.
struct FakeJournald {
    socket: UnixDatagram,
    path: PathBuf,
    entries: Mutex<Vec<Entry>>,
}

impl FakeJournald {
    fn bind(dir: &Path) -> Self {
        let path = dir.join("journal");
        let socket = UnixDatagram::bind(&path).unwrap();
        socket.set_nonblocking(true).unwrap();
        Self {
            socket,
            path,
            entries: Mutex::new(Vec::new()),
        }
    }

    /// Every entry received so far, oldest first. A datagram is queued when `send` returns, so
    /// an entry written before a request was answered is here.
    fn entries(&self) -> Vec<Entry> {
        let mut entries = self.entries.lock().unwrap();
        let mut buf = vec![0u8; 65_536];
        while let Ok(n) = self.socket.recv(&mut buf) {
            let text = String::from_utf8(buf[..n].to_vec()).unwrap();
            entries.push(
                text.lines()
                    .map(|line| {
                        let (name, value) = line.split_once('=').expect("NAME=value");
                        (name.to_owned(), value.to_owned())
                    })
                    .collect(),
            );
        }
        entries.clone()
    }
}

struct Env {
    dir: TempDir,
    xvfb: Xvfb,
    /// Receives the audit entries of the Gate.
    journald: FakeJournald,
    gate_socket: PathBuf,
    /// The extra Socket, when the Gate was started with it.
    extra_socket: Option<PathBuf>,
    /// The browser Socket, when the Gate was started with it.
    browser_socket: Option<PathBuf>,
    /// The ssh Socket, when the Gate was started with it.
    ssh_socket: Option<PathBuf>,
    /// The `GnuPG` home of the Gate, whose `sshcontrol` lists the ssh keys.
    home: PathBuf,
    runtime_dir: PathBuf,
    pinentry_script: PathBuf,
    helper_script: PathBuf,
    log: PathBuf,
    keys: Vec<Key>,
    access: Arc<AccessControl>,
    clock: Arc<ManualClock>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<(), Error>>>,
}

fn gpg_home(home: &Path, passphrase: &str, args: &[&str]) -> std::process::Output {
    clients::command("gpg")
        .arg("--homedir")
        .arg(home)
        .args(["--batch", "--pinentry-mode", "loopback"])
        .args(["--passphrase", passphrase])
        .args(args)
        .stdin(Stdio::null())
        .bounded_output()
        .unwrap()
}

fn keys_of(home: &Path) -> Vec<Key> {
    let out = clients::command("gpg")
        .arg("--homedir")
        .arg(home)
        .args([
            "--batch",
            "--with-keygrip",
            "--with-colons",
            "--list-secret-keys",
        ])
        .stdin(Stdio::null())
        .bounded_output()
        .unwrap();
    let mut keys: Vec<Key> = Vec::new();
    let mut expecting = "";
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let kind = line.split(':').next().unwrap();
        match kind {
            "sec" => expecting = "primary",
            "ssb" => expecting = "sub",
            "grp" => {
                let grip = line.split(':').nth(9).unwrap().to_owned();
                match expecting {
                    "primary" => keys.push(Key {
                        primary: grip,
                        sub: String::new(),
                    }),
                    "sub" => keys.last_mut().unwrap().sub = grip,
                    _ => {}
                }
                expecting = "";
            }
            _ => {}
        }
    }
    assert_eq!(keys.len(), 2, "two keys expected");
    keys
}

fn prepare_keys(home: &Path, passphrase: &str) -> Vec<Key> {
    // Two keys with the same passphrase: the agent unlocks the second with the passphrase of
    // the first, without a pinentry.
    for name in ["Key One <one@example.org>", "Key Two <two@example.org>"] {
        let out = gpg_home(
            home,
            passphrase,
            &["--quick-generate-key", name, "default", "default", "never"],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let keys = keys_of(home);
    // The agent gpg started for key generation must not own the socket path.
    let out = clients::command("gpgconf")
        .env("GNUPGHOME", home)
        .args(["--kill", "gpg-agent"])
        .bounded_output()
        .unwrap();
    assert!(out.status.success());
    let socket = clients::gpgconf_dir(home, "agent-socket");
    wait_for(|| !socket.exists());
    keys
}

impl Env {
    fn start() -> Self {
        Self::start_with(PASSPHRASE)
    }

    fn start_with(passphrase: &str) -> Self {
        Self::start_configured(passphrase, |_| {})
    }

    /// A Gate that offers the extra Socket too.
    fn start_with_extra() -> Self {
        Self::start_configured(PASSPHRASE, |config| config.extra_socket = true)
    }

    /// A Gate that offers the browser Socket too.
    fn start_with_browser() -> Self {
        Self::start_configured(PASSPHRASE, |config| config.browser_socket = true)
    }

    /// A Gate that offers the extra and the browser Socket too.
    fn start_with_extra_and_browser() -> Self {
        Self::start_configured(PASSPHRASE, |config| {
            config.extra_socket = true;
            config.browser_socket = true;
        })
    }

    /// A Gate that offers the ssh Socket too. The agent lists the first key as an ssh key.
    fn start_with_ssh() -> Self {
        Self::start_configured(PASSPHRASE, |config| config.ssh_socket = true)
    }

    /// A Gate that offers every Socket. The agent lists the first key as an ssh key.
    fn start_with_every_socket() -> Self {
        Self::start_configured(PASSPHRASE, |config| {
            config.extra_socket = true;
            config.browser_socket = true;
            config.ssh_socket = true;
        })
    }

    /// Lists exactly the primary keys `keys` (indexes into `self.keys`) as ssh keys. The agent
    /// reads `sshcontrol` on each request.
    fn list_for_ssh(&self, keys: &[usize]) {
        let lines: Vec<&str> = keys
            .iter()
            .flat_map(|key| [self.keys[*key].primary.as_str(), "\n"])
            .collect();
        fs::write(self.home.join("sshcontrol"), lines.concat()).unwrap();
    }

    /// The path of `socket`, which the Gate must offer.
    fn socket(&self, socket: SocketKind) -> &Path {
        match socket {
            SocketKind::OpenPgp => &self.gate_socket,
            SocketKind::Extra => self
                .extra_socket
                .as_deref()
                .expect("the extra Socket is on"),
            SocketKind::Browser => self
                .browser_socket
                .as_deref()
                .expect("the browser Socket is on"),
            SocketKind::Ssh => self.ssh_socket.as_deref().expect("the ssh Socket is on"),
        }
    }

    fn start_configured(passphrase: &str, configure: impl FnOnce(&mut GateConfig)) -> Self {
        Self::start_configured_phrase(passphrase, configure, None)
    }

    fn start_with_phrase(passphrase: &str, phrase: Option<Arc<sereno_secmem::SecretBuf>>) -> Self {
        Self::start_configured_phrase(passphrase, |_| {}, phrase)
    }

    fn start_configured_phrase(
        passphrase: &str,
        configure: impl FnOnce(&mut GateConfig),
        phrase: Option<Arc<sereno_secmem::SecretBuf>>,
    ) -> Self {
        let dir = TempDir::new();
        let home = dir.path().join("home");
        let runtime = dir.path().join("run");
        for path in [&home, &runtime] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let keys = prepare_keys(&home, passphrase);

        let pinentry_script = dir.path().join("pinentry-script");
        let helper_script = dir.path().join("helper-script");
        let log = dir.path().join("dialogs.log");
        for file in [&pinentry_script, &helper_script, &log] {
            fs::write(file, "").unwrap();
        }
        // The agent starts the pinentry with its own environment: a wrapper hands it the script.
        let wrapper = dir.path().join("pinentry-wrapper");
        write_executable(
            &wrapper,
            &format!(
                "#!/bin/sh\n[ -f '{delay}' ] && sleep \"$(cat '{delay}')\"\n[ -f '{plain}' ] && unset SERENO_GATE_CONTROL\nexport SERENO_PINENTRY_TEST_SCRIPT='{}'\n[ -f '{real_dialog}' ] && unset SERENO_PINENTRY_TEST_SCRIPT\nexport SERENO_PINENTRY_TEST_LOG='{}'\nexec '{PINENTRY}' \"$@\"\n",
                pinentry_script.display(),
                log.display(),
                delay = dir.path().join("pinentry-delay").display(),
                plain = dir.path().join("pinentry-plain").display(),
                real_dialog = dir.path().join("real-dialog").display()
            ),
            0o700,
        );

        let helper_wrapper = dir.path().join("helper-wrapper");
        write_executable(
            &helper_wrapper,
            &format!(
                "#!/bin/sh\n[ -f '{}' ] && unset SERENO_PIN_PROMPT_TEST_SCRIPT\nexec '{PIN_PROMPT}' \"$@\"\n",
                dir.path().join("real-helper").display()
            ),
            0o700,
        );

        let xvfb = Xvfb::start();
        let display = DisplayEnv::x11(xvfb.display(), None);
        let mut config = GateConfig {
            gnupg_home: Some(home.clone()),
            runtime_dir: Some(runtime),
            pinentry_program: Some(wrapper),
            display: display.clone(),
            ..GateConfig::default()
        };
        configure(&mut config);
        if config.ssh_socket {
            fs::write(home.join("sshcontrol"), format!("{}\n", keys[0].primary)).unwrap();
        }
        let clock = Arc::new(ManualClock::default());
        let journald = FakeJournald::bind(dir.path());
        let audit: Arc<dyn Audit> = Arc::new(Journal::at(&journald.path).unwrap());
        let prompter = HelperPrompter::new(helper_wrapper, display.clone())
            .with_verification_phrase(phrase.clone())
            .with_dialog_timeout(config.dialog_timeout)
            .with_env("SERENO_PIN_PROMPT_TEST_SCRIPT", &helper_script)
            .with_env("SERENO_PINENTRY_TEST_LOG", &log);
        let access = Arc::new(
            AccessControl::new(
                AccessConfig {
                    timings: config.session_timings,
                    ..AccessConfig::new(config.cache_ttl)
                },
                Arc::new(prompter),
                Arc::clone(&clock) as Arc<dyn sereno_gate::Clock>,
            )
            .with_verification_phrase(phrase)
            .with_audit(Arc::clone(&audit)),
        );
        let policy = Arc::new(
            CommandPolicy::new(display)
                .with_gate_decision(access.clone())
                .with_audit(audit),
        );

        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || {
                // This thread starts the agent and must outlive it (`PR_SET_PDEATHSIG`).
                let gate = match Gate::start(&config, &UnisolatedLauncher, policy) {
                    Ok(gate) => gate,
                    Err(e) => {
                        tx.send(Err(e)).unwrap();
                        return Ok(());
                    }
                };
                tx.send(Ok((
                    gate.public_socket().to_path_buf(),
                    gate.socket_path(SocketKind::Extra).map(Path::to_path_buf),
                    gate.socket_path(SocketKind::Browser).map(Path::to_path_buf),
                    gate.socket_path(SocketKind::Ssh).map(Path::to_path_buf),
                    gate.runtime_dir().to_path_buf(),
                )))
                .unwrap();
                gate.serve(&stop)
            }
        });
        let (gate_socket, extra_socket, browser_socket, ssh_socket, runtime_dir) =
            rx.recv().unwrap().expect("the Gate starts");
        Self {
            dir,
            xvfb,
            journald,
            gate_socket,
            extra_socket,
            browser_socket,
            ssh_socket,
            home,
            runtime_dir,
            pinentry_script,
            helper_script,
            log,
            keys,
            access,
            clock,
            stop,
            thread: Some(thread),
        }
    }

    /// Adds answers for the passphrase dialog (one per question, across pinentry processes).
    fn pinentry_says(&self, lines: &[&str]) {
        append(&self.pinentry_script, lines);
    }

    /// Makes every pinentry start `seconds` late, so another request can arrive in the meantime.
    fn pinentry_starts_late(&self, seconds: &str) {
        fs::write(self.dir.path().join("pinentry-delay"), seconds).unwrap();
    }

    /// Makes every pinentry ignore the Gate's control socket, like a stock pinentry would.
    fn pinentry_ignores_the_gate(&self) {
        fs::write(self.dir.path().join("pinentry-plain"), "").unwrap();
    }

    /// Adds answers for the PIN prompt helper.
    fn helper_says(&self, lines: &[&str]) {
        append(&self.helper_script, lines);
    }

    /// What the dialogs of `program` showed after a refused answer, oldest first.
    fn rejections(&self, program: &str) -> Vec<String> {
        let prefix = format!("rejected {program}: ");
        fs::read_to_string(&self.log)
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_prefix(&prefix))
            .map(str::to_owned)
            .collect()
    }

    /// The dialogs shown so far, oldest first, as `"<program> <form>"`.
    fn dialogs(&self, program: &str) -> Vec<String> {
        fs::read_to_string(&self.log)
            .unwrap()
            .lines()
            .filter(|line| line.starts_with(program))
            .map(str::to_owned)
            .collect()
    }

    /// Whether the agent holds the passphrase of `keygrip` in its cache, as its own `KEYINFO`
    /// says, asked through the OpenPGP socket.
    fn agent_has_cached(&self, keygrip: &str) -> bool {
        let stream = UnixStream::connect(&self.gate_socket).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        writeln!(writer, "KEYINFO {keygrip}").unwrap();
        let mut cached = None;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0, "the Gate hung up");
            if let Some(info) = line.strip_prefix("S KEYINFO ") {
                // `<keygrip> <type> <serialno> <idstr> <cached> <protection> ...`
                cached = info.split(' ').nth(4).map(|field| field == "1");
            } else if line.starts_with("OK") || line.starts_with("ERR") {
                break;
            }
        }
        let _ = writeln!(writer, "BYE");
        cached.expect("the agent answers KEYINFO for the key")
    }

    /// Every dialog shown so far, whichever program, oldest first.
    fn all_dialogs(&self) -> Vec<String> {
        fs::read_to_string(&self.log)
            .unwrap()
            .lines()
            .filter(|line| line.starts_with("sereno-"))
            .map(str::to_owned)
            .collect()
    }

    fn gpg_copy(&self) -> PathBuf {
        gpg_copy()
    }

    /// Runs a client process and returns what each of its rounds got back.
    fn client(&self, via: Via, operation: Operation, grips: &[&str]) -> Vec<String> {
        let sockets = vec![SocketKind::OpenPgp; grips.len()];
        self.client_through(&sockets, via, operation, grips)
    }

    /// Like [`client`](Self::client), with each round through its own Socket: one process, so
    /// one Requester, across Sockets.
    fn client_through(
        &self,
        sockets: &[SocketKind],
        via: Via,
        operation: Operation,
        grips: &[&str],
    ) -> Vec<String> {
        assert_eq!(sockets.len(), grips.len());
        let paths: Vec<_> = sockets
            .iter()
            .map(|socket| self.socket(*socket).to_string_lossy().into_owned())
            .collect();
        let exe = std::env::current_exe().unwrap();
        let gpg = self.gpg_copy();
        let helper_args = [
            "--exact",
            "client_process",
            "--nocapture",
            "--test-threads=1",
        ];
        let mut command = match via {
            Via::Direct => {
                let mut c = Command::new(&exe);
                c.args(helper_args);
                c
            }
            Via::Hostile => {
                let mut c = Command::new(hostile_copy());
                c.args(helper_args).env(
                    "SERENO_TEST_DESCRIPTION",
                    "untrusted%0ARequester:+root%E2%80%AE",
                );
                c
            }
            Via::Gpg => {
                let mut c = Command::new(&gpg);
                c.args(helper_args);
                c
            }
            Via::GpgUnderShell => {
                let mut c = Command::new("sh");
                c.args(["-c", "\"$0\" \"$@\"; exit $?"])
                    .arg(&gpg)
                    .args(helper_args);
                c
            }
            Via::GpgOrphan => {
                let mut c = Command::new("sh");
                c.args(["-c", "(\"$0\" \"$@\" &); exit 0"])
                    .arg(&gpg)
                    .args(helper_args);
                c.env("SERENO_TEST_WAIT_ORPHAN", "1");
                c
            }
        };
        let out = command
            .env("SERENO_TEST_SOCKETS", paths.join(","))
            .env("SERENO_TEST_GRIPS", grips.join(","))
            .env(
                "SERENO_TEST_OPERATION",
                if operation == Operation::Sign {
                    "sign"
                } else {
                    "decrypt"
                },
            )
            .stdin(Stdio::null())
            .stderr(Stdio::inherit())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let results: Vec<String> = stdout
            .lines()
            .filter_map(|line| line.strip_prefix("RESULT ").map(str::to_owned))
            .collect();
        assert_eq!(results.len(), grips.len(), "client output:\n{stdout}");
        results
    }

    fn sign(&self, via: Via, grip: &str) -> String {
        self.client(via, Operation::Sign, &[grip]).remove(0)
    }

    /// One signature through `socket`.
    fn sign_on(&self, socket: SocketKind, via: Via, grip: &str) -> String {
        self.client_through(&[socket], via, Operation::Sign, &[grip])
            .remove(0)
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        clients::discard_socket_dir(&self.home);
    }
}

/// The test binary under the name `gpg`, made once for the whole test process. A hard link, so
/// that no process holds it open for writing when another one starts it.
fn gpg_copy() -> PathBuf {
    static COPY: OnceLock<PathBuf> = OnceLock::new();
    COPY.get_or_init(|| {
        let dir =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("gpg-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("gpg");
        let _ = fs::remove_file(&path);
        fs::hard_link(std::env::current_exe().unwrap(), &path).unwrap();
        path
    })
    .clone()
}

/// The test binary under a name with a newline and a bidirectional control character, made once
/// for the whole test process. A hard link like [`gpg_copy`], so it lies beside the binary: the
/// temporary directory is often another file system (`tmpfs`), where a link fails.
fn hostile_copy() -> PathBuf {
    static COPY: LazyLock<PathBuf> = LazyLock::new(|| {
        let dir =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("hostile-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("evil\n\u{202e}name");
        let _ = fs::remove_file(&path);
        fs::hard_link(std::env::current_exe().unwrap(), &path).unwrap();
        path
    });
    COPY.clone()
}

fn append(path: &Path, lines: &[&str]) {
    let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
    for line in lines {
        writeln!(file, "{line}").unwrap();
    }
}

fn wait_for(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !condition() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// An ssh-agent string: a length and the bytes.
fn ssh_string(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

/// One ssh-agent frame out, one back, the answer's type byte and message.
fn ssh_exchange(stream: &mut UnixStream, payload: &[u8]) -> Vec<u8> {
    use std::io::Read;
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let mut frame = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(payload);
    stream.write_all(&frame).unwrap();
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).unwrap();
    let mut answer = vec![0u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut answer).unwrap();
    answer
}

/// The public key blobs and comments the ssh socket at `path` lists.
fn ssh_identities(path: &Path) -> Vec<(Vec<u8>, String)> {
    let mut stream = UnixStream::connect(path).unwrap();
    let answer = ssh_exchange(&mut stream, &[11]);
    assert_eq!(answer.first(), Some(&12), "{answer:?}");
    let count = u32::from_be_bytes(answer[1..5].try_into().unwrap());
    let mut rest = &answer[5..];
    let mut identities = Vec::new();
    for _ in 0..count {
        let blob_len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        let comment_len =
            u32::from_be_bytes(rest[4 + blob_len..8 + blob_len].try_into().unwrap()) as usize;
        identities.push((
            rest[4..4 + blob_len].to_vec(),
            String::from_utf8_lossy(&rest[8 + blob_len..8 + blob_len + comment_len]).into_owned(),
        ));
        rest = &rest[8 + blob_len + comment_len..];
    }
    identities
}

/// The public key blobs the ssh socket at `path` lists.
fn ssh_blobs(path: &Path) -> Vec<Vec<u8>> {
    ssh_identities(path)
        .into_iter()
        .map(|(blob, _)| blob)
        .collect()
}

/// The ssh fingerprint of `blob` as OpenSSH writes it: `SHA256:` and the unpadded base64 of the
/// SHA-256 of the blob. Computed by `openssl` and `base64`, not by the Gate's code. A caller
/// checks first that both start ([`fingerprint_tools_start`]); a program that then fails panics
/// with its name, never with an empty fingerprint.
fn ssh_fingerprint(blob: &[u8]) -> String {
    fn through(program: &str, args: &[&str], input: &[u8]) -> Vec<u8> {
        let mut child = clients::command(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot run {program}: {e}"));
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_output_bounded().unwrap();
        assert!(out.status.success(), "{program} failed: {}", out.status);
        out.stdout
    }
    let digest = through("openssl", &["dgst", "-sha256", "-binary"], blob);
    let encoded = through("base64", &["-w0"], &digest);
    format!(
        "SHA256:{}",
        String::from_utf8(encoded).unwrap().trim_end_matches('=')
    )
}

/// Whether the programs [`ssh_fingerprint`] runs start on this host.
fn fingerprint_tools_start() -> bool {
    ["openssl", "base64"].iter().all(|tool| tool_starts(tool))
}

/// An ssh sign request for the key `blob`: `OK` for a signature, `FAILURE` for the refusal.
fn ssh_sign(path: &Path, blob: &[u8]) -> String {
    let mut stream = UnixStream::connect(path).unwrap();
    let mut request = vec![13];
    request.extend(ssh_string(blob));
    request.extend(ssh_string(b"data to sign"));
    request.extend([0, 0, 0, 0]);
    match ssh_exchange(&mut stream, &request).first() {
        Some(14) => "OK".to_owned(),
        Some(5) => "FAILURE".to_owned(),
        other => panic!("unexpected answer {other:?}"),
    }
}

/// The client side. Not a test: it does nothing unless the tests above started it.
#[test]
fn client_process() {
    let Some(sockets) = std::env::var("SERENO_TEST_SOCKETS").ok() else {
        return;
    };
    let sockets: Vec<&str> = sockets.split(',').collect();
    let grips = std::env::var("SERENO_TEST_GRIPS").unwrap();
    let decrypt = std::env::var("SERENO_TEST_OPERATION").unwrap() == "decrypt";
    if std::env::var_os("SERENO_TEST_WAIT_ORPHAN").is_some() {
        // Connect only once the parent is gone, so the Gate sees a broken chain.
        let parent = |_: ()| {
            fs::read_to_string("/proc/self/stat")
                .unwrap()
                .rsplit(')')
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .to_owned()
        };
        let first = parent(());
        let deadline = Instant::now() + Duration::from_secs(10);
        while parent(()) == first && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    // A leading newline: libtest prints its own text in front of the first line.
    println!();
    for (grip, socket) in grips.split(',').zip(sockets) {
        if Path::new(socket)
            .extension()
            .is_some_and(|ext| ext == "ssh")
        {
            // The ssh Socket: sign with the first key it lists. The Gate finds the keygrip itself.
            let path = Path::new(socket);
            let blob = ssh_blobs(path).remove(0);
            println!("RESULT {}", ssh_sign(path, &blob));
            continue;
        }
        let stream = UnixStream::connect(socket).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let say = |reader: &mut BufReader<UnixStream>, writer: &mut UnixStream, line: &str| {
            writeln!(writer, "{line}").unwrap();
            // Replies may hold binary data lines: read bytes, not text.
            loop {
                let mut raw = Vec::new();
                if reader.read_until(b'\n', &mut raw).unwrap() == 0 {
                    return "CLOSED".to_owned();
                }
                let text = String::from_utf8_lossy(&raw).trim_end().to_owned();
                if text == "OK" || text.starts_with("OK ") || text.starts_with("ERR ") {
                    return text;
                }
                if text.starts_with("INQUIRE ") {
                    writeln!(writer, "CAN").unwrap();
                    return text;
                }
            }
        };
        let mut greeting = String::new();
        reader.read_line(&mut greeting).unwrap();
        let mut steps = vec!["RESET".to_owned()];
        if decrypt {
            steps.push(format!("SETKEY {grip}"));
        } else {
            steps.push(format!("SIGKEY {grip}"));
            steps.push(format!(
                "SETKEYDESC {}",
                std::env::var("SERENO_TEST_DESCRIPTION").unwrap_or_else(|_| "test".into())
            ));
            steps.push(format!("SETHASH --hash=sha256 {}", "00".repeat(32)));
        }
        for step in &steps {
            let answer = say(&mut reader, &mut writer, step);
            assert!(answer == "OK", "{step}: {answer}");
        }
        let answer = say(
            &mut reader,
            &mut writer,
            if decrypt { "PKDECRYPT" } else { "PKSIGN" },
        );
        println!("RESULT {answer}");
        let _ = say(&mut reader, &mut writer, "BYE");
    }
}

#[test]
fn the_phrase_stays_out_of_requester_replies_runtime_files_and_dialog_logs() {
    let phrase = b"moonlit otter watches";
    let env = Env::start_with_phrase(
        PASSPHRASE,
        Some(Arc::new(
            sereno_secmem::SecretBuf::from_slice(phrase).unwrap(),
        )),
    );
    env.pinentry_says(&["secrets correct-horse-battery-staple 1234"]);
    env.helper_says(&["secret 1234"]);
    let key = &env.keys[0].primary;
    let first = env.sign(Via::Direct, key);
    let second = env.sign(Via::GpgUnderShell, key);
    assert!(
        first.ends_with("OK") && second.ends_with("OK"),
        "{first} / {second}"
    );
    for text in [
        first.as_bytes(),
        second.as_bytes(),
        &fs::read(&env.log).unwrap(),
    ] {
        assert!(!text.windows(phrase.len()).any(|part| part == phrase));
    }
    assert!(
        env.dialogs("sereno-pinentry")
            .iter()
            .any(|line| line.contains("verification_phrase: Some"))
    );
    assert!(
        env.dialogs("sereno-pin-prompt")
            .iter()
            .any(|line| line.contains("verification_phrase: Some"))
    );
    for entry in fs::read_dir(&env.runtime_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            assert!(
                !fs::read(path)
                    .unwrap()
                    .windows(phrase.len())
                    .any(|part| part == phrase)
            );
        }
    }
}

#[test]
fn a_process_that_is_not_the_agents_pinentry_cannot_read_the_phrase() {
    let env = Env::start_with_phrase(
        PASSPHRASE,
        Some(Arc::new(
            sereno_secmem::SecretBuf::from_slice(b"moonlit otter watches").unwrap(),
        )),
    );
    let control = env.runtime_dir.join("control");
    // Nothing is in flight, and this process is nobody's pinentry: the Gate sends no phrase.
    assert!(sereno_control::request_phrase(&control).is_err());
}

fn grip(text: &str) -> Keygrip {
    Keygrip::parse(text.as_bytes()).unwrap()
}

#[test]
fn hostile_executable_and_agent_text_cannot_spoof_trusted_context() {
    let env = Env::start();
    let key = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Hostile, &key), "OK");
    let dialogs = env.dialogs("sereno-pinentry");
    assert_eq!(dialogs.len(), 1);
    let form = &dialogs[0];
    assert!(form.contains("evilname"), "{form}");
    assert!(
        form.contains("kind: UntrustedText, text: \"untrustedRequester: root\""),
        "{form}"
    );
    assert!(
        !form.contains("\\u{202e}") && !form.contains("\\u{2066}"),
        "{form}"
    );
    assert!(
        form.contains("User ID: Key One <one@example.org>"),
        "{form}"
    );
    env.helper_says(&["secret 1234"]);
    assert_eq!(env.sign(Via::Hostile, &key), "OK");
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 1);
    assert!(prompts[0].contains("evilname"), "{prompts:?}");
    assert!(
        prompts[0].contains("untrustedRequester: root"),
        "{prompts:?}"
    );
}

#[test]
fn the_first_dialog_takes_the_passphrase_and_the_pin_once_and_the_trigger_needs_no_second_one() {
    let env = Env::start();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    // The helper has no answers: any PIN prompt would fail the request.
    let k1 = env.keys[0].primary.clone();

    // One process, two connections, the way `git commit -S` twice in a row looks to the Gate.
    let results = env.client(Via::Direct, Operation::Sign, &[&k1, &k1]);
    assert_eq!(results, ["OK", "OK"]);

    let dialogs = env.dialogs("sereno-pinentry");
    assert_eq!(dialogs.len(), 1, "{dialogs:?}");
    assert!(dialogs[0].contains("kind: Passphrase"), "{dialogs:?}");
    assert!(dialogs[0].contains("kind: AccessPin"), "{dialogs:?}");
    for text in [
        "Requester",
        "User ID: Key One <one@example.org>",
        "Fingerprint: ",
        "Socket: OpenPGP socket (a program on this machine)",
        "Operation: sign",
        "Not cached; passphrase required",
    ] {
        assert!(dialogs[0].contains(text), "missing {text}: {dialogs:?}");
    }
    assert!(env.dialogs("sereno-pin-prompt").is_empty());
    // The Gate counts the cache lifetime from the unlock.
    assert_eq!(
        env.access.cache_time_left(&grip(&k1)),
        Some(Duration::from_secs(28800))
    );
    env.clock.advance(Duration::from_secs(100));
    assert_eq!(
        env.access.cache_time_left(&grip(&k1)),
        Some(Duration::from_secs(28700))
    );
}

#[test]
fn a_second_requester_must_enter_the_pin_and_then_has_a_session() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    // Another process: a different Requester.
    env.helper_says(&["secret 1234"]);
    let results = env.client(Via::Direct, Operation::Sign, &[&k1, &k1]);
    assert_eq!(results, ["OK", "OK"]);

    // The key stayed cached: the agent never asked again. The helper asked exactly once, for a
    // PIN and nothing else.
    assert_eq!(env.dialogs("sereno-pinentry").len(), 1);
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    assert!(prompts[0].contains("kind: AccessPin"));
    assert!(!prompts[0].contains("kind: Passphrase"));
    assert!(prompts[0].contains("Requester"), "{prompts:?}");
}

#[test]
fn a_wrong_pin_keeps_the_same_dialog_open_and_the_next_try_is_judged_in_it() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    // One process, two requests: wrong first, then right, in the same dialog. The right PIN
    // granted the session, so the second request is not asked.
    env.helper_says(&["secret 9999", "secret 1234"]);
    let results = env.client(Via::Direct, Operation::Sign, &[&k1, &k1]);
    assert_eq!(results, ["OK", "OK"]);
    assert_eq!(
        env.dialogs("sereno-pin-prompt").len(),
        1,
        "one dialog opened"
    );
    assert_eq!(
        env.rejections("sereno-pin-prompt"),
        ["Wrong Access PIN. 2 attempts left."]
    );
}

#[test]
fn two_wrong_pins_and_then_the_right_one_are_one_dialog() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    env.helper_says(&["secret 9999", "secret 8888", "secret 1234"]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    assert_eq!(env.dialogs("sereno-pin-prompt").len(), 1);
    assert_eq!(
        env.rejections("sereno-pin-prompt"),
        [
            "Wrong Access PIN. 2 attempts left.",
            "Wrong Access PIN. 1 attempt left."
        ]
    );
}

#[test]
fn three_wrong_pins_in_one_dialog_are_a_lockout() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    env.helper_says(&["secret 9999", "secret 8888", "secret 7777", "secret 1234"]);
    assert_eq!(env.sign(Via::Direct, &k1), LOCKED_OUT);
    assert_eq!(env.dialogs("sereno-pin-prompt").len(), 1);
    // The fourth try never happens: the Lockout closed the dialog, even for the right PIN.
    assert_eq!(env.rejections("sereno-pin-prompt").len(), 2);
    // Every PIN and session is gone and the cache is flushed: the passphrase is asked again.
    assert_eq!(env.access.cache_time_left(&grip(&k1)), None);
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 5678")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 2);
}

#[test]
fn cancel_after_a_wrong_pin_is_a_cancel_and_the_wrong_pin_stays_counted() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    // Dialog A: one wrong PIN, then the user gives up. That is a cancel, not a second attempt.
    env.helper_says(&["secret 9999", "cancel"]);
    let cancelled = env.sign(Via::Direct, &k1);
    assert!(cancelled.starts_with(CANCELLED), "{cancelled}");
    assert_eq!(
        env.rejections("sereno-pin-prompt"),
        ["Wrong Access PIN. 2 attempts left."]
    );

    // Dialog B, a new request: the count belongs to the record, so the wrong PIN of dialog A
    // still counts and B's first wrong PIN leaves one attempt. The cancel counted for nothing.
    env.helper_says(&["secret 8888", "secret 1234"]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    assert_eq!(env.dialogs("sereno-pin-prompt").len(), 2);
    assert_eq!(
        env.rejections("sereno-pin-prompt"),
        [
            "Wrong Access PIN. 2 attempts left.",
            "Wrong Access PIN. 1 attempt left."
        ]
    );
}

#[test]
fn wrong_pins_add_up_across_dialogs_until_the_lockout() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    // Two dialogs that end without an answer after one wrong PIN each: two wrong PINs on the
    // record. The third, in a third dialog, is the Lockout.
    env.helper_says(&[
        "secret 9999",
        "cancel",
        "secret 9999",
        "timeout",
        "secret 9999",
        "secret 1234",
    ]);
    for _ in 0..2 {
        let reply = env.sign(Via::Direct, &k1);
        assert!(reply.starts_with(CANCELLED), "{reply}");
    }
    assert_eq!(env.sign(Via::Direct, &k1), LOCKED_OUT);
    assert_eq!(env.dialogs("sereno-pin-prompt").len(), 3);
    assert_eq!(
        env.rejections("sereno-pin-prompt"),
        [
            "Wrong Access PIN. 2 attempts left.",
            "Wrong Access PIN. 1 attempt left."
        ]
    );
}

#[test]
fn a_cancelled_or_abandoned_pin_prompt_fails_the_request_cleanly() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    env.helper_says(&["cancel", "timeout", "secret 1234"]);
    let results = env.client(Via::Direct, Operation::Sign, &[&k1, &k1, &k1]);
    assert!(results[0].starts_with(CANCELLED), "{results:?}");
    assert!(results[1].starts_with(CANCELLED), "{results:?}");
    assert_eq!(results[2], "OK");
}

#[test]
fn a_wrong_passphrase_discards_the_pending_pin() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    // The agent asks up to three times, then fails the request.
    env.pinentry_says(&[
        "secrets wrong-one 1234",
        "secrets wrong-two 1234",
        "secrets wrong-three 1234",
    ]);
    let failed = env.sign(Via::Direct, &k1);
    assert!(failed.starts_with("ERR "), "{failed}");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 3);

    // Nothing is held for the key: another process unlocks it afresh, with a new PIN, and is
    // asked for no PIN.
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 5678")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    assert!(env.dialogs("sereno-pin-prompt").is_empty());

    // The PIN that counts is 5678; the discarded 1234 is worth nothing.
    env.helper_says(&["secret 1234", "secret 5678"]);
    let results = env.client(Via::Direct, Operation::Sign, &[&k1, &k1]);
    assert_eq!(results, ["OK", "OK"]);
    assert_eq!(
        env.rejections("sereno-pin-prompt"),
        ["Wrong Access PIN. 2 attempts left."]
    );
}

#[test]
fn a_cancelled_unlock_leaves_no_pin_behind() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&["cancel", &format!("secrets {PASSPHRASE} 4321")]);
    let first = env.sign(Via::Direct, &k1);
    assert!(first.starts_with(CANCELLED), "{first}");
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    env.helper_says(&["secret 4321"]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
}

#[test]
fn a_key_that_shares_the_passphrase_is_covered_by_the_latest_pin() {
    let env = Env::start();
    let (k1, k2) = (env.keys[0].primary.clone(), env.keys[1].primary.clone());
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    // Another process reaches for the other key. The agent would unlock it silently with the
    // same passphrase, so the Gate asks for the PIN first.
    env.helper_says(&["secret 0000", "secret 1234"]);
    let results = env.client(Via::Direct, Operation::Sign, &[&k2, &k2]);
    assert_eq!(results, ["OK", "OK"]);
    assert_eq!(env.dialogs("sereno-pin-prompt").len(), 1);
    assert_eq!(env.rejections("sereno-pin-prompt").len(), 1);
    // The agent never asked for a second passphrase.
    assert_eq!(env.dialogs("sereno-pinentry").len(), 1);
}

#[test]
fn decrypting_is_gated_like_signing() {
    let env = Env::start();
    let key = env.keys[0].clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &key.primary), "OK");

    // The encryption subkey has the same passphrase: another process is asked for the PIN
    // before the agent hears of the decryption.
    env.helper_says(&["secret 5555", "cancel"]);
    let results = env.client(Via::Direct, Operation::Decrypt, &[&key.sub]);
    assert!(results[0].starts_with(CANCELLED), "{results:?}");
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 1);
    assert!(prompts[0].contains("Operation: decrypt"), "{prompts:?}");
    assert!(
        prompts[0].contains("Socket: OpenPGP socket (a program on this machine)"),
        "{prompts:?}"
    );
}

#[test]
fn runs_of_gpg_under_one_parent_share_a_session_and_a_shell_is_another_requester() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    // `gpg` is a GnuPG client: the Requester is the process that started it, this test.
    assert_eq!(env.sign(Via::Gpg, &k1), "OK");
    assert_eq!(env.sign(Via::Gpg, &k1), "OK");
    assert!(
        env.dialogs("sereno-pin-prompt").is_empty(),
        "same parent, same Requester"
    );

    // The same `gpg`, started by a shell: the shell is the Requester.
    env.helper_says(&["secret 1234"]);
    assert_eq!(env.sign(Via::GpgUnderShell, &k1), "OK");
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 1);
    assert!(prompts[0].contains("sh"), "the shell is named: {prompts:?}");
    assert!(
        prompts[0].contains(" ← "),
        "real ancestor chain: {prompts:?}"
    );
    assert!(
        prompts[0].contains("User ID: Key One <one@example.org>"),
        "{prompts:?}"
    );
    assert!(
        prompts[0].contains("Fingerprint: ") && !prompts[0].contains("Fingerprint: Unavailable"),
        "{prompts:?}"
    );
    // The cache lifetime is 8 h and the key was unlocked a moment ago.
    assert!(
        prompts[0].contains("7h 59m left") || prompts[0].contains("8h 0m left"),
        "{prompts:?}"
    );
}

#[test]
fn a_broken_parent_chain_falls_back_to_the_connecting_process_and_warns() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Gpg, &k1), "OK");

    env.helper_says(&["secret 1234"]);
    assert_eq!(env.sign(Via::GpgOrphan, &k1), "OK");
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(
        prompts.len(),
        1,
        "an orphan is not the test process: {prompts:?}"
    );
    assert!(
        prompts[0].contains("parent chain"),
        "visible warning: {prompts:?}"
    );
}

#[test]
fn an_idle_session_ends_and_the_same_requester_is_asked_again() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Gpg, &k1), "OK");
    env.clock.advance(Duration::from_secs(4 * 60));
    assert_eq!(env.sign(Via::Gpg, &k1), "OK");
    assert!(env.dialogs("sereno-pin-prompt").is_empty());

    // More than five minutes since grant, but less than five since the successful use.
    env.clock.advance(Duration::from_secs(4 * 60));
    assert_eq!(env.sign(Via::Gpg, &k1), "OK");
    assert!(env.dialogs("sereno-pin-prompt").is_empty());

    env.clock.advance(Duration::from_secs(5 * 60));
    env.helper_says(&["secret 1234"]);
    assert_eq!(env.sign(Via::Gpg, &k1), "OK");
    assert_eq!(env.dialogs("sereno-pin-prompt").len(), 1);
}

#[test]
fn the_hard_cap_ends_a_session_despite_continuous_successful_use() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Gpg, &k1), "OK");
    for _ in 0..7 {
        env.clock.advance(Duration::from_secs(240));
        assert_eq!(env.sign(Via::Gpg, &k1), "OK");
        assert!(env.dialogs("sereno-pin-prompt").is_empty());
    }
    env.clock.advance(Duration::from_secs(120));
    env.helper_says(&["secret 1234"]);
    assert_eq!(env.sign(Via::Gpg, &k1), "OK");
    assert_eq!(env.dialogs("sereno-pin-prompt").len(), 1);
}

#[test]
fn configured_session_timings_apply_to_the_same_requester() {
    let env = Env::start_configured(PASSPHRASE, |config| {
        config.session_timings = sereno_gate::SessionTimings {
            idle: Duration::from_secs(10),
            hard: Duration::from_secs(25),
        };
    });
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Gpg, &k1), "OK");
    for _ in 0..3 {
        env.clock.advance(Duration::from_secs(8));
        assert_eq!(env.sign(Via::Gpg, &k1), "OK");
        assert!(env.dialogs("sereno-pin-prompt").is_empty());
    }
    env.helper_says(&["secret 1234", "secret 1234"]);
    env.clock.advance(Duration::from_secs(1));
    assert_eq!(env.sign(Via::Gpg, &k1), "OK");
    assert_eq!(env.dialogs("sereno-pin-prompt").len(), 1);
    env.clock.advance(Duration::from_secs(10));
    assert_eq!(env.sign(Via::Gpg, &k1), "OK");
    assert_eq!(env.dialogs("sereno-pin-prompt").len(), 2);
}

#[test]
fn the_configured_timeout_cancels_the_agents_real_passphrase_dialog() {
    let env = Env::start_configured(PASSPHRASE, |config| {
        config.dialog_timeout = Duration::from_secs(1);
    });
    let k1 = env.keys[0].primary.clone();
    // First exercise the timeout passed through the agent environment to sereno-pinentry.
    fs::write(env.dir.path().join("real-dialog"), "").unwrap();
    assert_real_dialog_times_out(&env, Via::Gpg, &k1);
    assert!(env.dialogs("sereno-pin-prompt").is_empty());

    fs::remove_file(env.dir.path().join("real-dialog")).unwrap();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Gpg, &k1), "OK");

    // A different Requester exercises the timeout passed by HelperPrompter to sereno-pin-prompt.
    fs::write(env.dir.path().join("real-helper"), "").unwrap();
    assert_real_dialog_times_out(&env, Via::Direct, &k1);
    fs::remove_file(env.dir.path().join("real-helper")).unwrap();
    env.helper_says(&["secret 1234"]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
}

fn assert_real_dialog_times_out(env: &Env, via: Via, keygrip: &str) {
    let what = match via {
        Via::Gpg => "Requester via gpg (agent pinentry)",
        _ => "Requester direct (pin prompt helper)",
    };
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        scope.spawn(move || tx.send(env.sign(via, keygrip)).unwrap());
        let x = env.xvfb.connect();
        x.find_window("Sereno", Duration::from_secs(5))
            .expect("the real dialog opens");
        let result = rx.recv_timeout(Duration::from_secs(4));
        if result.is_err() {
            x.press_escape();
        }
        let reply = result.unwrap_or_else(|_| {
            panic!("{what}: the dialog timeout did not cancel the dialog, Escape had to")
        });
        assert!(
            reply.starts_with(CANCELLED),
            "{what}: sign replied {reply:?}"
        );
    });
}

#[test]
fn the_pin_ends_with_the_cached_key() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    assert!(env.access.cache_time_left(&grip(&k1)).is_some());

    env.clock.advance(Duration::from_secs(28800));
    assert_eq!(env.access.cache_time_left(&grip(&k1)), None);
}

#[test]
fn a_process_that_is_not_the_agents_pinentry_cannot_plant_a_pin() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    let control = env.runtime_dir.join("control");
    // Nothing is in flight, and this process is nobody's pinentry.
    let refused = sereno_control::send_pending_pin(&control, &grip(&k1), b"1234");
    assert!(
        matches!(
            refused,
            Err(sereno_control::SendError::Refused(
                sereno_control::Reply::Rejected
            ))
        ),
        "{refused:?}"
    );

    // Even so, the planted PIN would have been worth nothing: the first unlock decides.
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 7777")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    let refused = sereno_control::send_pending_pin(&control, &grip(&k1), b"1234");
    assert!(refused.is_err());
    env.helper_says(&["secret 1234", "secret 7777"]);
    let results = env.client(Via::Direct, Operation::Sign, &[&k1, &k1]);
    assert_eq!(results, ["OK", "OK"]);
    assert_eq!(
        env.rejections("sereno-pin-prompt").len(),
        1,
        "1234 was refused"
    );
}

#[test]
fn two_requesters_arriving_together_cannot_both_skip_the_pin() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    // The first request is still waiting for its pinentry when the second one arrives. Whoever
    // comes second must enter the PIN, whichever of them that is.
    env.pinentry_starts_late("1");
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    env.helper_says(&["secret 1234"]);
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| env.sign(Via::Direct, &k1));
        let b = scope.spawn(|| env.sign(Via::Direct, &k1));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_eq!((a.as_str(), b.as_str()), ("OK", "OK"));
    assert_eq!(env.dialogs("sereno-pinentry").len(), 1);
    assert_eq!(
        env.dialogs("sereno-pin-prompt").len(),
        1,
        "the second requester was not asked"
    );
}

#[test]
fn an_unprotected_key_needs_no_pin_for_anyone() {
    let env = Env::start_with("");
    let k1 = env.keys[0].primary.clone();
    // Nothing to unlock, so nothing to protect: no dialog, no PIN prompt.
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    assert!(env.dialogs("sereno-pinentry").is_empty());
    assert!(env.dialogs("sereno-pin-prompt").is_empty());
    assert_eq!(env.access.cache_time_left(&grip(&k1)), None);
}

#[test]
fn a_cached_key_the_gate_holds_no_pin_for_is_flushed_not_used() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    // The Gate's PIN ends (its clock), while the agent still caches the key (the real clock):
    // exactly the state in which anybody could use the key silently. The Gate must not allow it.
    env.clock.advance(Duration::from_secs(28800));
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 5555")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    assert_eq!(
        env.dialogs("sereno-pinentry").len(),
        2,
        "the agent was made to ask again"
    );
    assert!(env.dialogs("sereno-pin-prompt").is_empty());

    // The new PIN rules.
    env.helper_says(&["secret 1234", "secret 5555"]);
    let results = env.client(Via::Direct, Operation::Sign, &[&k1, &k1]);
    assert_eq!(results, ["OK", "OK"]);
    assert_eq!(
        env.rejections("sereno-pin-prompt").len(),
        1,
        "1234 was refused"
    );
}

#[test]
fn an_unlock_that_came_without_a_pin_is_flushed() {
    let env = Env::start();
    let k1 = env.keys[0].primary.clone();
    // A pinentry that does not know the Gate: it takes the passphrase and sends no PIN.
    env.pinentry_ignores_the_gate();
    env.pinentry_says(&[
        &format!("secret {PASSPHRASE}"),
        &format!("secret {PASSPHRASE}"),
    ]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    // The cache was flushed at once: the next use asks the agent's pinentry again.
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 2);
    assert!(env.dialogs("sereno-pin-prompt").is_empty());
}

// The extra Socket: the same Access PIN rules, with the Socket named in every dialog.

const EXTRA_SOCKET_LINE: &str = "Socket: extra socket (a remote site)";

#[test]
fn a_key_unlocked_on_the_openpgp_socket_still_needs_the_pin_on_the_extra_socket() {
    let env = Env::start_with_extra();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    env.helper_says(&["secret 1234"]);

    // One process, so one Requester, through four connections. The unlock on the OpenPGP socket
    // gives it a session there only: the extra Socket asks for the PIN, then the session on it
    // holds, and the one on the OpenPGP socket was never lost.
    let results = env.client_through(
        &[
            SocketKind::OpenPgp,
            SocketKind::Extra,
            SocketKind::Extra,
            SocketKind::OpenPgp,
        ],
        Via::Direct,
        Operation::Sign,
        &[&k1, &k1, &k1, &k1],
    );
    assert_eq!(results, ["OK"; 4]);
    assert_eq!(env.dialogs("sereno-pinentry").len(), 1);
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    assert!(prompts[0].contains("kind: AccessPin"), "{prompts:?}");
    assert!(prompts[0].contains(EXTRA_SOCKET_LINE), "{prompts:?}");
}

#[test]
fn the_other_way_round_a_session_on_the_extra_socket_grants_nothing_on_the_openpgp_socket() {
    let env = Env::start_with_extra();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    env.helper_says(&["secret 1234"]);

    let results = env.client_through(
        &[SocketKind::Extra, SocketKind::OpenPgp, SocketKind::Extra],
        Via::Direct,
        Operation::Sign,
        &[&k1, &k1, &k1],
    );
    assert_eq!(results, ["OK"; 3]);
    let dialogs = env.dialogs("sereno-pinentry");
    assert_eq!(dialogs.len(), 1, "{dialogs:?}");
    assert!(dialogs[0].contains(EXTRA_SOCKET_LINE), "{dialogs:?}");
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    assert!(
        prompts[0].contains("Socket: OpenPGP socket (a program on this machine)"),
        "{prompts:?}"
    );
}

#[test]
fn a_cached_key_cannot_be_used_through_the_extra_socket_without_the_pin() {
    let env = Env::start_with_extra();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    // Another program on the extra Socket: the agent still holds the key, the Gate holds the PIN.
    // Nobody enters it: nothing is signed, and the agent was not asked to unlock anything.
    env.helper_says(&["cancel"]);
    let reply = env.sign_on(SocketKind::Extra, Via::Direct, &k1);
    assert!(reply.starts_with(CANCELLED), "{reply}");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 1);

    // A wrong PIN is no better.
    env.helper_says(&["secret 9999", "cancel"]);
    let reply = env.sign_on(SocketKind::Extra, Via::Direct, &k1);
    assert!(reply.starts_with(CANCELLED), "{reply}");
    assert_eq!(
        env.rejections("sereno-pin-prompt"),
        ["Wrong Access PIN. 2 attempts left."]
    );
}

#[test]
fn three_wrong_pins_on_the_extra_socket_are_a_lockout_for_every_socket() {
    let env = Env::start_with_extra();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    env.helper_says(&["secret 9999", "secret 8888", "secret 7777", "secret 1234"]);
    assert_eq!(env.sign_on(SocketKind::Extra, Via::Direct, &k1), LOCKED_OUT);
    // The cache is flushed for everybody: the OpenPGP socket needs the passphrase again.
    assert_eq!(env.access.cache_time_left(&grip(&k1)), None);
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 5678")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 2);
}

#[test]
fn a_lockout_on_the_openpgp_socket_stops_use_on_the_extra_socket() {
    let env = Env::start_with_extra();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    env.helper_says(&["secret 1234"]);
    // One program holds a session on both Sockets.
    let results = env.client_through(
        &[SocketKind::OpenPgp, SocketKind::Extra],
        Via::Direct,
        Operation::Sign,
        &[&k1, &k1],
    );
    assert_eq!(results, ["OK", "OK"]);

    // Another program wastes three PINs on the OpenPGP socket.
    env.helper_says(&["secret 9999", "secret 8888", "secret 7777"]);
    assert_eq!(env.sign(Via::Direct, &k1), LOCKED_OUT);
    // Neither the old PIN nor an old session works on the extra Socket: the passphrase comes
    // first, and the new PIN is the one that counts.
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 5678")]);
    assert_eq!(env.sign_on(SocketKind::Extra, Via::Direct, &k1), "OK");
    let dialogs = env.dialogs("sereno-pinentry");
    assert_eq!(dialogs.len(), 2, "{dialogs:?}");
    assert!(dialogs[1].contains(EXTRA_SOCKET_LINE), "{dialogs:?}");
}

#[test]
fn the_dialog_names_the_extra_socket_and_the_agents_remote_site_note_is_absent() {
    // The agent prefixes the key description with "Note: Request from a remote site." on its own
    // extra socket. The Gate's agent connection is the standard one: no prefix, and the Gate's
    // own Socket line says where the request came from.
    let env = Env::start_with_extra();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign_on(SocketKind::Extra, Via::Direct, &k1), "OK");
    let dialogs = env.dialogs("sereno-pinentry");
    assert_eq!(dialogs.len(), 1, "{dialogs:?}");
    assert!(dialogs[0].contains(EXTRA_SOCKET_LINE), "{dialogs:?}");
    assert!(
        !dialogs[0].contains("Request from a remote site"),
        "{dialogs:?}"
    );
}

// The ssh Socket: the same Access PIN rules for an authentication, which a dialog never calls a
// signature. A client process signs with the one key `sshcontrol` lists.

const SSH_SOCKET_LINE: &str = "Socket: ssh socket (an ssh client or a forwarded agent)";

#[test]
fn the_first_ssh_authentication_takes_the_passphrase_and_the_pin_in_one_authenticate_dialog() {
    let env = Env::start_with_ssh();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);

    // The helper has no answers: a PIN prompt for the trigger would fail the request. The
    // second connection is the same Requester.
    let results = env.client_through(
        &[SocketKind::Ssh, SocketKind::Ssh],
        Via::Direct,
        Operation::Sign,
        &[&k1, &k1],
    );
    assert_eq!(results, ["OK", "OK"]);

    let dialogs = env.dialogs("sereno-pinentry");
    assert_eq!(dialogs.len(), 1, "{dialogs:?}");
    for text in [
        "kind: Passphrase",
        "kind: AccessPin",
        SSH_SOCKET_LINE,
        "Operation: authenticate (ssh)",
        "Requester",
        &format!("keygrip {k1}"),
    ] {
        assert!(dialogs[0].contains(text), "missing {text}: {dialogs:?}");
    }
    assert!(!dialogs[0].contains("Operation: sign"), "{dialogs:?}");
    assert!(env.dialogs("sereno-pin-prompt").is_empty());
    // The PIN lives as long as the unlock, as for any other Socket.
    assert_eq!(
        env.access.cache_time_left(&grip(&k1)),
        Some(Duration::from_secs(28800))
    );
}

#[test]
fn a_second_requester_must_enter_the_pin_for_an_ssh_authentication() {
    let env = Env::start_with_ssh();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "OK");

    // Another process: another Requester. The agent still holds the key; the Gate holds the PIN.
    env.helper_says(&["secret 1234"]);
    let results = env.client_through(
        &[SocketKind::Ssh, SocketKind::Ssh],
        Via::Direct,
        Operation::Sign,
        &[&k1, &k1],
    );
    assert_eq!(results, ["OK", "OK"]);
    assert_eq!(env.dialogs("sereno-pinentry").len(), 1);
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    for text in [
        "kind: AccessPin",
        SSH_SOCKET_LINE,
        "Operation: authenticate (ssh)",
    ] {
        assert!(prompts[0].contains(text), "missing {text}: {prompts:?}");
    }
    assert!(!prompts[0].contains("kind: Passphrase"), "{prompts:?}");
}

#[test]
fn a_key_unlocked_on_the_openpgp_socket_still_needs_the_pin_on_the_ssh_socket() {
    let env = Env::start_with_ssh();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    env.helper_says(&["secret 1234"]);

    // One process, so one Requester, through four connections: the unlock on the OpenPGP socket
    // gives it a session there only. The ssh Socket asks for the PIN, then the session on it
    // holds, and the one on the OpenPGP socket was never lost.
    let results = env.client_through(
        &[
            SocketKind::OpenPgp,
            SocketKind::Ssh,
            SocketKind::Ssh,
            SocketKind::OpenPgp,
        ],
        Via::Direct,
        Operation::Sign,
        &[&k1, &k1, &k1, &k1],
    );
    assert_eq!(results, ["OK"; 4]);
    assert_eq!(env.dialogs("sereno-pinentry").len(), 1);
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    assert!(prompts[0].contains(SSH_SOCKET_LINE), "{prompts:?}");
    assert!(prompts[0].contains("authenticate (ssh)"), "{prompts:?}");
}

#[test]
fn the_other_way_round_a_session_on_the_ssh_socket_grants_nothing_on_the_openpgp_socket() {
    let env = Env::start_with_ssh();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    env.helper_says(&["secret 1234"]);

    let results = env.client_through(
        &[SocketKind::Ssh, SocketKind::OpenPgp, SocketKind::Ssh],
        Via::Direct,
        Operation::Sign,
        &[&k1, &k1, &k1],
    );
    assert_eq!(results, ["OK"; 3]);
    let dialogs = env.dialogs("sereno-pinentry");
    assert_eq!(dialogs.len(), 1, "{dialogs:?}");
    assert!(dialogs[0].contains(SSH_SOCKET_LINE), "{dialogs:?}");
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    assert!(
        prompts[0].contains("Socket: OpenPGP socket (a program on this machine)"),
        "{prompts:?}"
    );
    assert!(prompts[0].contains("Operation: sign"), "{prompts:?}");
}

#[test]
fn a_cached_key_cannot_be_used_through_the_ssh_socket_without_the_pin() {
    let env = Env::start_with_ssh();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    // Another program on the ssh Socket: the agent still holds the key, the Gate holds the PIN.
    // Nobody enters it: nothing is signed, and the agent was not asked to unlock anything.
    env.helper_says(&["cancel"]);
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "FAILURE");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 1);

    // A wrong PIN is no better.
    env.helper_says(&["secret 9999", "cancel"]);
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "FAILURE");
    assert_eq!(
        env.rejections("sereno-pin-prompt"),
        ["Wrong Access PIN. 2 attempts left."]
    );
}

#[test]
fn three_wrong_pins_on_the_ssh_socket_are_a_lockout_for_every_socket() {
    let env = Env::start_with_ssh();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    env.helper_says(&["secret 9999", "secret 8888", "secret 7777", "secret 1234"]);
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "FAILURE");
    // The cache is flushed for everybody: the OpenPGP socket needs the passphrase again.
    assert_eq!(env.access.cache_time_left(&grip(&k1)), None);
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 5678")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 2);
}

#[test]
fn a_lockout_on_the_openpgp_socket_stops_use_on_the_ssh_socket() {
    let env = Env::start_with_ssh();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    env.helper_says(&["secret 1234"]);
    // One program holds a session on both Sockets.
    let results = env.client_through(
        &[SocketKind::OpenPgp, SocketKind::Ssh],
        Via::Direct,
        Operation::Sign,
        &[&k1, &k1],
    );
    assert_eq!(results, ["OK", "OK"]);

    // Another program wastes three PINs on the OpenPGP socket.
    env.helper_says(&["secret 9999", "secret 8888", "secret 7777"]);
    assert_eq!(env.sign(Via::Direct, &k1), LOCKED_OUT);
    // Neither the old PIN nor an old session works on the ssh Socket: the passphrase comes
    // first, and the new PIN is the one that counts.
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 5678")]);
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "OK");
    let dialogs = env.dialogs("sereno-pinentry");
    assert_eq!(dialogs.len(), 2, "{dialogs:?}");
    assert!(dialogs[1].contains(SSH_SOCKET_LINE), "{dialogs:?}");
}

#[test]
fn a_lockout_flushes_a_passphrase_an_ssh_sign_cached_for_every_socket() {
    let env = Env::start_with_ssh();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "OK");
    // The ssh sign put the passphrase in the agent's cache.
    assert!(env.agent_has_cached(&k1));

    // Another program wastes three PINs: a Lockout, on the OpenPGP socket.
    env.helper_says(&["secret 9999", "secret 8888", "secret 7777"]);
    assert_eq!(env.sign(Via::Direct, &k1), LOCKED_OUT);
    assert!(!env.agent_has_cached(&k1), "the agent still holds the key");
    assert_eq!(env.access.cache_time_left(&grip(&k1)), None);

    // The next use needs the passphrase, through every Socket.
    env.pinentry_says(&[
        &format!("secrets {PASSPHRASE} 5678"),
        &format!("secrets {PASSPHRASE} 4321"),
    ]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    env.access.cache_time_left(&grip(&k1)).unwrap();
    // A Lockout on the ssh Socket flushes what the OpenPGP socket cached, too.
    env.helper_says(&["secret 9999", "secret 8888", "secret 7777"]);
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "FAILURE");
    assert!(!env.agent_has_cached(&k1));
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "OK");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 3);
}

#[test]
fn the_pin_and_the_agents_ssh_cache_end_together_with_the_cache_ttl() {
    let env = Env::start_configured(PASSPHRASE, |config| {
        config.ssh_socket = true;
        config.cache_ttl = Duration::from_secs(3);
    });
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "OK");
    assert_eq!(
        env.access.cache_time_left(&grip(&k1)),
        Some(Duration::from_secs(3))
    );

    // The agent ages the cache of an ssh sign by the same lifetime, not by its own ssh one.
    wait_for(|| !env.agent_has_cached(&k1));
    assert!(!env.agent_has_cached(&k1), "the agent kept the key");
    env.clock.advance(Duration::from_secs(3));
    assert_eq!(env.access.cache_time_left(&grip(&k1)), None);

    // The old PIN is gone: another program on the ssh Socket gets the passphrase dialog with a
    // new PIN, not a PIN prompt.
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 5678")]);
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "OK");
    let dialogs = env.dialogs("sereno-pinentry");
    assert_eq!(dialogs.len(), 2, "{dialogs:?}");
    assert!(dialogs[1].contains("kind: AccessPin"), "{dialogs:?}");
    assert!(env.dialogs("sereno-pin-prompt").is_empty());
}

#[test]
fn a_key_flagged_confirm_keeps_the_agents_own_confirmation_after_the_access_pin() {
    let env = Env::start_with_ssh();
    let k1 = env.keys[0].primary.clone();
    fs::write(env.home.join("sshcontrol"), format!("{k1} 0 confirm\n")).unwrap();
    // The agent asks to confirm the use before it asks for the passphrase.
    env.pinentry_says(&["confirm", &format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "OK");

    // Another program: the Gate asks for the PIN first, the agent's confirmation comes after it,
    // and a declined confirmation is the agent's refusal.
    env.helper_says(&["secret 1234"]);
    env.pinentry_says(&["decline"]);
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "FAILURE");
    let dialogs = env.all_dialogs();
    let modes: Vec<&str> = dialogs
        .iter()
        .map(|dialog| {
            if dialog.starts_with("sereno-pin-prompt") {
                "pin"
            } else if dialog.contains("mode: Confirm") {
                "confirm"
            } else {
                "passphrase"
            }
        })
        .collect();
    assert_eq!(
        modes,
        ["confirm", "passphrase", "pin", "confirm"],
        "{dialogs:?}"
    );
}

#[test]
fn a_blob_that_is_not_an_ssh_key_opens_no_dialog_and_unlocks_nothing() {
    let env = Env::start_with_ssh();
    let ssh = env.socket(SocketKind::Ssh).to_path_buf();
    // Both keys are ssh keys for a moment, to learn the blob of the second one; then it is an
    // OpenPGP key only. The agent would sign with it all the same.
    env.list_for_ssh(&[0, 1]);
    let blobs = ssh_blobs(&ssh);
    assert_eq!(blobs.len(), 2);
    env.list_for_ssh(&[0]);

    assert_eq!(ssh_sign(&ssh, &blobs[1]), "FAILURE");
    assert!(env.dialogs("sereno-pinentry").is_empty());
    assert!(env.dialogs("sereno-pin-prompt").is_empty());
    assert_eq!(
        env.access.cache_time_left(&grip(&env.keys[1].primary)),
        None
    );
}

#[test]
fn a_key_that_is_not_in_the_openpgp_keyring_shows_its_ssh_fingerprint_and_comment() {
    if !fingerprint_tools_start() {
        skipped(
            "a_key_that_is_not_in_the_openpgp_keyring_shows_its_ssh_fingerprint_and_comment",
            "openssl or base64 is not available",
        );
        return;
    }
    let env = Env::start_with_ssh();
    let k1 = env.keys[0].primary.clone();
    let ssh = env.socket(SocketKind::Ssh).to_path_buf();
    let (blob, comment) = ssh_identities(&ssh).remove(0);
    // The dialog reads the public keyring: without the key in it, only the agent knows it.
    fs::remove_file(env.home.join("pubring.kbx")).unwrap();

    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "OK");
    let dialogs = env.dialogs("sereno-pinentry");
    assert_eq!(dialogs.len(), 1, "{dialogs:?}");
    let fingerprint = format!("Fingerprint: {}", ssh_fingerprint(&blob));
    for text in [&fingerprint, &format!("ssh key comment: {comment}")] {
        assert!(dialogs[0].contains(text), "missing {text}: {dialogs:?}");
    }
    assert!(!dialogs[0].contains("Unavailable"), "{dialogs:?}");

    // The next request is a PIN prompt of the helper: it shows the same.
    env.helper_says(&["secret 1234"]);
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "OK");
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    assert!(prompts[0].contains(&fingerprint), "{prompts:?}");
}

#[test]
fn a_key_that_is_in_the_openpgp_keyring_shows_its_openpgp_user_id_and_fingerprint_on_ssh() {
    let env = Env::start_with_ssh();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign_on(SocketKind::Ssh, Via::Direct, &k1), "OK");
    let dialogs = env.dialogs("sereno-pinentry");
    assert!(
        dialogs[0].contains("User ID: Key One <one@example.org>"),
        "{dialogs:?}"
    );
    assert!(!dialogs[0].contains("Fingerprint: SHA256:"), "{dialogs:?}");
    assert!(!dialogs[0].contains("Unavailable"), "{dialogs:?}");
}

/// The `sshd` program, if the host has one.
fn find_sshd() -> Option<PathBuf> {
    ["/usr/sbin/sshd", "/usr/bin/sshd", "/usr/local/sbin/sshd"]
        .iter()
        .map(PathBuf::from)
        .find(|path| path.exists())
}

/// A real `sshd`, run without privileges on a port of the loopback interface, with a throwaway
/// host key. It lets in whoever proves one of the keys in `authorized_keys`, as the user running
/// the tests.
struct TestSshd {
    child: std::process::Child,
    port: u16,
}

impl TestSshd {
    fn start(sshd: &Path, dir: &Path, authorized_keys: &[u8]) -> Self {
        let host_key = dir.join("host_key");
        let out = clients::command("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&host_key)
            .bounded_output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let authorized = dir.join("authorized_keys");
        fs::write(&authorized, authorized_keys).unwrap();
        // A free port: bound and released at once, so a second test may race for it. The retry
        // below covers that.
        for _ in 0..5 {
            let port = std::net::TcpListener::bind(("127.0.0.1", 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let config = dir.join("sshd_config");
            fs::write(
                &config,
                format!(
                    "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nAuthorizedKeysFile {}\n\
                     PidFile {}\nUsePAM no\nPasswordAuthentication no\n\
                     KbdInteractiveAuthentication no\nPubkeyAuthentication yes\nStrictModes no\n\
                     LogLevel ERROR\n",
                    host_key.display(),
                    authorized.display(),
                    dir.join("sshd.pid").display(),
                ),
            )
            .unwrap();
            let mut child = clients::command(sshd)
                .args(["-D", "-e", "-f"])
                .arg(&config)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                    return Self { child, port };
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("the test sshd did not start");
    }
}

impl Drop for TestSshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn real_ssh_logs_in_through_the_gate_after_the_pin_with_ssh_in_the_chain_and_the_shell_as_requester()
 {
    let test = "real_ssh_logs_in_through_the_gate_after_the_pin_with_ssh_in_the_chain_and_the_shell_as_requester";
    let Some(sshd) = find_sshd() else {
        skipped(
            test,
            "sshd is not available; real ssh against a test server is NOT verified",
        );
        return;
    };
    let tools = ["ssh", "ssh-add", "ssh-keygen"].iter().all(|tool| {
        Command::new(tool)
            .arg("-V")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    });
    if !tools {
        skipped(test, "ssh, ssh-add or ssh-keygen is not available");
        return;
    }
    let env = Env::start_with_ssh();
    let k1 = env.keys[0].primary.clone();
    let gate = env.socket(SocketKind::Ssh).to_path_buf();

    // The public key the Gate lists is the one the server lets in.
    let listed = clients::command("ssh-add")
        .arg("-L")
        .env("SSH_AUTH_SOCK", &gate)
        .stdin(Stdio::null())
        .bounded_output()
        .unwrap();
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let sshd = TestSshd::start(&sshd, env.dir.path(), &listed.stdout);

    // `ssh` from a shell: the shell is the program that ran it, so the Requester. The shell runs
    // ssh twice; the `true` keeps it from replacing itself with the last command.
    let login = |shell_script: &str| {
        clients::command("sh")
            .args(["-c", shell_script, "sh"])
            .env("SSH_AUTH_SOCK", &gate)
            .env("SSH_PORT", sshd.port.to_string())
            .env_remove("SSH_ASKPASS")
            .stdin(Stdio::null())
            .bounded_output()
            .unwrap()
    };
    let ssh = "ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no \
               -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -p \"$SSH_PORT\" 127.0.0.1";

    // The first login unlocks the key: one dialog for the Passphrase and the Access PIN. The
    // second one, from the same shell, needs no question.
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    let out = login(&format!("{ssh} echo first; {ssh} echo second; true"));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "first\nsecond\n",
        "{}",
        stderr_of(&out)
    );
    let dialogs = env.dialogs("sereno-pinentry");
    assert_eq!(dialogs.len(), 1, "{dialogs:?}");
    assert!(env.dialogs("sereno-pin-prompt").is_empty());

    // Another shell is another Requester: it enters the Access PIN, and then logs in.
    env.helper_says(&["secret 1234"]);
    let out = login(&format!("{ssh} echo third; true"));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "third\n",
        "{}",
        stderr_of(&out)
    );
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 1);

    // `sh` may be a link to another shell, which names itself.
    let shell = fs::canonicalize("/bin/sh").unwrap();
    let shell = shell.file_name().unwrap().to_string_lossy().into_owned();
    for dialog in [&dialogs[0], &prompts[0]] {
        // The chain starts with ssh, which the Gate skipped to find the shell.
        assert!(
            dialog.contains(&format!("ssh \u{2190} {shell} \u{2190} ")),
            "{dialog}"
        );
        assert!(dialog.contains("Operation: authenticate (ssh)"), "{dialog}");
        assert!(dialog.contains(SSH_SOCKET_LINE), "{dialog}");
    }
    assert!(env.access.cache_time_left(&grip(&k1)).is_some());
}

// The browser Socket: the same Access PIN rules, with the Socket named as a web browser.

const BROWSER_SOCKET_LINE: &str = "Socket: browser socket (a web browser)";

#[test]
fn a_session_on_the_browser_socket_grants_nothing_on_the_extra_or_the_openpgp_socket() {
    let env = Env::start_with_extra_and_browser();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    env.helper_says(&["secret 1234", "secret 1234"]);

    // One process, so one Requester. The unlock on the browser Socket gives it a session there
    // only: each of the other two asks for the PIN, and the browser session holds throughout.
    let results = env.client_through(
        &[
            SocketKind::Browser,
            SocketKind::Extra,
            SocketKind::OpenPgp,
            SocketKind::Browser,
        ],
        Via::Direct,
        Operation::Sign,
        &[&k1, &k1, &k1, &k1],
    );
    assert_eq!(results, ["OK"; 4]);
    let dialogs = env.dialogs("sereno-pinentry");
    assert_eq!(dialogs.len(), 1, "{dialogs:?}");
    assert!(dialogs[0].contains(BROWSER_SOCKET_LINE), "{dialogs:?}");
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 2, "{prompts:?}");
    assert!(prompts[0].contains(EXTRA_SOCKET_LINE), "{prompts:?}");
    assert!(
        prompts[1].contains("Socket: OpenPGP socket (a program on this machine)"),
        "{prompts:?}"
    );
}

#[test]
fn a_session_on_the_extra_or_openpgp_socket_grants_nothing_on_the_browser_socket() {
    let env = Env::start_with_extra_and_browser();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    env.helper_says(&["secret 1234", "secret 1234"]);

    let results = env.client_through(
        &[
            SocketKind::OpenPgp,
            SocketKind::Extra,
            SocketKind::Browser,
            SocketKind::Browser,
        ],
        Via::Direct,
        Operation::Sign,
        &[&k1, &k1, &k1, &k1],
    );
    assert_eq!(results, ["OK"; 4]);
    assert_eq!(env.dialogs("sereno-pinentry").len(), 1);
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 2, "{prompts:?}");
    assert!(prompts[0].contains(EXTRA_SOCKET_LINE), "{prompts:?}");
    assert!(prompts[1].contains(BROWSER_SOCKET_LINE), "{prompts:?}");
}

#[test]
fn a_cached_key_cannot_be_used_through_the_browser_socket_without_the_pin() {
    let env = Env::start_with_browser();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    // Another program on the browser Socket: the agent still holds the key, the Gate holds the
    // PIN. Nobody enters it: nothing is signed, and the agent was not asked to unlock anything.
    env.helper_says(&["cancel"]);
    let reply = env.sign_on(SocketKind::Browser, Via::Direct, &k1);
    assert!(reply.starts_with(CANCELLED), "{reply}");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 1);
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    assert!(prompts[0].contains(BROWSER_SOCKET_LINE), "{prompts:?}");
}

#[test]
fn three_wrong_pins_on_the_browser_socket_are_a_lockout_for_every_socket() {
    let env = Env::start_with_browser();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");

    env.helper_says(&["secret 9999", "secret 8888", "secret 7777", "secret 1234"]);
    assert_eq!(
        env.sign_on(SocketKind::Browser, Via::Direct, &k1),
        LOCKED_OUT
    );
    // The cache is flushed for everybody: the OpenPGP socket needs the passphrase again.
    assert_eq!(env.access.cache_time_left(&grip(&k1)), None);
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 5678")]);
    assert_eq!(env.sign(Via::Direct, &k1), "OK");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 2);
}

#[test]
fn a_lockout_on_the_openpgp_socket_stops_use_on_the_browser_socket() {
    let env = Env::start_with_browser();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    env.helper_says(&["secret 1234"]);
    // One program holds a session on both Sockets.
    let results = env.client_through(
        &[SocketKind::OpenPgp, SocketKind::Browser],
        Via::Direct,
        Operation::Sign,
        &[&k1, &k1],
    );
    assert_eq!(results, ["OK", "OK"]);

    // Another program wastes three PINs on the OpenPGP socket.
    env.helper_says(&["secret 9999", "secret 8888", "secret 7777"]);
    assert_eq!(env.sign(Via::Direct, &k1), LOCKED_OUT);
    // Neither the old PIN nor an old session works on the browser Socket: the passphrase comes
    // first, and the new PIN is the one that counts.
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 5678")]);
    assert_eq!(env.sign_on(SocketKind::Browser, Via::Direct, &k1), "OK");
    let dialogs = env.dialogs("sereno-pinentry");
    assert_eq!(dialogs.len(), 2, "{dialogs:?}");
    assert!(dialogs[1].contains(BROWSER_SOCKET_LINE), "{dialogs:?}");
}

#[test]
fn the_dialog_names_the_browser_socket_and_the_agents_browser_note_is_absent() {
    let env = Env::start_with_browser();
    let k1 = env.keys[0].primary.clone();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign_on(SocketKind::Browser, Via::Direct, &k1), "OK");
    let dialogs = env.dialogs("sereno-pinentry");
    assert_eq!(dialogs.len(), 1, "{dialogs:?}");
    assert!(dialogs[0].contains(BROWSER_SOCKET_LINE), "{dialogs:?}");
    assert!(
        !dialogs[0].contains("Request from a remote site"),
        "{dialogs:?}"
    );
}

// End to end with real clients and one scenario per Socket.

/// Whether `tool` starts at all: the exit status does not matter (`ssh-add` has no `-V`).
fn tool_starts(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

/// The `sshd` and every program of a real-client test, or `None` after a visible skip.
fn real_clients(test: &str, tools: &[&str]) -> Option<PathBuf> {
    let Some(sshd) = find_sshd() else {
        skipped(
            test,
            "sshd is not available; real ssh against a test server is NOT verified",
        );
        return None;
    };
    if let Some(missing) = tools.iter().find(|tool| !tool_starts(tool)) {
        skipped(test, &format!("{missing} is not available"));
        return None;
    }
    Some(sshd)
}

/// The name `sh` gives itself, which the dialog shows for a shell: `sh` may be a link.
fn shell_name() -> String {
    let shell = fs::canonicalize("/bin/sh").unwrap();
    shell.file_name().unwrap().to_string_lossy().into_owned()
}

/// The options that make a real `ssh` talk to the test `sshd` without a user's configuration.
const SSH_OPTIONS: &str = "-F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no \
                           -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR";

/// A shell that runs `script` with `env` added. The shell is the Requester of what it starts, as
/// an interactive shell or a build script would be; the closing `true` keeps it from replacing
/// itself with the last command.
fn shell(script: &str, env: &[(&str, &Path)], current_dir: &Path) -> std::process::Output {
    let mut command = clients::command("sh");
    command
        .args(["-c", &format!("{script}; true"), "sh"])
        .current_dir(current_dir)
        .env("SSH_OPTIONS", SSH_OPTIONS)
        .env_remove("SSH_ASKPASS")
        .stdin(Stdio::null())
        .stderr(Stdio::piped());
    for (name, value) in env {
        command.env(name, value);
    }
    command.bounded_output().unwrap()
}

fn stderr_of(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn real_ssh_add_ssh_git_push_and_git_commit_ask_for_the_pin_per_socket_as_the_program_that_ran_them()
 {
    let test = "real_ssh_add_ssh_git_push_and_git_commit_ask_for_the_pin_per_socket_as_the_program_that_ran_them";
    let Some(sshd) = real_clients(
        test,
        &[
            "ssh",
            "ssh-add",
            "ssh-keygen",
            "git",
            "gpg",
            "openssl",
            "base64",
        ],
    ) else {
        return;
    };
    let env = Env::start_with_ssh();
    let gate = env.socket(SocketKind::Ssh).to_path_buf();
    let dir = env.dir.path();
    let k1 = env.keys[0].primary.clone();
    let shell_name = shell_name();

    // `ssh-add -l` lists the key the agent lists as an ssh key. It is a listing, not a use of the
    // key: no dialog opens, whoever asks.
    let listing = clients::command("ssh-add")
        .arg("-l")
        .env("SSH_AUTH_SOCK", &gate)
        .stdin(Stdio::null())
        .bounded_output()
        .unwrap();
    assert!(listing.status.success(), "{}", stderr_of(&listing));
    let blob = ssh_blobs(&gate).remove(0);
    assert!(
        String::from_utf8_lossy(&listing.stdout).contains(&ssh_fingerprint(&blob)),
        "{}",
        String::from_utf8_lossy(&listing.stdout)
    );
    assert!(env.all_dialogs().is_empty(), "{:?}", env.all_dialogs());

    // The server lets in the public key the Gate lists. `git` finds `ssh` through `GIT_SSH`, a
    // program that becomes the real `ssh`, so `ssh` is a child of `git` as when it is configured.
    let public = clients::command("ssh-add")
        .arg("-L")
        .env("SSH_AUTH_SOCK", &gate)
        .stdin(Stdio::null())
        .bounded_output()
        .unwrap();
    let sshd = TestSshd::start(&sshd, dir, &public.stdout);
    let wrapper = dir.join("ssh");
    write_executable(&wrapper, "#!/bin/sh\nexec ssh $SSH_OPTIONS \"$@\"\n", 0o700);
    // `git` signs through `gpg`, which `no-autostart` keeps from starting an agent of its own.
    fs::write(env.home.join("gpg.conf"), "no-autostart\n").unwrap();
    let gitconfig = dir.join("gitconfig");
    fs::write(
        &gitconfig,
        "[user]\n\tname = Sereno Test\n\temail = one@example.org\n\tsigningkey = one@example.org\n",
    )
    .unwrap();
    let remote = dir.join("remote.git");
    let repo = dir.join("repo");
    let git = |args: &[&str], current_dir: &Path| {
        let out = clients::command("git")
            .args(args)
            .current_dir(current_dir)
            .env("GIT_CONFIG_GLOBAL", &gitconfig)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GNUPGHOME", &env.home)
            .stdin(Stdio::null())
            .bounded_output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", stderr_of(&out));
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    git(&["init", "-q", "--bare", remote.to_str().unwrap()], dir);
    git(&["init", "-q", "-b", "main", repo.to_str().unwrap()], dir);
    let port = sshd.port.to_string();
    let url = format!("ssh://127.0.0.1:{port}{}", remote.display());
    let vars: Vec<(&str, &Path)> = vec![
        ("SSH_AUTH_SOCK", &gate),
        ("GNUPGHOME", &env.home),
        ("GIT_CONFIG_GLOBAL", &gitconfig),
        ("GIT_CONFIG_NOSYSTEM", Path::new("1")),
        ("GIT_TERMINAL_PROMPT", Path::new("0")),
        ("GIT_SSH", &wrapper),
        ("HOME", dir),
    ];

    // One shell, three programs: `git commit -S` uses the OpenPGP socket and takes the Passphrase
    // and the Access PIN in one dialog. `git push` then logs in over ssh, which is another Socket:
    // the same shell is asked for the Access PIN alone. The next `ssh` of that shell is not asked.
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    env.helper_says(&["secret 1234"]);
    let script = format!(
        "set -e; git commit -q --allow-empty -S -m signed; \
         git push -q {url} HEAD:refs/heads/main; \
         ssh $SSH_OPTIONS -p {port} 127.0.0.1 echo logged-in"
    );
    let out = shell(&script, &vars, &repo);
    assert!(out.status.success(), "{}", stderr_of(&out));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "logged-in\n");
    assert_eq!(
        git(&["rev-parse", "main"], &remote),
        git(&["rev-parse", "HEAD"], &repo),
        "the push arrived"
    );
    assert!(
        matches!(
            git(&["log", "-1", "--format=%G?"], &repo).as_str(),
            "G" | "U"
        ),
        "the commit is signed"
    );
    let unlocks = env.dialogs("sereno-pinentry");
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(unlocks.len(), 1, "{unlocks:?}");
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    // `git commit -S` runs `gpg`, a GnuPG client; `git push` runs `ssh`. The dialog keeps both
    // in the chain, and the shell that ran `git` is the Requester behind them.
    assert!(
        unlocks[0].contains(&format!("git \u{2190} {shell_name} \u{2190} ")),
        "{unlocks:?}"
    );
    assert!(unlocks[0].contains("Operation: sign"), "{unlocks:?}");
    assert!(
        prompts[0].contains(&format!("ssh \u{2190} git \u{2190} {shell_name} \u{2190} ")),
        "{prompts:?}"
    );
    for text in [
        "kind: AccessPin",
        SSH_SOCKET_LINE,
        "Operation: authenticate (ssh)",
    ] {
        assert!(prompts[0].contains(text), "missing {text}: {prompts:?}");
    }
    assert!(!prompts[0].contains("kind: Passphrase"), "{prompts:?}");

    // Another shell has no Access Session on either Socket: its `git commit -S` and its `ssh`
    // each ask for the Access PIN, and `ssh-add -l` asks nothing.
    env.helper_says(&["secret 1234", "secret 1234"]);
    let script = format!(
        "set -e; git commit -q --allow-empty -S -m again; \
         ssh-add -l; \
         ssh $SSH_OPTIONS -p {port} 127.0.0.1 echo again"
    );
    let out = shell(&script, &vars, &repo);
    assert!(out.status.success(), "{}", stderr_of(&out));
    assert!(String::from_utf8_lossy(&out.stdout).ends_with("again\n"));
    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 3, "{prompts:?}");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 1);
    assert!(prompts[1].contains("Operation: sign"), "{prompts:?}");
    assert!(
        prompts[1].contains("Socket: OpenPGP socket (a program on this machine)"),
        "{prompts:?}"
    );
    assert!(
        prompts[2].contains(&format!("ssh \u{2190} {shell_name} \u{2190} ")),
        "{prompts:?}"
    );
    assert!(prompts[2].contains(SSH_SOCKET_LINE), "{prompts:?}");
    assert!(env.access.cache_time_left(&grip(&k1)).is_some());
}

#[test]
fn a_remote_gpg_over_a_forwarded_extra_socket_signs_after_the_pin_is_proven() {
    let test = "a_remote_gpg_over_a_forwarded_extra_socket_signs_after_the_pin_is_proven";
    let Some(sshd) = real_clients(test, &["ssh", "ssh-keygen", "gpg"]) else {
        return;
    };
    let env = Env::start_with_extra();
    let extra = env.socket(SocketKind::Extra).to_path_buf();
    let dir = env.dir.path();
    let k1 = env.keys[0].primary.clone();

    // A login key of its own: the forward is what is tested, not ssh authentication.
    let login_key = dir.join("login_key");
    let out = clients::command("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&login_key)
        .bounded_output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr_of(&out));
    let sshd = TestSshd::start(&sshd, dir, &fs::read(dir.join("login_key.pub")).unwrap());

    // The remote host's `GnuPG` home: the public key, and as its agent socket (where `gpgconf`
    // says) the socket that `ssh -R` binds on the server. The secret key never leaves the local
    // machine.
    let remote = dir.join("remote");
    fs::DirBuilder::new().mode(0o700).create(&remote).unwrap();
    let _remote_sockets = clients::SocketDirGuard::new(&remote);
    let remote_socket = clients::gpgconf_dir(&remote, "agent-socket");
    let public = clients::command("gpg")
        .arg("--homedir")
        .arg(&env.home)
        .args(["--batch", "--no-autostart", "--export", "one@example.org"])
        .bounded_output()
        .unwrap();
    assert!(public.status.success() && !public.stdout.is_empty());
    let mut import = clients::command("gpg")
        .arg("--homedir")
        .arg(&remote)
        .args(["--batch", "--no-autostart", "--import"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    import
        .stdin
        .take()
        .unwrap()
        .write_all(&public.stdout)
        .unwrap();
    assert!(import.wait().unwrap().success());
    let message = dir.join("message");
    fs::write(&message, "signed on a remote host\n").unwrap();
    let signed = dir.join("remote.gpg");

    // The key is unlocked on this machine, by a program with an Access Session on the OpenPGP
    // socket. A remote request is another Requester on another Socket: it needs the PIN.
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Gpg, &k1), "OK");
    assert!(env.dialogs("sereno-pin-prompt").is_empty());

    // `ssh -R` carries the extra socket to the server, where `gpg` runs as `RemoteForward`
    // users run it. The shell that runs `ssh` is the Requester. A wrong PIN comes first.
    env.helper_says(&["secret 0000", "secret 1234"]);
    let port = sshd.port.to_string();
    let script = format!(
        "ssh $SSH_OPTIONS -i {key} -o IdentitiesOnly=yes -o IdentityAgent=none \
         -o ExitOnForwardFailure=yes -R {remote_socket}:{extra} -p {port} 127.0.0.1 \
         env GNUPGHOME={remote} GPG_TTY=/dev/null TERM=xterm LANG=en_US.UTF-8 \
         gpg --batch --yes --no-autostart --trust-model always --local-user one@example.org \
         --sign --output {signed} {message}",
        key = login_key.display(),
        remote = remote.display(),
        remote_socket = remote_socket.display(),
        extra = extra.display(),
        signed = signed.display(),
        message = message.display(),
    );
    let out = shell(&script, &[("HOME", dir)], dir);
    assert!(out.status.success(), "remote gpg: {}", stderr_of(&out));

    // The signature is the local key's, and this machine verifies it.
    let verify = clients::command("gpg")
        .arg("--homedir")
        .arg(&env.home)
        .args([
            "--batch",
            "--no-autostart",
            "--trust-model",
            "always",
            "--verify",
        ])
        .arg(&signed)
        .bounded_output()
        .unwrap();
    assert!(verify.status.success(), "{}", stderr_of(&verify));
    assert!(stderr_of(&verify).contains("Good signature"));

    let prompts = env.dialogs("sereno-pin-prompt");
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 1);
    for text in [
        "kind: AccessPin",
        EXTRA_SOCKET_LINE,
        "Operation: sign",
        // `ssh` relays for the remote site; the shell that ran it is the Requester.
        &format!("ssh \u{2190} {} \u{2190} ", shell_name()),
    ] {
        assert!(prompts[0].contains(text), "missing {text}: {prompts:?}");
    }
    assert_eq!(env.rejections("sereno-pin-prompt").len(), 1);

    // The journal tells the same story: the refusal came first, the signature after it.
    let entries = env.journald.entries();
    let on_extra: Vec<_> = entries
        .iter()
        .filter(|entry| entry["SERENO_SOCKET"] == "extra")
        .collect();
    let denied = on_extra
        .iter()
        .position(|entry| entry["SERENO_EVENT"] == "denied")
        .expect("the wrong PIN is journaled");
    let allowed = on_extra
        .iter()
        .position(|entry| entry["SERENO_EVENT"] == "allowed")
        .expect("the signature is journaled");
    assert!(denied < allowed, "{on_extra:?}");
    assert_eq!(on_extra[denied]["SERENO_REASON"], "Wrong Access PIN");
    assert_eq!(on_extra[allowed]["SERENO_OPERATION"], "sign");
    assert_eq!(on_extra[allowed]["SERENO_KEYGRIP"], k1);
    // The options a remote `gpg` sends to steer a dialog were refused on the way.
    assert!(
        on_extra
            .iter()
            .any(|entry| entry["SERENO_EVENT"] == "blocked"
                && entry
                    .get("SERENO_OPTION")
                    .is_some_and(|name| name == "ttyname")),
        "{on_extra:?}"
    );
}

/// What a request for a signature gets on `socket` when the Gate answers with a Lockout.
fn lockout_answer(socket: SocketKind) -> &'static str {
    if socket == SocketKind::Ssh {
        "FAILURE"
    } else {
        LOCKED_OUT
    }
}

/// The Lockout, the expiry of an Access Session and the audit trail on one Socket, as they are on
/// the OpenPGP socket.
fn lockout_expiry_and_audit_on(socket: SocketKind) {
    let env = Env::start_with_every_socket();
    let k1 = env.keys[0].primary.clone();
    let name = socket.as_str();
    let operation = if socket == SocketKind::Ssh {
        "authenticate"
    } else {
        "sign"
    };

    // First use: the Passphrase and the Access PIN in one dialog. The Requester, this test through
    // a `gpg` copy, then has an Access Session on this Socket and is not asked again.
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign_on(socket, Via::Gpg, &k1), "OK");
    assert_eq!(env.sign_on(socket, Via::Gpg, &k1), "OK");
    assert!(env.dialogs("sereno-pin-prompt").is_empty());

    // Expiry: the session ends after five idle minutes, and the same Requester gives the Access
    // PIN again.
    env.clock.advance(Duration::from_secs(6 * 60));
    env.helper_says(&["secret 1234"]);
    assert_eq!(env.sign_on(socket, Via::Gpg, &k1), "OK");
    assert_eq!(env.dialogs("sereno-pin-prompt").len(), 1);

    // Lockout: another program guesses three times. The request fails, the cache is flushed and
    // the PIN is discarded.
    env.helper_says(&["secret 0000"; 3]);
    assert_eq!(
        env.sign_on(socket, Via::Direct, &k1),
        lockout_answer(socket)
    );
    assert!(!env.agent_has_cached(&k1), "the agent still holds the key");
    assert_eq!(env.access.cache_time_left(&grip(&k1)), None);

    // The Requester that had a session needs the Passphrase again, and sets a new PIN.
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 5678")]);
    assert_eq!(env.sign_on(socket, Via::Gpg, &k1), "OK");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 2);

    // Audit: every decision names this Socket and no other.
    let entries = env.journald.entries();
    assert!(
        entries.iter().all(|entry| entry["SERENO_SOCKET"] == name),
        "{entries:?}"
    );
    let of_kind = |kind: &str| -> Vec<_> {
        entries
            .iter()
            .filter(|entry| entry["SERENO_EVENT"] == kind)
            .collect()
    };
    let allowed = of_kind("allowed");
    assert_eq!(allowed.len(), 4, "{entries:?}");
    for entry in &allowed {
        assert_eq!(entry["SERENO_OPERATION"], operation);
        assert_eq!(entry["SERENO_KEYGRIP"], k1);
    }
    let denied = of_kind("denied");
    let reasons: Vec<_> = denied
        .iter()
        .map(|entry| entry["SERENO_REASON"].as_str())
        .collect();
    // Two wrong PINs, and the third one is the Lockout.
    assert_eq!(reasons.len(), 3, "{reasons:?}");
    assert_eq!(reasons[..2], ["Wrong Access PIN"; 2]);
    assert!(reasons[2].starts_with("Lockout"), "{reasons:?}");
    let lockouts = of_kind("lockout");
    assert_eq!(lockouts.len(), 1, "{entries:?}");
    assert_eq!(lockouts[0]["SERENO_KEYGRIP"], k1);
    assert_eq!(lockouts[0]["PRIORITY"], "4");

    // No secret is in the journal. A PIN is four digits, and a keygrip or a process id may hold
    // four digits by chance: look for the PINs outside them.
    let mut text = format!("{entries:?}");
    assert!(!text.contains(PASSPHRASE), "{text}");
    text = text.replace(&k1, "");
    for entry in &entries {
        if let Some(requester) = entry.get("SERENO_REQUESTER") {
            text = text.replace(requester.as_str(), "");
        }
    }
    for pin in ["1234", "0000", "5678"] {
        assert!(!text.contains(pin), "{pin} in {text}");
    }
}

#[test]
fn the_openpgp_socket_locks_out_expires_sessions_and_journals() {
    lockout_expiry_and_audit_on(SocketKind::OpenPgp);
}

#[test]
fn the_extra_socket_locks_out_expires_sessions_and_journals() {
    lockout_expiry_and_audit_on(SocketKind::Extra);
}

#[test]
fn the_browser_socket_locks_out_expires_sessions_and_journals() {
    lockout_expiry_and_audit_on(SocketKind::Browser);
}

#[test]
fn the_ssh_socket_locks_out_expires_sessions_and_journals() {
    lockout_expiry_and_audit_on(SocketKind::Ssh);
}
