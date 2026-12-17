//! Seam 1, the audit journal: every decision of the real Gate, with a real `gpg-agent` behind it,
//! the real `sereno-pinentry` and `sereno-pin-prompt` programs and scripted dialogs, ends up in a journal
//! socket that this test owns where `journald` would be. The tests read the entries the way an
//! administrator would and look for secrets in them.
//!
//! Every Requester is a real process (see `lockout.rs`), and the agent runs without namespaces
//! (the Gate's test launcher).
#![allow(
    dead_code,
    clippy::too_many_lines,
    clippy::assert_is_empty,
    clippy::doc_markdown,
    clippy::duration_suboptimal_units,
    clippy::ignored_unit_patterns,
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
use std::sync::{Arc, Mutex, OnceLock, Weak, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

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
    HelperPrompter, Journal, ManualClock, Notification, Notifier, UnisolatedLauncher,
};

const PINENTRY: &str = env!("CARGO_BIN_EXE_sereno-pinentry");
const PIN_PROMPT: &str = env!("CARGO_BIN_EXE_sereno-pin-prompt");
const PASSPHRASE: &str = "correct-horse-battery-staple";
const LOCKOUT: &str =
    "ERR 67108951 Lockout after three wrong Access PINs: the passphrase is needed again";
const CANCELLED: &str = "ERR 83886179";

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

    /// Every entry received so far, oldest first. A sent datagram is queued when `send` returns,
    /// so an entry written before a call returned is here.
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

    fn of_kind(&self, kind: &str) -> Vec<Entry> {
        self.entries()
            .into_iter()
            .filter(|entry| entry["SERENO_EVENT"] == kind)
            .collect()
    }
}

/// Remembers every notification instead of showing it, and whether the journal already held the
/// Lockout when the notification was sent.
struct Recorder {
    notices: Mutex<Vec<Notification>>,
    journald: Arc<FakeJournald>,
    journaled_first: Mutex<Vec<bool>>,
}

impl Notifier for Recorder {
    fn notify(&self, notification: &Notification) {
        let journaled = !self.journald.of_kind("lockout").is_empty();
        self.journaled_first.lock().unwrap().push(journaled);
        self.notices.lock().unwrap().push(notification.clone());
    }
}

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
    /// A copy named `gpg`: a GnuPG client, so the test process is the Requester.
    Gpg,
    /// A `gpg` copy started by a shell: the shell is the Requester.
    GpgUnderShell,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Sign,
    Decrypt,
}

struct Env {
    dir: TempDir,
    _xvfb: Xvfb,
    gate_socket: PathBuf,
    control_socket: PathBuf,
    pinentry_script: PathBuf,
    helper_script: PathBuf,
    log: PathBuf,
    keys: Vec<Key>,
    access: Weak<AccessControl>,
    notices: Arc<Recorder>,
    journald: Arc<FakeJournald>,
    clock: Arc<ManualClock>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<(), Error>>>,
}

fn gpg_home(home: &Path, passphrase: &str, args: &[&str]) -> std::process::Output {
    clients::command("gpg")
        .arg("--homedir")
        .arg(home)
        .args(["--batch", "--pinentry-mode", "loopback"])
        .args(["--passphrase-fd", "0"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(passphrase.as_bytes())?;
            child.wait_output_bounded()
        })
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

impl Env {
    fn start() -> Self {
        Self::start_with(PASSPHRASE)
    }

    fn start_with(passphrase: &str) -> Self {
        let dir = TempDir::new();
        let home = dir.path().join("home");
        let runtime = dir.path().join("run");
        for path in [&home, &runtime] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        // Two keys with the same passphrase: the agent unlocks the second with the passphrase of
        // the first, without a pinentry.
        for name in ["Key One <one@example.org>", "Key Two <two@example.org>"] {
            let out = gpg_home(
                &home,
                passphrase,
                &["--quick-generate-key", name, "default", "default", "never"],
            );
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let keys = keys_of(&home);
        // The agent gpg started for key generation must not own the socket path.
        let out = clients::command("gpgconf")
            .env("GNUPGHOME", &home)
            .args(["--kill", "gpg-agent"])
            .bounded_output()
            .unwrap();
        assert!(out.status.success());
        let socket = clients::gpgconf_dir(&home, "agent-socket");
        wait_for(|| !socket.exists());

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
                "#!/bin/sh\nexport SERENO_PINENTRY_TEST_SCRIPT='{}'\nexport SERENO_PINENTRY_TEST_LOG='{}'\nexec '{PINENTRY}' \"$@\"\n",
                pinentry_script.display(),
                log.display(),
            ),
            0o700,
        );

        let xvfb = Xvfb::start();
        let display = DisplayEnv::x11(xvfb.display(), None);
        let config = GateConfig {
            gnupg_home: Some(home.clone()),
            runtime_dir: Some(runtime),
            pinentry_program: Some(wrapper),
            display: display.clone(),
            ..GateConfig::default()
        };
        let clock = Arc::new(ManualClock::default());
        let prompter = HelperPrompter::new(PIN_PROMPT, display.clone())
            .with_env("SERENO_PIN_PROMPT_TEST_SCRIPT", &helper_script)
            .with_env("SERENO_PINENTRY_TEST_LOG", &log);
        let journald = Arc::new(FakeJournald::bind(dir.path()));
        let audit: Arc<dyn Audit> = Arc::new(Journal::at(&journald.path).unwrap());
        let notices = Arc::new(Recorder {
            notices: Mutex::new(Vec::new()),
            journald: Arc::clone(&journald),
            journaled_first: Mutex::new(Vec::new()),
        });
        let access = Arc::new(
            AccessControl::new(
                AccessConfig::new(config.cache_ttl),
                Arc::new(prompter),
                Arc::clone(&clock) as Arc<dyn sereno_gate::Clock>,
            )
            .with_verification_phrase(Some(Arc::new(
                sereno_secmem::SecretBuf::from_slice(PHRASE.as_bytes()).unwrap(),
            )))
            .with_notifier(Arc::clone(&notices) as Arc<dyn Notifier>)
            .with_audit(Arc::clone(&audit)),
        );
        // Only the Gate holds the decision from here on: when the Gate is gone, so is it.
        let weak_access = Arc::downgrade(&access);
        let policy = Arc::new(
            CommandPolicy::new(display)
                .with_gate_decision(access)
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
                    gate.runtime_dir().join("control"),
                )))
                .unwrap();
                gate.serve(&stop)
            }
        });
        let (gate_socket, control_socket) = rx.recv().unwrap().expect("the Gate starts");
        Self {
            dir,
            _xvfb: xvfb,
            gate_socket,
            control_socket,
            pinentry_script,
            helper_script,
            log,
            keys,
            access: weak_access,
            notices,
            journald,
            clock,
            stop,
            thread: Some(thread),
        }
    }

    /// Adds answers for the passphrase dialog (one per question, across pinentry processes).
    fn pinentry_says(&self, lines: &[&str]) {
        append(&self.pinentry_script, lines);
    }

    /// Adds answers for the PIN prompt helper.
    fn helper_says(&self, lines: &[&str]) {
        append(&self.helper_script, lines);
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

    fn gpg_copy(&self) -> PathBuf {
        gpg_copy()
    }

    /// Runs a client process and returns what each of its rounds got back.
    fn client(&self, via: Via, operation: Operation, grips: &[&str]) -> Vec<String> {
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
        };
        let out = command
            .env("SERENO_TEST_SOCKET", &self.gate_socket)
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
}

impl Env {
    /// Stops the Gate and waits until it is gone.
    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    fn notifications(&self) -> Vec<Notification> {
        self.notices.notices.lock().unwrap().clone()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        self.stop();
        clients::discard_socket_dir(&self.dir.path().join("home"));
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

/// The client side. Not a test: it does nothing unless the tests above started it.
#[test]
fn client_process() {
    let Some(socket) = std::env::var_os("SERENO_TEST_SOCKET") else {
        return;
    };
    let grips = std::env::var("SERENO_TEST_GRIPS").unwrap();
    let decrypt = std::env::var("SERENO_TEST_OPERATION").unwrap() == "decrypt";
    // A leading newline: libtest prints its own text in front of the first line.
    println!();
    for grip in grips.split(',') {
        let stream = UnixStream::connect(&socket).unwrap();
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
            steps.push("SETKEYDESC test".to_owned());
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

/// A secret nobody may find in the journal: the passphrase, the Access PIN and the wrong PINs.
const WRONG_PIN: &str = "9876";
/// The Verification Phrase the Gate holds. Secret too.
const PHRASE: &str = "tangerine-owl-phrase";
const PIN: &str = "1234";
/// Text a hostile Requester puts into commands that the Gate blocks.
const PLANTED: &[&str] = &[
    "hunter2-in-putenv",
    "666f6f2d73656372657431",
    "secret-in-a-prompt",
    "secret-in-an-error",
];

impl Env {
    /// Sends `lines` as one Requester session and returns the last line each command got back.
    fn raw(&self, lines: &[String]) -> Vec<String> {
        let stream = UnixStream::connect(&self.gate_socket).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut greeting = String::new();
        reader.read_line(&mut greeting).unwrap();
        lines
            .iter()
            .map(|line| {
                writeln!(writer, "{line}").unwrap();
                loop {
                    let mut reply = String::new();
                    assert!(
                        reader.read_line(&mut reply).unwrap() > 0,
                        "closed after {line}"
                    );
                    let reply = reply.trim_end().to_owned();
                    if reply == "OK" || reply.starts_with("OK ") || reply.starts_with("ERR ") {
                        return reply;
                    }
                }
            })
            .collect()
    }

    /// The journal entries that say what became of each key use, in order: `(event, reason)`.
    fn trail(&self) -> Vec<(String, String)> {
        self.journald
            .entries()
            .into_iter()
            .map(|entry| {
                (
                    entry["SERENO_EVENT"].clone(),
                    entry.get("SERENO_REASON").cloned().unwrap_or_default(),
                )
            })
            .collect()
    }
}

fn blocked_commands(env: &Env, key: &str) -> Vec<String> {
    env.raw(&[
        format!(
            "GET_PASSPHRASE cache-id {} {} prompt",
            PLANTED[3], PLANTED[2]
        ),
        format!("PRESET_PASSPHRASE {key} -1 {}", PLANTED[1]),
        format!("OPTION putenv=LEAK={}", PLANTED[0]),
        "OPTION display=:99".to_owned(),
        "NO_SUCH_COMMAND".to_owned(),
        "NOP".to_owned(),
    ])
}

#[test]
fn every_decision_type_leaves_an_entry_in_the_journal() {
    let env = Env::start();
    let k1 = &env.keys[0].primary;

    // The first unlock: allowed, and the passphrase was pasted into the dialog.
    env.pinentry_says(&[&format!("pasted-secrets {PASSPHRASE} {PIN}")]);
    assert_eq!(env.sign(Via::Gpg, k1), "OK");
    let allowed = env.journald.of_kind("allowed");
    assert_eq!(allowed.len(), 1, "{:?}", env.trail());
    assert_eq!(allowed[0]["SERENO_OPERATION"], "sign");
    assert_eq!(allowed[0]["SERENO_SOCKET"], "openpgp");
    assert_eq!(allowed[0]["SERENO_KEYGRIP"], *k1);
    assert!(
        allowed[0]["SERENO_REQUESTER"].contains("(pid "),
        "{:?}",
        allowed[0]
    );
    let pastes = env.journald.of_kind("paste");
    assert_eq!(pastes.len(), 1, "{:?}", env.trail());
    assert_eq!(pastes[0]["SERENO_KEYGRIP"], *k1);
    assert_eq!(pastes[0]["SERENO_SOCKET"], "openpgp");
    assert_eq!(
        pastes[0]["SERENO_REQUESTER"],
        allowed[0]["SERENO_REQUESTER"]
    );

    // Another Requester: a wrong PIN is denied, then the right one in the same dialog allowed.
    env.helper_says(&[&format!("secret {WRONG_PIN}"), &format!("secret {PIN}")]);
    assert_eq!(env.sign(Via::Direct, k1), "OK");
    let denied = env.journald.of_kind("denied");
    assert_eq!(denied.len(), 1, "{:?}", env.trail());
    assert_eq!(denied[0]["SERENO_REASON"], "Wrong Access PIN");
    assert_eq!(denied[0]["SERENO_OPERATION"], "sign");
    assert_eq!(denied[0]["SERENO_SOCKET"], "openpgp");
    assert_eq!(denied[0]["SERENO_KEYGRIP"], *k1);
    assert_eq!(env.journald.of_kind("allowed").len(), 2);

    // Commands the policy blocks, and one it quietly drops.
    let replies = blocked_commands(&env, k1);
    assert!(replies[0].starts_with("ERR "), "{replies:?}");
    assert!(replies[2].starts_with("ERR "), "{replies:?}");
    assert_eq!(replies[3], "OK");
    assert_eq!(replies[5], "OK");
    let blocked = env.journald.of_kind("blocked");
    let seen: Vec<(String, String, String)> = blocked
        .iter()
        .map(|entry| {
            (
                entry["SERENO_COMMAND"].clone(),
                entry.get("SERENO_OPTION").cloned().unwrap_or_default(),
                entry["SERENO_ACTION"].clone(),
            )
        })
        .collect();
    let row = |command: &str, option: &str, action: &str| {
        (command.to_owned(), option.to_owned(), action.to_owned())
    };
    assert_eq!(
        seen,
        [
            row("GET_PASSPHRASE", "", "refused"),
            row("PRESET_PASSPHRASE", "", "refused"),
            row("OPTION", "putenv", "refused"),
            row("OPTION", "display", "dropped"),
            row("NO_SUCH_COMMAND", "", "refused"),
        ]
    );
    assert!(
        blocked
            .iter()
            .all(|entry| entry.contains_key("SERENO_REQUESTER")
                && entry["SERENO_SOCKET"] == "openpgp")
    );

    // Lockout: three wrong PINs in one dialog. The journal has it before the notification goes
    // out, and each wrong PIN has its own refusal.
    let wrong = format!("secret {WRONG_PIN}");
    env.helper_says(&[wrong.as_str(); 3]);
    assert_eq!(env.sign(Via::Direct, k1), LOCKOUT);
    let lockouts = env.journald.of_kind("lockout");
    assert_eq!(lockouts.len(), 1, "{:?}", env.trail());
    assert_eq!(lockouts[0]["SERENO_KEYGRIP"], *k1);
    assert_eq!(lockouts[0]["PRIORITY"], "4");
    assert_eq!(lockouts[0]["SERENO_SOCKET"], "openpgp");
    assert!(lockouts[0]["SERENO_REQUESTER"].contains("(pid "));
    assert_eq!(env.notifications().len(), 1);
    assert_eq!(*env.notices.journaled_first.lock().unwrap(), [true]);
    // The request that caused it is refused and journaled too.
    let reasons: Vec<_> = env
        .journald
        .of_kind("denied")
        .iter()
        .map(|entry| entry["SERENO_REASON"].clone())
        .collect();
    assert_eq!(reasons.len(), 4, "{reasons:?}");
    assert_eq!(reasons[..3], ["Wrong Access PIN"; 3], "{reasons:?}");
    assert!(reasons[3].starts_with("Lockout"), "{reasons:?}");

    // After the Lockout a typed passphrase unlocks again and is no paste.
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} {PIN}")]);
    assert_eq!(env.sign(Via::Gpg, k1), "OK");
    assert_eq!(env.journald.of_kind("paste").len(), 1);
    assert_eq!(env.journald.of_kind("allowed").len(), 3);
}

#[test]
fn no_secret_ever_reaches_the_journal() {
    let env = Env::start();
    let k1 = &env.keys[0].primary;
    env.pinentry_says(&[&format!("pasted-secrets {PASSPHRASE} {PIN}")]);
    assert_eq!(env.sign(Via::Gpg, k1), "OK");
    env.helper_says(&[
        &format!("secret {WRONG_PIN}"),
        &format!("secret {PIN}"),
        &format!("secret {WRONG_PIN}"),
        &format!("secret {WRONG_PIN}"),
        &format!("secret {WRONG_PIN}"),
    ]);
    assert_eq!(env.sign(Via::Direct, k1), "OK");
    blocked_commands(&env, k1);
    assert_eq!(env.sign(Via::Gpg, k1), "OK");
    // Another Requester gets three wrong PINs into one dialog: the Lockout.
    let _ = env.sign(Via::GpgUnderShell, k1);

    let entries = env.journald.entries();
    let kinds: Vec<&str> = entries.iter().map(|e| e["SERENO_EVENT"].as_str()).collect();
    for kind in ["allowed", "denied", "blocked", "lockout", "paste"] {
        assert!(kinds.contains(&kind), "no {kind} entry in {kinds:?}");
    }
    let everything = format!("{entries:?}");
    let secrets = [PASSPHRASE, PIN, WRONG_PIN, PHRASE];
    for secret in secrets.iter().chain(PLANTED) {
        assert!(
            !everything.contains(secret),
            "{secret} is in the journal: {everything}"
        );
    }
    // Nor does the notification, which is not the journal but is written from the same facts.
    for notice in env.notifications() {
        for secret in secrets.iter().chain(PLANTED) {
            assert!(!notice.body.contains(secret) && !notice.summary.contains(secret));
        }
    }
}

#[test]
fn a_typed_passphrase_is_not_journaled_as_a_paste() {
    let env = Env::start();
    let k1 = &env.keys[0].primary;
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} {PIN}")]);
    assert_eq!(env.sign(Via::Gpg, k1), "OK");
    assert_eq!(env.trail(), [("allowed".to_owned(), String::new())]);
}

#[test]
fn a_paste_notice_from_anyone_but_the_pinentry_in_flight_is_not_journaled() {
    let env = Env::start();
    let k1 = &env.keys[0].primary;
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} {PIN}")]);
    assert_eq!(env.sign(Via::Gpg, k1), "OK");
    // This process is no pinentry of the agent, and no request is waiting for one.
    let grip = sereno_control::Keygrip::parse(k1.as_bytes()).unwrap();
    let refused = sereno_control::send_paste_notice(&env.control_socket, &grip);
    assert!(
        matches!(
            refused,
            Err(sereno_control::SendError::Refused(
                sereno_control::Reply::Rejected
            ))
        ),
        "{refused:?}"
    );
    assert!(env.journald.of_kind("paste").is_empty());
}
