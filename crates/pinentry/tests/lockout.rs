//! Seam 1, Lockout: three wrong Access PINs against the real Gate with a real `gpg-agent` behind
//! it, the real `sereno-pinentry` and `sereno-pin-prompt` programs, and scripted dialogs standing in for
//! the user. The notifier is a recording stand-in: no notification daemon is involved.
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
    clippy::unused_self,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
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
    AccessConfig, AccessControl, CommandPolicy, DisplayEnv, Error, Gate, GateConfig,
    HelperPrompter, ManualClock, Notification, Notifier, UnisolatedLauncher,
};

const PINENTRY: &str = env!("CARGO_BIN_EXE_sereno-pinentry");
const PIN_PROMPT: &str = env!("CARGO_BIN_EXE_sereno-pin-prompt");
const PASSPHRASE: &str = "correct-horse-battery-staple";
const LOCKOUT: &str =
    "ERR 67108951 Lockout after three wrong Access PINs: the passphrase is needed again";
const CANCELLED: &str = "ERR 83886179";

/// Remembers every notification instead of showing it.
#[derive(Default)]
struct Recorder(Mutex<Vec<Notification>>);

impl Notifier for Recorder {
    fn notify(&self, notification: &Notification) {
        self.0.lock().unwrap().push(notification.clone());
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
    agent_pid: u32,
    pinentry_script: PathBuf,
    helper_script: PathBuf,
    log: PathBuf,
    keys: Vec<Key>,
    access: Weak<AccessControl>,
    notices: Arc<Recorder>,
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
        let notices = Arc::new(Recorder::default());
        let access = Arc::new(
            AccessControl::new(
                AccessConfig::new(config.cache_ttl),
                Arc::new(prompter),
                Arc::clone(&clock) as Arc<dyn sereno_gate::Clock>,
            )
            .with_notifier(Arc::clone(&notices) as Arc<dyn Notifier>),
        );
        // Only the Gate holds the decision from here on: when the Gate is gone, so is it.
        let weak_access = Arc::downgrade(&access);
        let policy = Arc::new(CommandPolicy::new(display).with_gate_decision(access));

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
                tx.send(Ok((gate.public_socket().to_path_buf(), gate.agent_pid())))
                    .unwrap();
                gate.serve(&stop)
            }
        });
        let (gate_socket, agent_pid) = rx.recv().unwrap().expect("the Gate starts");
        Self {
            dir,
            _xvfb: xvfb,
            gate_socket,
            agent_pid,
            pinentry_script,
            helper_script,
            log,
            keys,
            access: weak_access,
            notices,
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
        self.notices.0.lock().unwrap().clone()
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

#[test]
fn three_wrong_pins_across_requesters_flush_all_keys_and_last_passphrase_once() {
    let env = Env::start();
    let k1 = &env.keys[0].primary;
    let k2 = &env.keys[1].primary;
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Gpg, k1), "OK");
    // The second key joins the same record through the agent's last-passphrase reuse.
    assert_eq!(env.sign(Via::Gpg, k2), "OK");
    // The wrong PINs of different Requesters, each in a dialog it gives up, add up: two
    // programs cannot guess three times each.
    env.helper_says(&[
        "secret 0000",
        "cancel",
        "secret 0000",
        "cancel",
        "secret 0000",
    ]);
    assert!(env.sign(Via::Direct, k1).starts_with(CANCELLED));
    let replies = env.client(Via::GpgUnderShell, Operation::Decrypt, &[k2]);
    assert!(replies[0].starts_with(CANCELLED), "{replies:?}");
    assert!(env.notifications().is_empty());
    assert_eq!(env.sign(Via::Direct, k1), LOCKOUT);
    assert_eq!(env.notifications().len(), 1);
    let notice = &env.notifications()[0];
    assert!(notice.summary.contains("lockout"));
    assert!(!notice.body.contains(PASSPHRASE));
    assert!(!notice.body.contains("1234"));

    // Even the original Requester's session is gone. Both cached keys need a passphrase.
    env.pinentry_says(&["cancel", "cancel", "cancel"]);
    for key in [k1, k2, &env.keys[0].sub] {
        assert!(env.sign(Via::Gpg, key).starts_with(CANCELLED));
    }
    assert_eq!(env.dialogs("sereno-pinentry").len(), 4);
    assert_eq!(env.notifications().len(), 1);
}

#[test]
fn three_wrong_pins_in_one_dialog_flush_all_keys_and_close_the_dialog() {
    let env = Env::start();
    let k1 = &env.keys[0].primary;
    let k2 = &env.keys[1].primary;
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Gpg, k1), "OK");
    assert_eq!(env.sign(Via::Gpg, k2), "OK");

    // The right PIN after the third wrong one comes too late: the dialog is closed.
    env.helper_says(&["secret 0000", "secret 0000", "secret 0000", "secret 1234"]);
    assert_eq!(env.sign(Via::Direct, k1), LOCKOUT);
    assert_eq!(env.dialogs("sereno-pin-prompt").len(), 1, "one dialog");
    assert_eq!(
        env.rejections("sereno-pin-prompt"),
        [
            "Wrong Access PIN. 2 attempts left.",
            "Wrong Access PIN. 1 attempt left."
        ]
    );
    assert_eq!(env.notifications().len(), 1);
    let notice = &env.notifications()[0];
    assert!(notice.summary.contains("lockout"));
    assert!(!notice.body.contains("0000") && !notice.body.contains("1234"));

    // Both cached keys need a passphrase again, for the original Requester as well.
    env.pinentry_says(&["cancel", "cancel"]);
    for key in [k1, k2] {
        assert!(env.sign(Via::Gpg, key).starts_with(CANCELLED));
    }
    assert_eq!(env.dialogs("sereno-pinentry").len(), 3);
    assert_eq!(env.notifications().len(), 1);
}

#[test]
fn correct_pin_resets_attempts_and_cancel_and_timeout_do_not_count() {
    let env = Env::start();
    let key = &env.keys[0].primary;
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Gpg, key), "OK");
    env.helper_says(&[
        // Two wrong PINs and then the right one, in one dialog: the count is back to zero.
        "secret 0000",
        "secret 0000",
        "secret 1234",
        // One wrong PIN, then a cancel; a timeout: neither is an attempt.
        "secret 0000",
        "cancel",
        "timeout",
        // One more wrong PIN makes two since the reset, and the right one ends it.
        "secret 0000",
        "secret 1234",
    ]);
    let replies: Vec<String> = (0..4).map(|_| env.sign(Via::Direct, key)).collect();
    assert_eq!(replies[0], "OK");
    assert!(replies[1].starts_with(CANCELLED), "{replies:?}");
    assert!(replies[2].starts_with(CANCELLED), "{replies:?}");
    assert_eq!(replies[3], "OK");
    assert!(env.notifications().is_empty());
    assert_eq!(env.dialogs("sereno-pinentry").len(), 1);
}

#[test]
fn expiry_discards_pin_and_prevents_last_passphrase_reuse_on_another_key() {
    let env = Env::start();
    let k1 = &env.keys[0].primary;
    let k2 = &env.keys[1].primary;
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Gpg, k1), "OK");
    env.clock.advance(Duration::from_secs(28800));
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 5678")]);
    assert_eq!(env.sign(Via::Gpg, k2), "OK");
    assert_eq!(
        env.dialogs("sereno-pinentry").len(),
        2,
        "expiry must clear last-passphrase reuse"
    );
    // The old PIN is refused in the dialog; the new one is taken in the same dialog.
    env.helper_says(&["secret 1234", "secret 5678"]);
    assert_eq!(env.sign(Via::Direct, k2), "OK");
    assert_eq!(
        env.rejections("sereno-pin-prompt"),
        ["Wrong Access PIN. 2 attempts left."]
    );
    assert!(env.notifications().is_empty());
}

#[test]
fn idle_expiry_flushes_agent_before_any_gated_request_or_cache_query() {
    let env = Env::start();
    let k1 = &env.keys[0].primary;
    let k2 = &env.keys[1].primary;
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Gpg, k1), "OK");
    let stream = UnixStream::connect(&env.gate_socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    env.clock.advance(Duration::from_secs(28800));

    // KEYINFO on an already accepted connection runs entirely in its session thread. It
    // neither calls AccessControl nor wakes the idle listener poll with a new connection.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        writeln!(writer, "KEYINFO {k1}").unwrap();
        let mut cached = None;
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line.starts_with("S KEYINFO ") {
                cached = Some(line.split_whitespace().nth(6) == Some("1"));
            }
            if line.starts_with("OK") || line.starts_with("ERR") {
                break;
            }
        }
        assert!(line.starts_with("OK"), "KEYINFO failed: {line}");
        assert!(cached.is_some(), "agent omitted KEYINFO");
        if cached == Some(false) {
            break;
        }
        assert!(Instant::now() < deadline, "idle Gate left the key cached");
        std::thread::sleep(Duration::from_millis(20));
    }
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 5678")]);
    assert_eq!(env.sign(Via::Gpg, k2), "OK");
    assert_eq!(env.dialogs("sereno-pinentry").len(), 2);
    assert!(env.notifications().is_empty());

    drop(reader);
    drop(writer);
    let stopped = Instant::now();
    drop(env);
    assert!(stopped.elapsed() < Duration::from_secs(3));
}

#[test]
fn idle_maintenance_does_not_hold_shutdown_hostage_to_a_stalled_agent() {
    let env = Env::start();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Gpg, &env.keys[0].primary), "OK");
    let pid = env.agent_pid.to_string();
    assert!(
        Command::new("kill")
            .args(["-STOP", &pid])
            .status()
            .unwrap()
            .success()
    );
    env.clock.advance(Duration::from_secs(28800));
    // Let the idle poll enter its agent clear, which the stopped agent cannot answer.
    std::thread::sleep(Duration::from_millis(250));
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        drop(env);
        let _ = tx.send(());
    });
    let stopped = rx.recv_timeout(Duration::from_secs(3)).is_ok();
    if !stopped {
        // Bound failure too: release a regression's blocked I/O before joining its thread.
        let _ = Command::new("kill").args(["-KILL", &pid]).status();
    }
    worker.join().unwrap();
    assert!(
        stopped,
        "stalled maintenance prevented bounded Gate shutdown"
    );
}

#[test]
fn gate_stop_drops_access_state_and_removes_public_socket() {
    let mut env = Env::start();
    env.pinentry_says(&[&format!("secrets {PASSPHRASE} 1234")]);
    assert_eq!(env.sign(Via::Gpg, &env.keys[0].primary), "OK");
    env.stop();
    assert!(env.access.upgrade().is_none());
    assert!(UnixStream::connect(&env.gate_socket).is_err());
}
