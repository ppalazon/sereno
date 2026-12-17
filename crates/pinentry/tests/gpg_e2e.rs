//! End to end: real `gpg` and `gpg-agent` 2.4 behind the Gate, the real `sereno-pinentry` binary and
//! a real dialog on a private X server. The test types into the dialog with `XTest`, as a user
//! would.
//!
//! The Gate runs its real command policy. Each scenario of the Gate's use runs twice:
//!
//! - in process, with the agent started without namespaces (the Gate's test launcher), which works
//!   on any host and covers the PIN rules, the pinentry and the dialogs;
//! - through the real `sereno-gate` program, which needs unprivileged user namespaces and its sibling
//!   binaries built. A host without them prints a `SKIPPED:` line, so a green run never hides what
//!   was not verified.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

// The real programs the tests run: no terminal, no waiting for a person. Shared with the
// Gate's tests.
#[path = "../../gate/tests/common/clients.rs"]
mod clients;

// The one definition of a visible skip, shared with the Gate's tests.
#[path = "../../gate/tests/common/skip.rs"]
mod skip;

use clients::{Bounded, BoundedChild};
use sereno_dialog::testing::{X, Xvfb};
use sereno_gate::{
    AccessConfig, AccessControl, CommandPolicy, DisplayEnv, Error, Gate, GateConfig,
    HelperPrompter, Journal, SystemClock, UnisolatedLauncher,
};
use skip::skipped;

const PINENTRY: &str = env!("CARGO_BIN_EXE_sereno-pinentry");
const PIN_PROMPT: &str = env!("CARGO_BIN_EXE_sereno-pin-prompt");
const ACCESS_PIN: &str = "2468";
const TITLE: &str = "Sereno";
const PASSPHRASE: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(30);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "sereno-e2e-{}-{}",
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

/// A new PIN for the second unlock of the Lockout scenario.
const NEW_PIN: &str = "1357";

/// What runs the Gate.
enum Backend {
    /// A Gate serving on its own thread, its agent without namespaces.
    InProcess {
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<Result<(), Error>>>,
        /// Receives the audit entries.
        journal: UnixDatagram,
    },
    /// The real `sereno-gate` program, its agent in namespaces. `journal` receives its audit entries.
    Program { child: Child, journal: UnixDatagram },
}

/// A Gate and a home with a passphrase-protected key, on a private X server.
struct Fixture {
    dir: TempDir,
    home: PathBuf,
    xvfb: Xvfb,
    backend: Backend,
}

impl Fixture {
    /// The Gate in this process.
    fn start() -> Self {
        Self::start_in_process(false)
    }

    /// The Gate in this process, with the extra Socket if `extra`.
    fn start_in_process(extra: bool) -> Self {
        let (dir, home, runtime) = prepare_home();
        let xvfb = Xvfb::start();
        let config = GateConfig {
            gnupg_home: Some(home.clone()),
            runtime_dir: Some(runtime),
            pinentry_program: Some(PathBuf::from(PINENTRY)),
            // The Gate fixes the display for the agent's pinentry; this test's own environment
            // has none.
            display: DisplayEnv::x11(xvfb.display(), None),
            extra_socket: extra,
            ..GateConfig::default()
        };
        let journal_path = dir.path().join("journal");
        let journal = UnixDatagram::bind(&journal_path).unwrap();
        journal.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        // The real PIN prompt helper too: a second program is asked through the real dialog.
        let access = AccessControl::new(
            AccessConfig::new(config.cache_ttl),
            Arc::new(HelperPrompter::new(PIN_PROMPT, config.display.clone())),
            Arc::new(SystemClock),
        );
        let policy = Arc::new(
            CommandPolicy::new(config.display.clone())
                .with_gate_decision(Arc::new(access))
                .with_audit(Arc::new(Journal::at(journal_path).unwrap())),
        );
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
                tx.send(Ok(())).unwrap();
                gate.serve(&stop)
            }
        });
        rx.recv().unwrap().expect("the Gate starts");
        Self {
            dir,
            home,
            xvfb,
            backend: Backend::InProcess {
                stop,
                thread: Some(thread),
                journal,
            },
        }
    }

    /// The real `sereno-gate` program with its flags (and `--enable-extra-socket` if `extra`), or
    /// `None` (after a `SKIPPED:` line) on a host that cannot run it.
    fn start_program(test: &str, extra: bool) -> Option<Self> {
        if !user_namespaces_available() {
            skipped(
                test,
                "this host refuses unprivileged user namespaces; the real sereno-gate program is NOT verified",
            );
            return None;
        }
        let Some(gate) = Path::new(PINENTRY)
            .parent()
            .map(|dir| dir.join("sereno-gate"))
            .filter(|path| path.is_file())
        else {
            skipped(
                test,
                "sereno-gate is not built next to sereno-pinentry (build the workspace); the real program is NOT verified",
            );
            return None;
        };
        let (dir, home, runtime) = prepare_home();
        let xvfb = Xvfb::start();
        let journal_path = dir.path().join("journal");
        let journal = UnixDatagram::bind(&journal_path).unwrap();
        journal.set_nonblocking(true).unwrap();
        let log = fs::File::create(dir.path().join("gate.log")).unwrap();
        let mut command = Command::new(gate);
        if extra {
            command.arg("--enable-extra-socket");
        }
        let child = command
            .args(["--pinentry-program", PINENTRY])
            .args(["--pin-prompt-program", PIN_PROMPT])
            .arg("--journal-socket")
            .arg(&journal_path)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("GNUPGHOME", &home)
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("DISPLAY", xvfb.display())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut fixture = Self {
            dir,
            home,
            xvfb,
            backend: Backend::Program { child, journal },
        };
        // The Gate is ready when it answers on the public socket.
        let socket = clients::gpgconf_dir(&fixture.home, "agent-socket");
        let deadline = Instant::now() + WAIT;
        while UnixStream::connect(&socket).is_err() {
            let exited = match &mut fixture.backend {
                Backend::Program { child, .. } => child.try_wait().unwrap(),
                Backend::InProcess { .. } => None,
            };
            let log = fs::read_to_string(fixture.dir.path().join("gate.log")).unwrap_or_default();
            assert!(
                exited.is_none(),
                "sereno-gate exited early ({exited:?}): {log}"
            );
            assert!(
                Instant::now() < deadline,
                "sereno-gate never listened: {log}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        Some(fixture)
    }

    /// `gpg` that fails instead of starting an agent of its own, so it works only through the Gate.
    fn gpg(&self, args: &[&str]) -> Command {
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
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn sign(&self, message: &Path, output: &Path) -> Child {
        self.gpg(&["--sign", "--output"])
            .arg(output)
            .arg(message)
            .spawn()
            .unwrap()
    }

    /// Waits for the dialog and for its keyboard grab: typing earlier would go nowhere.
    fn dialog(&self) -> X {
        let x = self.xvfb.connect();
        x.find_window(TITLE, WAIT).expect("the dialog opens");
        assert!(x.wait_until_keyboard_is_grabbed(WAIT), "the dialog grabs");
        x
    }

    /// What the user does in the first dialog: the passphrase, then the Access PIN.
    fn unlock(x: &X, passphrase: &str) {
        Self::unlock_with_pin(x, passphrase, ACCESS_PIN);
    }

    fn unlock_with_pin(x: &X, passphrase: &str, pin: &str) {
        x.type_text(passphrase);
        x.press_enter();
        x.type_text(pin);
        x.press_enter();
    }

    /// What the user does in the Access PIN dialog of a second program.
    fn enter_pin(x: &X, pin: &str) {
        x.type_text(pin);
        x.press_enter();
    }

    fn message(&self) -> PathBuf {
        let path = self.dir.path().join("message");
        fs::write(&path, "signed through the dialog\n").unwrap();
        path
    }

    /// An empty repository whose commits are signed by the home's key.
    fn git_repo(&self) -> PathBuf {
        let repo = self.dir.path().join("repo");
        let out = clients::command("git")
            .args(["init", "-q"])
            .arg(&repo)
            .env("GIT_CONFIG_GLOBAL", self.dir.path().join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .bounded_output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out));
        repo
    }

    /// A shell that runs `git commit -S` once per message: the shell is the Requester of every
    /// commit, as an interactive shell or a build script would be.
    fn git_commits_under_shell(&self, repo: &Path, messages: &[&str]) -> Child {
        clients::command("sh")
            .args([
                "-c",
                "set -e; for m in \"$@\"; do git commit -q --allow-empty -S -m \"$m\"; done",
                "sh",
            ])
            .args(messages)
            .current_dir(repo)
            .env("GNUPGHOME", &self.home)
            .env("GIT_CONFIG_GLOBAL", self.dir.path().join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// The signature status letters (`%G?`) of the commits, newest first.
    fn commit_signatures(&self, repo: &Path) -> String {
        let out = clients::command("git")
            .args(["log", "--format=%G?"])
            .current_dir(repo)
            .env("GNUPGHOME", &self.home)
            .env("GIT_CONFIG_GLOBAL", self.dir.path().join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .bounded_output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out));
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .collect()
    }

    /// The audit entries the Gate wrote so far.
    fn journal_entries(&self) -> String {
        let (Backend::Program { journal, .. } | Backend::InProcess { journal, .. }) = &self.backend;
        let mut entries = String::new();
        let mut buf = vec![0_u8; 65536];
        while let Ok(n) = journal.recv(&mut buf) {
            entries.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        entries
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        match &mut self.backend {
            Backend::InProcess { stop, thread, .. } => {
                stop.store(true, Ordering::Relaxed);
                if let Some(thread) = thread.take() {
                    let _ = thread.join();
                }
            }
            Backend::Program { child, .. } => {
                // `SIGTERM` is the Gate's way to stop; it takes its agent down with it.
                let _ = Command::new("kill")
                    .args(["-TERM", &child.id().to_string()])
                    .status();
                let deadline = Instant::now() + Duration::from_secs(10);
                while child.try_wait().ok().flatten().is_none() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(25));
                }
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        clients::discard_socket_dir(&self.home);
    }
}

/// A home with a passphrase-protected key, a runtime directory beside it, git's configuration
/// for signing with that key.
fn prepare_home() -> (TempDir, PathBuf, PathBuf) {
    let dir = TempDir::new();
    let home = dir.path().join("home");
    let runtime = dir.path().join("run");
    for path in [&home, &runtime] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let out = clients::command("gpg")
        .arg("--homedir")
        .arg(&home)
        .args([
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            PASSPHRASE,
            "--quick-generate-key",
            "E2E Test <e2e@example.org>",
            "default",
            "default",
            "never",
        ])
        .stdin(Stdio::null())
        .bounded_output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let out = clients::command("gpg")
        .arg("--homedir")
        .arg(&home)
        .args(["--batch", "--with-colons", "--list-secret-keys"])
        .stdin(Stdio::null())
        .bounded_output()
        .unwrap();
    let fingerprint = String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("fpr:::::::::"))
        .and_then(|rest| rest.split(':').next())
        .expect("a fingerprint")
        .to_owned();
    // The agent gpg started for key generation must not own the socket path.
    let out = clients::command("gpgconf")
        .env("GNUPGHOME", &home)
        .args(["--kill", "gpg-agent"])
        .bounded_output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let socket = clients::gpgconf_dir(&home, "agent-socket");
    wait_for(|| !socket.exists());
    // `git` runs `gpg` without options: the home says never to start an agent of its own.
    fs::write(home.join("gpg.conf"), "no-autostart\n").unwrap();
    let mut gitconfig = fs::File::create(dir.path().join("gitconfig")).unwrap();
    write!(
        gitconfig,
        "[user]\n\tname = E2E Test\n\temail = e2e@example.org\n\tsigningkey = {fingerprint}\n"
    )
    .unwrap();
    (dir, home, runtime)
}

/// Whether this host lets an unprivileged process create user and mount namespaces.
fn user_namespaces_available() -> bool {
    Command::new("unshare")
        .args(["--user", "--mount", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn text(out: &Output) -> String {
    format!(
        "status {}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn wait_for(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !condition() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// `gpg` must finish by itself; a hang means the dialog or the agent is stuck.
fn finish(child: Child) -> Output {
    child.wait_output_bounded().unwrap()
}

#[test]
fn a_protected_key_signs_after_the_passphrase_is_typed_into_the_dialog() {
    let fixture = Fixture::start();
    let message = fixture.message();
    let signed = fixture.dir.path().join("message.gpg");
    let gpg = fixture.sign(&message, &signed);

    let x = fixture.dialog();
    Fixture::unlock(&x, PASSPHRASE);
    let out = finish(gpg);
    assert!(out.status.success(), "{}", text(&out));
    assert!(signed.metadata().unwrap().len() > 0);

    let verify = fixture
        .gpg(&["--verify"])
        .arg(&signed)
        .bounded_output()
        .unwrap();
    assert!(verify.status.success(), "{}", text(&verify));
    assert!(String::from_utf8_lossy(&verify.stderr).contains("Good signature"));
    assert!(!x.window_exists(TITLE), "the dialog must close");
}

#[test]
fn a_wrong_passphrase_is_asked_again_with_the_agents_error() {
    let fixture = Fixture::start();
    let message = fixture.message();
    let signed = fixture.dir.path().join("message.gpg");
    let gpg = fixture.sign(&message, &signed);

    let x = fixture.dialog();
    Fixture::unlock(&x, "not the passphrase");
    wait_for(|| !x.window_exists(TITLE));
    let x = fixture.dialog();
    Fixture::unlock(&x, PASSPHRASE);
    let out = finish(gpg);
    assert!(out.status.success(), "{}", text(&out));
}

#[test]
fn cancelling_the_dialog_fails_gpg_cleanly() {
    let fixture = Fixture::start();
    let message = fixture.message();
    let signed = fixture.dir.path().join("message.gpg");
    let gpg = fixture.sign(&message, &signed);

    let x = fixture.dialog();
    x.type_text("half a pass");
    x.press_escape();
    let out = finish(gpg);
    assert!(!out.status.success(), "{}", text(&out));
    let stderr = String::from_utf8_lossy(&out.stderr).to_lowercase();
    assert!(stderr.contains("cancel"), "{}", text(&out));
    assert!(!signed.exists(), "no signature may be written");
    assert!(!x.window_exists(TITLE));

    // The Gate and the agent are fine: asking again works.
    let gpg = fixture.sign(&message, &signed);
    let x = fixture.dialog();
    Fixture::unlock(&x, PASSPHRASE);
    let out = finish(gpg);
    assert!(out.status.success(), "{}", text(&out));
}

/// A `gpg --sign` run started through a shell: the shell is its Requester.
fn sign_under_shell(fixture: &Fixture, message: &Path, output: &Path) -> Child {
    let mut command = clients::command("sh");
    command
        .args(["-c", "gpg \"$@\"; exit $?", "sh", "--homedir"])
        .arg(&fixture.home)
        .args([
            "--batch",
            "--yes",
            "--no-autostart",
            "--trust-model",
            "always",
            "--sign",
        ])
        .arg("--output")
        .arg(output)
        .arg(message)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.spawn().unwrap()
}

/// Waits for `child`, and fails the test if a dialog opens meanwhile: nobody is there to answer.
fn finish_without_a_dialog(mut child: Child, x: &X, what: &str) -> Output {
    wait_for(|| !x.window_exists(TITLE));
    let deadline = Instant::now() + WAIT;
    while child.try_wait().unwrap().is_none() {
        assert!(
            !x.window_exists(TITLE),
            "{what} must not be asked again within the Access Session"
        );
        assert!(Instant::now() < deadline, "{what} is stuck");
        std::thread::sleep(Duration::from_millis(25));
    }
    child.wait_with_output().unwrap()
}

/// Runs `scenario` against the Gate in this process and against the real program.
macro_rules! both_ways {
    ($scenario:ident) => {
        both_ways!($scenario, false);
    };
    // With the extra Socket on as well.
    ($scenario:ident, $extra:expr) => {
        mod $scenario {
            use super::*;

            #[test]
            fn in_process() {
                super::$scenario(&Fixture::start_in_process($extra));
            }

            #[test]
            fn through_the_gate_program() {
                if let Some(fixture) = Fixture::start_program(stringify!($scenario), $extra) {
                    super::$scenario(&fixture);
                }
            }
        }
    };
}

/// First use asks for the Passphrase and the PIN; the program that triggered it is not asked
/// again; a second program is asked for the PIN alone.
fn first_use_and_a_second_program(fixture: &Fixture) {
    let message = fixture.message();

    // The test process is the Requester that triggers the unlock. Its second run is not asked.
    let first = fixture.dir.path().join("first.gpg");
    let gpg = fixture.sign(&message, &first);
    let x = fixture.dialog();
    Fixture::unlock(&x, PASSPHRASE);
    assert!(finish(gpg).status.success());
    let again = fixture.dir.path().join("again.gpg");
    let out = finish(fixture.sign(&message, &again));
    assert!(
        out.status.success(),
        "no dialog for the same Requester: {}",
        text(&out)
    );

    // A shell is another Requester: the Access PIN dialog opens, with one field.
    let other = fixture.dir.path().join("other.gpg");
    let gpg = sign_under_shell(fixture, &message, &other);
    let x = fixture.dialog();
    Fixture::enter_pin(&x, "0000");
    // A wrong PIN does not end the dialog: the same window stays, with its grabs, and nothing
    // is signed meanwhile.
    std::thread::sleep(Duration::from_millis(500));
    assert!(x.window_exists(TITLE), "the dialog must stay open");
    assert!(x.wait_until_keyboard_is_grabbed(WAIT), "and keep its grabs");
    // gpg opens its output file early, so look at what is in it: nothing is signed yet.
    assert!(
        fs::metadata(&other).is_ok_and(|file| file.len() == 0),
        "no signature without the PIN"
    );

    Fixture::enter_pin(&x, ACCESS_PIN);
    let out = finish(gpg);
    assert!(out.status.success(), "{}", text(&out));
    assert!(fs::metadata(&other).is_ok_and(|file| file.len() > 0));
    assert!(!x.window_exists(TITLE));
}

both_ways!(first_use_and_a_second_program);

/// `git commit -S` in a row from one parent: one dialog, for the first use. Another parent is
/// asked for the PIN.
fn git_commits_in_a_row(fixture: &Fixture) {
    let repo = fixture.git_repo();

    let commits = fixture.git_commits_under_shell(&repo, &["one", "two", "three"]);
    let x = fixture.dialog();
    Fixture::unlock(&x, PASSPHRASE);
    let out = finish_without_a_dialog(commits, &x, "git commit -S");
    assert!(out.status.success(), "{}", text(&out));
    let signatures = fixture.commit_signatures(&repo);
    assert_eq!(signatures.len(), 3, "{signatures}");
    assert!(
        signatures.chars().all(|c| c == 'G' || c == 'U'),
        "every commit must carry a good signature: {signatures}"
    );

    // Another shell is another Requester, even for the same program: it is asked for the PIN.
    let commits = fixture.git_commits_under_shell(&repo, &["four"]);
    let x = fixture.dialog();
    Fixture::enter_pin(&x, ACCESS_PIN);
    let out = finish(commits);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(fixture.commit_signatures(&repo).len(), 4);
}

both_ways!(git_commits_in_a_row);

/// Three wrong PINs flush the cache and drop the PIN: the Passphrase is asked again, and the old
/// PIN is worth nothing.
fn lockout(fixture: &Fixture) {
    let message = fixture.message();
    let signed = fixture.dir.path().join("signed.gpg");
    let gpg = fixture.sign(&message, &signed);
    let x = fixture.dialog();
    Fixture::unlock(&x, PASSPHRASE);
    assert!(finish(gpg).status.success());

    // A shell guesses three times in the same dialog: the third wrong PIN closes it.
    let guessed = fixture.dir.path().join("guessed.gpg");
    let gpg = sign_under_shell(fixture, &message, &guessed);
    let x = fixture.dialog();
    for attempt in 1..=3 {
        assert!(x.window_exists(TITLE), "the dialog stays for try {attempt}");
        assert!(x.wait_until_keyboard_is_grabbed(WAIT), "and its grabs");
        Fixture::enter_pin(&x, "0000");
        // Let the Gate's verdict arrive before the next try.
        std::thread::sleep(Duration::from_millis(500));
    }
    let out = finish(gpg);
    assert!(
        !out.status.success(),
        "three wrong PINs must fail: {}",
        text(&out)
    );
    wait_for(|| !x.window_exists(TITLE));
    assert!(!guessed.exists());

    // The key is gone from the cache: even the Requester that was approved is asked for the
    // Passphrase again, and sets a new PIN.
    let again = fixture.dir.path().join("again.gpg");
    let gpg = fixture.sign(&message, &again);
    let x = fixture.dialog();
    Fixture::unlock_with_pin(&x, PASSPHRASE, NEW_PIN);
    let out = finish(gpg);
    assert!(out.status.success(), "{}", text(&out));
    assert!(again.exists());

    // The first PIN no longer works for anyone: the dialog refuses it and stays open for the new
    // one.
    let gpg = sign_under_shell(fixture, &message, &guessed);
    let x = fixture.dialog();
    Fixture::enter_pin(&x, ACCESS_PIN);
    std::thread::sleep(Duration::from_millis(500));
    assert!(x.window_exists(TITLE), "the dialog must stay open");
    assert!(
        fs::metadata(&guessed).is_ok_and(|file| file.len() == 0),
        "nothing is signed with the first PIN"
    );
    Fixture::enter_pin(&x, NEW_PIN);
    let out = finish(gpg);
    assert!(out.status.success(), "{}", text(&out));
    assert!(fs::metadata(&guessed).is_ok_and(|file| file.len() > 0));

    // The real program also wrote the Lockout to the journal.
    if matches!(fixture.backend, Backend::Program { .. }) {
        let entries = fixture.journal_entries();
        assert!(entries.contains("SERENO_EVENT=lockout"), "{entries}");
    }
}

both_ways!(lockout);

/// A remote host's `gpg` over a forwarded extra socket: its home holds the public key and, as
/// `S.gpg-agent`, the extra socket of the Gate, as `ssh -R` would place it. Its first use asks
/// for the Passphrase and the PIN in the dialog; its environment options get "forbidden" and it
/// carries on.
fn remote_gpg_over_the_extra_socket(fixture: &Fixture) {
    let remote = fixture.dir.path().join("remote");
    fs::DirBuilder::new().mode(0o700).create(&remote).unwrap();
    let _remote_sockets = clients::SocketDirGuard::new(&remote);
    let public = clients::command("gpg")
        .arg("--homedir")
        .arg(&fixture.home)
        .args(["--batch", "--no-autostart", "--export"])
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
    std::os::unix::fs::symlink(
        clients::gpgconf_dir(&fixture.home, "agent-extra-socket"),
        clients::gpgconf_dir(&remote, "agent-socket"),
    )
    .unwrap();

    let message = fixture.message();
    let signed = fixture.dir.path().join("remote.gpg");
    let gpg = clients::command("gpg")
        .arg("--homedir")
        .arg(&remote)
        .args([
            "--batch",
            "--yes",
            "--no-autostart",
            "--trust-model",
            "always",
        ])
        .args(["--sign", "--output"])
        .arg(&signed)
        .arg(&message)
        // `gpg` tells the agent its terminal.
        .env("GPG_TTY", "/dev/null")
        .env("TERM", "xterm")
        .env("LANG", "en_US.UTF-8")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let x = fixture.dialog();
    Fixture::unlock(&x, PASSPHRASE);
    let out = finish(gpg);
    assert!(out.status.success(), "{}", text(&out));
    assert!(signed.metadata().unwrap().len() > 0);
    let verify = fixture
        .gpg(&["--verify"])
        .arg(&signed)
        .bounded_output()
        .unwrap();
    assert!(verify.status.success(), "{}", text(&verify));
    assert!(String::from_utf8_lossy(&verify.stderr).contains("Good signature"));

    // The options were refused on the extra Socket, and the journal says so.
    let entries = fixture.journal_entries();
    for option in ["ttyname", "allow-pinentry-notify"] {
        assert!(
            entries.contains(&format!("SERENO_OPTION={option}")),
            "{option} was not refused: {entries}"
        );
    }
    assert!(entries.contains("SERENO_SOCKET=extra"), "{entries}");
    assert!(entries.contains("SERENO_ACTION=refused"), "{entries}");
    assert!(
        entries.contains("SERENO_EVENT=allowed"),
        "the signature was journaled: {entries}"
    );
}

both_ways!(remote_gpg_over_the_extra_socket, true);
