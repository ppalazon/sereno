//! The real programs a test runs as clients (`ssh-add`, `ssh`, `git`, `gpg`, `gpgconf`,
//! `sshd`, `openssl`, ...): they must never wait for a person.
//!
//! A program that wants a password opens `/dev/tty`, the terminal of its session, and reads it
//! from there whatever its standard input is. So a test run from a terminal would stop on
//! `Enter lock password:` until someone typed. [`command`] starts the program in a session of
//! its own, which has no terminal: opening `/dev/tty` fails at once and the program fails with
//! it. Its standard input is empty, and the variables that let it ask through another program
//! (`SSH_ASKPASS`, `GPG_TTY`, git's terminal prompt) are off. A test that wants to answer a
//! question gives it on standard input.
//!
//! [`Bounded`] is the backstop: a client that still does not finish is killed with its
//! children after [`DEADLINE`], and the test fails with what the client wrote.
//!
//! The Gate's tests (`common`) and the other crates' tests include this file by path.
#![allow(dead_code, unreachable_pub, unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::any::Any;
use std::ffi::OsStr;
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::panic::{self, UnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::{Arc, Mutex, Once};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::{Duration, Instant};

/// How long a client may run before [`Bounded`] kills it. Far above what any client needs, far
/// below a hang nobody notices.
pub const DEADLINE: Duration = Duration::from_secs(60);

/// How long the output of a killed client is given to arrive.
const DRAIN: Duration = Duration::from_secs(2);

/// `program` as a client: a session of its own, no terminal, empty standard input. A caller
/// overrides the standard input to answer a question.
pub fn command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    command
        .stdin(Stdio::null())
        .env("SSH_ASKPASS_REQUIRE", "never")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("SSH_ASKPASS")
        .env_remove("GPG_TTY");
    // SAFETY: the closure runs between `fork` and `exec` and calls only `setsid`, which is
    // async-signal-safe and touches no memory of the parent.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command
}

/// Runs `f`, which a self-test of the harness expects to panic, and returns what it did. The
/// report of that panic is not written to stderr: it is the behavior under test, and with
/// `--nocapture` it reads like a failure of the run. A panic of any other thread is reported as
/// always.
pub fn expect_panic<R>(f: impl FnOnce() -> R + UnwindSafe) -> Result<R, Box<dyn Any + Send>> {
    static QUIET: Mutex<Vec<ThreadId>> = Mutex::new(Vec::new());
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let reporting = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            let quiet = QUIET
                .lock()
                .is_ok_and(|quiet| quiet.contains(&thread::current().id()));
            if !quiet {
                reporting(info);
            }
        }));
    });
    let me = thread::current().id();
    QUIET.lock().unwrap().push(me);
    let result = panic::catch_unwind(f);
    QUIET.lock().unwrap().retain(|id| *id != me);
    result
}

/// What `gpgconf --list-dirs what` answers for the `GnuPG` home `home`: `agent-socket`,
/// `agent-extra-socket`, `socketdir`, ...
///
/// Where the sockets of a home are is `GnuPG`'s decision, not the home's: when
/// `/run/user/<uid>/gnupg` exists, the sockets of a home that is not the default one go to
/// `/run/user/<uid>/gnupg/d.<hash of the home>`, which `gpgconf` creates on the way. Without it
/// they go to the home itself. A test takes every socket path from here, never from the home.
pub fn gpgconf_dir(home: &Path, what: &str) -> PathBuf {
    let out = command("gpgconf")
        .env("GNUPGHOME", home)
        .args(["--list-dirs", what])
        .bounded_output()
        .unwrap();
    assert!(
        out.status.success(),
        "gpgconf --list-dirs {what}: {}",
        text(&out.stderr)
    );
    text(&out.stdout).trim_end().into()
}

/// Removes the socket directory `GnuPG` made for `home` outside the home, so that a run leaves
/// nothing in `/run/user/<uid>/gnupg`. A socket directory that is the home itself (or inside
/// it) goes with the home, and a directory that is not one `GnuPG` named after a home
/// (`d.<hash>`) is never touched. It ends no agent: whoever started one ends it first.
pub fn discard_socket_dir(home: &Path) {
    let dir = gpgconf_dir(home, "socketdir");
    let named_after_a_home = dir
        .file_name()
        .is_some_and(|name| name.as_encoded_bytes().starts_with(b"d."));
    if named_after_a_home && !dir.starts_with(home) {
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// [`discard_socket_dir`] when dropped.
pub struct SocketDirGuard(PathBuf);

impl SocketDirGuard {
    pub fn new(home: &Path) -> Self {
        Self(home.to_path_buf())
    }
}

impl Drop for SocketDirGuard {
    fn drop(&mut self) {
        discard_socket_dir(&self.0);
    }
}

/// What a client writes, collected while it runs, so that a client that never ends can still
/// be reported.
struct Capture {
    bytes: Arc<Mutex<Vec<u8>>>,
    reader: JoinHandle<()>,
}

impl Capture {
    fn start(mut source: impl Read + Send + 'static) -> Self {
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&bytes);
        let reader = thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = source.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&chunk[..n]);
            }
        });
        Self { bytes, reader }
    }

    fn closed(&self) -> bool {
        self.reader.is_finished()
    }

    /// Everything written so far, once the writer closed or `until` passed.
    fn take(self, until: Instant) -> Vec<u8> {
        while !self.closed() && Instant::now() < until {
            thread::sleep(Duration::from_millis(5));
        }
        self.bytes.lock().unwrap().clone()
    }
}

/// What the capture holds, or nothing for an output that was not piped.
fn written(capture: Option<Capture>, until: Instant) -> Vec<u8> {
    capture.map_or_else(Vec::new, |capture| capture.take(until))
}

/// Kills the client and everything it started in its session.
fn kill(child: &mut Child) {
    if let Ok(pid) = i32::try_from(child.id()) {
        // SAFETY: `kill` takes two integers; a negative pid names the process group.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// What `child` wrote, once it ended and closed its output: like [`Child::wait_with_output`], a
/// program it left running with the output open is waited for. A child that does not get there
/// within `deadline` from now is killed with everything it started, and the test fails with
/// what it wrote so far.
fn collect(mut child: Child, program: &str, deadline: Duration) -> io::Result<Output> {
    let started = Instant::now();
    let stdout = child.stdout.take().map(Capture::start);
    let stderr = child.stderr.take().map(Capture::start);
    // `wait_with_output` closes the standard input at once; so does this.
    drop(child.stdin.take());
    let mut status = None;
    loop {
        if status.is_none() {
            status = child.try_wait()?;
        }
        let closed = stdout.as_ref().is_none_or(Capture::closed)
            && stderr.as_ref().is_none_or(Capture::closed);
        if let (Some(status), true) = (status, closed) {
            let until = Instant::now();
            return Ok(Output {
                status,
                stdout: written(stdout, until),
                stderr: written(stderr, until),
            });
        }
        if started.elapsed() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    kill(&mut child);
    let until = Instant::now() + DRAIN;
    panic!(
        "{program} did not finish within {deadline:?} (a client must never wait for a person); \
         killed.\nstdout:\n{}\nstderr:\n{}",
        text(&written(stdout, until)),
        text(&written(stderr, until)),
    );
}

/// `output` and `status` of a [`Command`] with a deadline: a client that runs past it is killed
/// and the test fails, instead of the run hanging.
pub trait Bounded {
    /// [`Command::output`] with `input` on the standard input (when not empty), failing the
    /// test after `deadline` with what the client wrote. A client that reads a password reads
    /// it from `input`.
    fn output_fed_within(&mut self, input: &[u8], deadline: Duration) -> io::Result<Output>;

    /// [`Command::status`], failing the test after `deadline`.
    fn status_within(&mut self, deadline: Duration) -> io::Result<ExitStatus>;

    /// [`Command::output`] with the [`DEADLINE`].
    fn bounded_output(&mut self) -> io::Result<Output> {
        self.output_fed_within(&[], DEADLINE)
    }

    /// [`Command::output`] with `input` on the standard input and the [`DEADLINE`].
    fn bounded_output_fed(&mut self, input: &[u8]) -> io::Result<Output> {
        self.output_fed_within(input, DEADLINE)
    }

    /// [`Command::status`] with the [`DEADLINE`].
    fn bounded_status(&mut self) -> io::Result<ExitStatus> {
        self.status_within(DEADLINE)
    }
}

impl Bounded for Command {
    fn output_fed_within(&mut self, input: &[u8], deadline: Duration) -> io::Result<Output> {
        let program = self.get_program().display().to_string();
        self.stdout(Stdio::piped()).stderr(Stdio::piped());
        if !input.is_empty() {
            self.stdin(Stdio::piped());
        }
        let mut child = self.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            // The input is a few bytes, which the pipe takes whole. A client that stops
            // reading early is not an error of the test.
            let _ = io::Write::write_all(&mut stdin, input);
        }
        collect(child, &program, deadline)
    }

    fn status_within(&mut self, deadline: Duration) -> io::Result<ExitStatus> {
        let program = self.get_program().display().to_string();
        let started = Instant::now();
        let mut child = self.spawn()?;
        while started.elapsed() < deadline {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            thread::sleep(Duration::from_millis(5));
        }
        kill(&mut child);
        panic!(
            "{program} did not finish within {deadline:?} (a client must never wait for a \
             person); killed."
        );
    }
}

/// `wait_with_output` of a spawned client with a deadline.
pub trait BoundedChild {
    /// [`Child::wait_with_output`], failing the test after `deadline` with what the client wrote.
    fn wait_output_within(self, deadline: Duration) -> io::Result<Output>;

    /// [`BoundedChild::wait_output_within`] with the [`DEADLINE`].
    fn wait_output_bounded(self) -> io::Result<Output>
    where
        Self: Sized,
    {
        self.wait_output_within(DEADLINE)
    }
}

impl BoundedChild for Child {
    fn wait_output_within(self, deadline: Duration) -> io::Result<Output> {
        let program = format!("the client with pid {}", self.id());
        collect(self, &program, deadline)
    }
}
