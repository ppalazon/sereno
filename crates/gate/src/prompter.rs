//! The PIN prompt helper: a separate process that asks for the Access PIN.
//!
//! The Gate never draws a window. It starts the helper (`sereno-pin-prompt`), which shows the dialog
//! and writes each PIN the user types to its standard output, a pipe the Gate reads. The Gate does
//! the comparison and answers each PIN with a nonsecret verdict on the helper's standard input.
//! A bug in the X11 code of the helper therefore reaches a process that holds no PIN and no key,
//! and that can be confined by a syscall filter.
//!
//! # The helper's contract
//!
//! ```text
//! sereno-pin-prompt --operation sign|decrypt|authenticate --socket openpgp|extra|browser|ssh
//!                --requester TEXT [--weak] --keygrip KEYGRIP
//!                [--timeout SECONDS]
//! ```
//!
//! - The environment is empty except `DISPLAY` and `XAUTHORITY`, taken from the Gate's own
//!   configuration.
//! - Standard input is a pipe from the Gate. First come the frames the arguments announce (the
//!   dialog context, the Verification Phrase), then one verdict line per PIN.
//! - A PIN goes to standard output as its four digits and a newline, in one write. The helper
//!   sends the next PIN only after the verdict on the previous one.
//! - The verdict is [`PinVerdict`]: `accepted`, `wrong N` (N attempts left), `locked-out` or
//!   `closed`. On `wrong N` the helper keeps the same window open, shows the attempts left, empties
//!   the field and waits for the next PIN. Any other verdict closes the window and the helper exits
//!   with status 0 (`closed`: status 3).
//! - Anything that is not a verdict, and the end of the pipe, make the helper fail closed (status
//!   3). Anything on standard output that is not a PIN line fails the prompt.
//! - Status 1: the user cancelled. Status 2: nobody answered for the dialog timeout. Anything else
//!   is a failure. Wrong PINs before a cancel or timeout stay counted: the Gate counted them.
//! - `--timeout` is the dialog timeout in whole seconds, set from the Gate's configuration. It
//!   starts again after each wrong PIN. The helper without it uses its own default.
//! - Everything in the arguments is shown to the user and decides nothing.

use std::ffi::OsString;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::{ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec};
use sereno_control::{PIN_LEN, PinVerdict};
use sereno_secmem::SecretBuf;

use crate::DisplayEnv;
use crate::access::{PinPromptError, PinPrompter, PinRequest};

/// How long the Gate waits for the helper beyond its dialog timeout. The helper's own timeout
/// comes first; this only catches a helper that hangs.
const GRACE: Duration = Duration::from_secs(30);
/// How long a helper may take to close its window and exit after the Gate's last verdict.
const CLOSE_GRACE: Duration = Duration::from_secs(5);
/// The most output accepted in a line before its newline: an Access PIN has four digits.
const MAX_OUTPUT: usize = 16;

/// Runs the PIN prompt helper program.
#[derive(Debug, Clone)]
pub struct HelperPrompter {
    program: PathBuf,
    display: DisplayEnv,
    phrase: Option<Arc<SecretBuf>>,
    dialog_timeout: Duration,
    /// How long to wait for the helper's next PIN or its end. `None`: the dialog timeout and a
    /// grace period. It starts again after each wrong PIN.
    timeout: Option<Duration>,
    env: Vec<(OsString, OsString)>,
}

impl HelperPrompter {
    /// A prompter that runs `program` on `display`.
    #[must_use]
    pub fn new(program: impl Into<PathBuf>, display: DisplayEnv) -> Self {
        Self {
            program: program.into(),
            display,
            phrase: None,
            dialog_timeout: sereno_control::DEFAULT_DIALOG_TIMEOUT,
            timeout: None,
            env: Vec::new(),
        }
    }

    /// Supplies the phrase over the helper's private stdin pipe, never argv or environment.
    #[must_use]
    pub fn with_verification_phrase(mut self, phrase: Option<Arc<SecretBuf>>) -> Self {
        self.phrase = phrase;
        self
    }

    /// How long the helper's dialog waits for the user, in whole seconds (a fraction is rounded
    /// up, zero becomes one second). The Gate waits a little longer than that for the helper
    /// itself, unless [`with_timeout`](Self::with_timeout) says otherwise.
    #[must_use]
    pub fn with_dialog_timeout(mut self, timeout: Duration) -> Self {
        let seconds = timeout.as_secs() + u64::from(timeout.subsec_nanos() > 0);
        self.dialog_timeout = Duration::from_secs(seconds.max(1));
        self
    }

    /// How long to wait for the helper's next PIN or its end before it is killed. The time starts
    /// again after each wrong PIN.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    fn wait_limit(&self) -> Duration {
        self.timeout
            .unwrap_or_else(|| self.dialog_timeout.saturating_add(GRACE))
    }

    /// Adds a variable to the helper's environment. The Gate binary never calls this; it is the
    /// way a test hands a scripted helper its script.
    #[must_use]
    pub fn with_env(mut self, key: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    fn command(&self, request: &PinRequest<'_>) -> Command {
        let mut command = Command::new(&self.program);
        command
            .env_clear()
            .args(["--operation", request.operation.as_str()])
            .args(["--socket", request.socket.as_str()])
            .arg("--requester")
            .arg(request.requester.describe());
        if request.requester.is_weak() {
            command.arg("--weak");
        }
        command.arg("--keygrip").arg(request.keygrip.as_str());
        if request.context.is_some() {
            command.arg("--context-stdin");
        }
        command
            .arg("--timeout")
            .arg(self.dialog_timeout.as_secs().to_string());
        if let Some(display) = self.display.display() {
            command.env("DISPLAY", display);
        }
        if let Some(xauthority) = self.display.xauthority() {
            command.env("XAUTHORITY", xauthority);
        }
        command.envs(self.env.iter().map(|(k, v)| (k, v)));
        if self.phrase.is_some() {
            command.arg("--verification-phrase-stdin");
        }
        // The pipe also carries the verdicts, so there is always one.
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        command
    }
}

/// How a conversation with the helper ended, short of an error.
enum Ended {
    /// The Gate sent its last verdict (accepted, Lockout or closed).
    Verdict,
    /// The helper closed its output without that: it ended by itself, and its exit status says why.
    Output,
}

impl PinPrompter for HelperPrompter {
    fn ask(
        &self,
        request: &PinRequest<'_>,
        judge: &mut dyn FnMut(&SecretBuf) -> PinVerdict,
    ) -> Result<(), PinPromptError> {
        let failed = |what: &str, e: io::Error| PinPromptError::Failed(format!("{what}: {e}"));
        let mut child = self
            .command(request)
            .spawn()
            .map_err(|e| failed("cannot start the PIN prompt helper", e))?;
        let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill().and_then(|()| child.wait());
            return Err(PinPromptError::Failed("no pipe to the helper".to_owned()));
        };
        // The helper reads the context first (when present), then the phrase (when present).
        let sent = (|| {
            if let Some(context) = request.context {
                context
                    .write_to(&mut stdin)
                    .map_err(|e| failed("cannot send dialog context", e))?;
            }
            if self.phrase.is_some() {
                sereno_control::write_phrase(&mut stdin, self.phrase.as_deref())
                    .map_err(|e| failed("cannot send Verification Phrase", e))?;
            }
            Ok(())
        })();
        let outcome = sent.and_then(|()| self.converse(&mut stdout, &mut stdin, judge));
        // Whatever happened, the helper must be gone and reaped.
        match outcome {
            Ok(Ended::Verdict) => {
                // The Gate has its answer; the helper's own exit no longer matters. A helper that
                // already exited is reaped, one that lingers is not waited for.
                drop(stdin);
                let _ = child.kill();
                let _ = child.wait();
                Ok(())
            }
            Ok(Ended::Output) => {
                drop(stdin);
                match child.wait() {
                    Ok(status) if status.success() => Err(PinPromptError::Failed(
                        "the PIN prompt helper ended without a final verdict".to_owned(),
                    )),
                    Ok(status) => Err(exit_error(status)),
                    Err(e) => Err(failed("cannot wait for the PIN prompt helper", e)),
                }
            }
            Err(e) => {
                drop(stdin);
                let _ = child.kill().and_then(|()| child.wait());
                Err(e)
            }
        }
    }
}

impl HelperPrompter {
    /// Reads the PINs the helper sends and answers each with the verdict of `judge`, until the
    /// verdict ends the prompt or the helper closes its output.
    fn converse(
        &self,
        stdout: &mut ChildStdout,
        stdin: &mut ChildStdin,
        judge: &mut dyn FnMut(&SecretBuf) -> PinVerdict,
    ) -> Result<Ended, PinPromptError> {
        let mut closing = false;
        let mut deadline = Instant::now() + self.wait_limit();
        loop {
            let line = match Self::read_pin(stdout, deadline) {
                Ok(line) => line,
                // After the last verdict only the helper's exit is awaited, and nothing else
                // can change the outcome.
                Err(_) if closing => return Ok(Ended::Verdict),
                Err(e) => return Err(e),
            };
            let Some(pin) = line else {
                return Ok(if closing {
                    Ended::Verdict
                } else {
                    Ended::Output
                });
            };
            if closing {
                // The helper has no business sending another PIN.
                return Ok(Ended::Verdict);
            }
            let verdict = judge(&pin);
            drop(pin);
            verdict.write_to(stdin).map_err(|e| {
                PinPromptError::Failed(format!("cannot send the verdict to the helper: {e}"))
            })?;
            if verdict.ends_prompt() {
                closing = true;
                deadline = Instant::now() + CLOSE_GRACE;
            } else {
                deadline = Instant::now() + self.wait_limit();
            }
        }
    }

    /// Reads one PIN line, up to `deadline`: four digits and a newline. `None`: the helper closed
    /// its output between two PINs.
    fn read_pin(
        stdout: &mut ChildStdout,
        deadline: Instant,
    ) -> Result<Option<SecretBuf>, PinPromptError> {
        let failed = |what: &str, e: io::Error| PinPromptError::Failed(format!("{what}: {e}"));
        let mut pin = SecretBuf::new(MAX_OUTPUT)
            .map_err(|e| PinPromptError::Failed(format!("no locked memory: {e}")))?;
        // The bytes pass through this stack array only; it is wiped after each read.
        let mut chunk = [0u8; MAX_OUTPUT + 1];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(PinPromptError::TimedOut);
            }
            let wait = Timespec {
                tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
                tv_nsec: i64::from(left.subsec_nanos()),
            };
            let mut polls = [PollFd::new(&*stdout, PollFlags::IN)];
            match rustix::event::poll(&mut polls, Some(&wait)) {
                Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                Ok(_) => {}
                Err(e) => return Err(failed("cannot wait for the helper", e.into())),
            }
            let read = stdout.read(&mut chunk);
            let step = match &read {
                Ok(0) => Ok(Chunk::End),
                Ok(n) => Self::take(chunk.get(..*n).unwrap_or_default(), &mut pin),
                Err(_) => Ok(Chunk::Partial),
            };
            sereno_secmem::wipe(&mut chunk);
            match (read, step?) {
                (Err(e), _) if e.kind() == io::ErrorKind::Interrupted => {}
                (Err(e), _) => return Err(failed("cannot read the helper's answer", e)),
                (Ok(_), Chunk::Partial) => {}
                (Ok(_), Chunk::End) if pin.as_bytes().is_empty() => return Ok(None),
                (Ok(_), Chunk::End) => {
                    return Err(PinPromptError::Failed(
                        "the helper ended in the middle of a PIN".to_owned(),
                    ));
                }
                (Ok(_), Chunk::Line) if pin.as_bytes().len() == PIN_LEN => return Ok(Some(pin)),
                (Ok(_), Chunk::Line) => {
                    return Err(PinPromptError::Failed(
                        "the helper wrote something that is not a PIN".to_owned(),
                    ));
                }
            }
        }
    }

    /// Adds what the helper just wrote to `pin`, up to the newline.
    fn take(bytes: &[u8], pin: &mut SecretBuf) -> Result<Chunk, PinPromptError> {
        let too_much = || PinPromptError::Failed("the helper wrote more than a PIN".to_owned());
        let end = bytes.iter().position(|&b| b == b'\n');
        // The helper waits for the verdict before it sends more: nothing follows the newline.
        if end.is_some_and(|end| end + 1 != bytes.len()) {
            return Err(too_much());
        }
        let digits = end.map_or(bytes, |end| bytes.get(..end).unwrap_or_default());
        pin.append(digits).map_err(|_| too_much())?;
        Ok(if end.is_some() {
            Chunk::Line
        } else {
            Chunk::Partial
        })
    }
}

/// What one read of the helper's output made of the PIN line.
enum Chunk {
    /// The output ended.
    End,
    /// Part of a line.
    Partial,
    /// The newline arrived: the line is complete.
    Line,
}

fn exit_error(status: ExitStatus) -> PinPromptError {
    match status.code() {
        Some(1) => PinPromptError::Cancelled,
        Some(2) => PinPromptError::TimedOut,
        _ => PinPromptError::Failed(format!("the PIN prompt helper ended with {status}")),
    }
}
