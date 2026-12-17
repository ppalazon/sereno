//! The PIN prompt helper the Gate starts when a different program wants a cached key.
//!
//! The helper shows one dialog with one field for the Access PIN. Each PIN the user submits goes to
//! standard output, as its digits and a newline. The helper holds no key and no PIN to compare
//! with: the Gate compares, and answers each PIN with a nonsecret verdict line on standard input
//! ([`sereno_control::PinVerdict`]). On a wrong PIN the same window stays open, shows how many attempts
//! are left and waits for the next PIN. Any other verdict closes the window. See
//! `sereno_gate::HelperPrompter` for the contract from the Gate's side.
//!
//! Anything but a verdict on standard input, and the end of the input, fail closed: the window
//! closes and the helper exits with status 3.
//!
//! Exit status: 0 the Gate ended the prompt (PIN accepted, or the Lockout), 1 cancelled, 2 timed
//! out, 3 failure.

use std::io::{BufRead, Write};
use std::time::Duration;

use sereno_control::{Keygrip, PIN_LEN, PinVerdict, SocketKind, parse_dialog_timeout};
use sereno_dialog::{Answer, Field, Form, InfoKind, PromptError, PromptProvider, Review};

/// What the Gate tells the helper. All of it is shown to the user and none of it decides anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arguments {
    /// `sign`, `decrypt` or `authenticate`.
    pub operation: String,
    /// The Socket the request came through.
    pub socket: SocketKind,
    /// The Requester and its parents, as text.
    pub requester: String,
    /// The Requester's identity is weak: its parent chain was broken.
    pub weak: bool,
    /// The key.
    pub keygrip: Keygrip,
    /// Private stdin carries the startup phrase, not command-line text.
    pub verification_phrase_stdin: bool,
    /// Phrase in locked storage, populated by the binary before prompting.
    pub verification_phrase: Option<std::sync::Arc<sereno_secmem::SecretBuf>>,
    /// How long the dialog waits for the user. `None`: the dialog's own default.
    pub timeout: Option<Duration>,
}

/// How the helper ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// The Gate gave its last verdict: the PIN was right, or the wrong one caused the Lockout.
    Answered = 0,
    /// The user cancelled.
    Cancelled = 1,
    /// Nobody answered in time.
    TimedOut = 2,
    /// Anything else.
    Failed = 3,
}

/// Reads the command line (without the program name).
pub fn parse_arguments(args: impl IntoIterator<Item = String>) -> Result<Arguments, String> {
    let mut operation = None;
    let mut socket = None;
    let mut requester = None;
    let mut keygrip = None;
    let mut timeout = None;
    let mut weak = false;
    let mut verification_phrase_stdin = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "--operation" => operation = Some(value("--operation")?),
            "--socket" => {
                socket = Some(
                    SocketKind::parse(&value("--socket")?)
                        .ok_or("--socket is openpgp, extra, browser or ssh")?,
                );
            }
            "--requester" => requester = Some(value("--requester")?),
            "--keygrip" => keygrip = Some(value("--keygrip")?),
            "--timeout" => {
                timeout = Some(
                    parse_dialog_timeout(&value("--timeout")?)
                        .ok_or("--timeout is a number of seconds, at least 1")?,
                );
            }
            "--weak" => weak = true,
            "--verification-phrase-stdin" => verification_phrase_stdin = true,
            other => return Err(format!("unexpected argument {other}")),
        }
    }
    let operation = operation.ok_or("--operation is required")?;
    if !matches!(operation.as_str(), "sign" | "decrypt" | "authenticate") {
        return Err("--operation is sign, decrypt or authenticate".to_owned());
    }
    Ok(Arguments {
        operation,
        socket: socket.ok_or("--socket is required")?,
        verification_phrase_stdin,
        verification_phrase: None,
        requester: requester.ok_or("--requester is required")?,
        weak,
        keygrip: keygrip
            .and_then(|grip| Keygrip::parse(grip.as_bytes()))
            .ok_or("--keygrip is a 40 digit hex keygrip")?,
        timeout,
    })
}

/// The dialog: the Requester and the key, and one PIN field.
#[must_use]
pub fn form(arguments: &Arguments) -> Form {
    let verb = match arguments.operation.as_str() {
        "sign" => "sign with",
        "authenticate" => "authenticate (ssh) with",
        _ => "decrypt with",
    };
    let mut form = Form::secrets(vec![Field::access_pin("Access PIN:")])
        .with_info(
            InfoKind::Requester,
            sereno_control::display_text(&arguments.requester),
        )
        .with_info(
            InfoKind::Key,
            format!("{verb} the key with keygrip {}", arguments.keygrip),
        )
        .with_info(InfoKind::Key, crate::socket_line(arguments.socket));
    if arguments.weak {
        form = form.with_info(
            InfoKind::Notice,
            "Warning: the parent chain of this program could not be read. Only the program that \
             connected is shown.",
        );
    }
    form.verification_phrase
        .clone_from(&arguments.verification_phrase);
    form
}

/// Asks the question. Every PIN goes to `out` (which must not buffer) and the Gate's verdict
/// comes back on `verdicts`.
pub fn run(
    arguments: &Arguments,
    provider: &mut impl PromptProvider,
    out: &mut impl Write,
    verdicts: &mut impl BufRead,
) -> Exit {
    run_with_context(arguments, None, provider, out, verdicts)
}

/// The text under the PIN field after a wrong PIN.
fn wrong_pin_text(attempts_left: u8) -> String {
    let attempts = if attempts_left == 1 {
        "attempt"
    } else {
        "attempts"
    };
    format!("Wrong Access PIN. {attempts_left} {attempts} left.")
}

/// Like `run`, with nonsecret information read from the Gate's stdin pipe.
pub fn run_with_context(
    arguments: &Arguments,
    context: Option<&sereno_control::DialogContext>,
    provider: &mut impl PromptProvider,
    out: &mut impl Write,
    verdicts: &mut impl BufRead,
) -> Exit {
    let form = context.map_or_else(
        || form(arguments),
        |context| {
            let mut form = crate::context_form(
                Form::secrets(vec![Field::access_pin("Access PIN:")]),
                context,
            );
            form.verification_phrase
                .clone_from(&arguments.verification_phrase);
            form
        },
    );
    // How the Gate ended the prompt. Unset when the dialog ended some other way.
    let mut settled: Option<Exit> = None;
    let result = provider.ask_until(&form, &mut |answer| {
        let Answer::Secrets { secrets, .. } = answer else {
            settled = Some(Exit::Failed);
            return Review::Done;
        };
        let [pin] = secrets.as_slice() else {
            settled = Some(Exit::Failed);
            return Review::Done;
        };
        // Newline framing needs digits only; the PIN field allows nothing else.
        if pin.as_bytes().len() != PIN_LEN || !pin.as_bytes().iter().all(u8::is_ascii_digit) {
            settled = Some(Exit::Failed);
            return Review::Done;
        }
        // One write, so the Gate sees the whole PIN at once. The copy is a secret: it is wiped.
        let mut line = [0u8; PIN_LEN + 1];
        for (slot, byte) in line.iter_mut().zip(pin.as_bytes().iter().chain(b"\n")) {
            *slot = *byte;
        }
        let sent = out.write_all(&line);
        sereno_secmem::wipe(&mut line);
        if sent.is_err() {
            settled = Some(Exit::Failed);
            return Review::Done;
        }
        match PinVerdict::read_from(verdicts) {
            Ok(PinVerdict::Accepted | PinVerdict::LockedOut) => {
                settled = Some(Exit::Answered);
                Review::Done
            }
            Ok(PinVerdict::Wrong { attempts_left }) => Review::Retry(wrong_pin_text(attempts_left)),
            Ok(PinVerdict::Closed) | Err(_) => {
                settled = Some(Exit::Failed);
                Review::Done
            }
        }
    });
    match result {
        Ok(_) => settled.unwrap_or(Exit::Failed),
        Err(PromptError::Cancelled) => Exit::Cancelled,
        Err(PromptError::TimedOut) => Exit::TimedOut,
        Err(_) => Exit::Failed,
    }
}
