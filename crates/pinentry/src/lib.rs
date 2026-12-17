//! Pinentry for `gpg-agent`: the Assuan side.
//!
//! [`Prompter`] answers the agent's `GETPIN`, `CONFIRM` and `MESSAGE` by asking a
//! [`PromptProvider`]. The real provider is the X11 dialog; a test supplies a scripted one.
//!
//! Behind the Gate, the first dialog for a key also takes the **Access PIN**. The pinentry hands
//! it to the Gate over the control socket ([`PendingPinSink`]) before it returns the passphrase to
//! the agent; if the Gate does not take it, the agent gets an error and nothing is unlocked. The
//! PIN is tied to the keygrip the agent names with `SETKEYINFO`: `n/<keygrip>` for a request on
//! the standard socket, `s/<keygrip>` for an ssh signature.
//!
//! What the agent sends is untrusted text: it is shown, labelled as untrusted, and never decides
//! where the dialog appears. The display comes from this process's own environment only, so a
//! client cannot send the dialog (and the passphrase) to another X server.

#![forbid(unsafe_code)]

use std::io::{BufRead, Write};

use sereno_assuan::{
    Code, Error, ErrorCode, PinentryHandler, PinentryInfo, PinentryRequest, PinentryServer, Source,
};
use sereno_control::Keygrip;
use sereno_dialog::{Answer, Field, Form, InfoKind, PromptError, PromptProvider};
use sereno_secmem::SecretBuf;

pub mod pin_prompt;
#[cfg(feature = "scripted-provider")]
pub mod scripted;

/// Where the pending Access PIN goes. The Gate's control socket is the real one.
pub trait PendingPinSink {
    /// Hands the PIN for `keygrip` over. An error means the Gate did not take it.
    fn send(&mut self, keygrip: &Keygrip, pin: &[u8]) -> Result<(), sereno_control::SendError>;
    /// Tells the Gate that the user pasted text into the passphrase field for `keygrip`. Only the
    /// fact is sent. The Gate writes it to its audit log; an error does not stop the unlock.
    fn pasted(&mut self, _keygrip: &Keygrip) -> Result<(), sereno_control::SendError> {
        Ok(())
    }
    /// Optional startup phrase, fetched over the authenticated control channel.
    fn verification_phrase(&mut self) -> std::io::Result<Option<SecretBuf>> {
        Ok(None)
    }
    /// Fetch Gate-derived information for this authenticated pinentry.
    fn context(
        &mut self,
        _keygrip: &Keygrip,
    ) -> std::io::Result<Option<sereno_control::DialogContext>> {
        Ok(None)
    }
}

/// The Gate's control socket.
#[derive(Debug, Clone)]
pub struct ControlSocket(pub std::path::PathBuf);

impl PendingPinSink for ControlSocket {
    fn verification_phrase(&mut self) -> std::io::Result<Option<SecretBuf>> {
        sereno_control::request_phrase(&self.0)
    }

    fn context(
        &mut self,
        keygrip: &Keygrip,
    ) -> std::io::Result<Option<sereno_control::DialogContext>> {
        sereno_control::request_context(&self.0, keygrip).map(Some)
    }
    fn send(&mut self, keygrip: &Keygrip, pin: &[u8]) -> Result<(), sereno_control::SendError> {
        sereno_control::send_pending_pin(&self.0, keygrip, pin)
    }

    fn pasted(&mut self, keygrip: &Keygrip) -> Result<(), sereno_control::SendError> {
        sereno_control::send_paste_notice(&self.0, keygrip)
    }
}

/// A passphrase in locked memory, as the Assuan server wants to read it.
pub struct Passphrase(SecretBuf);

impl AsRef<[u8]> for Passphrase {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// A writer straight onto standard output with no buffer in between: a passphrase or a PIN passes
/// through here, and a buffer would keep a copy that nothing wipes.
#[derive(Debug, Clone, Copy)]
pub struct Stdout;

impl Write for Stdout {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(rustix::io::write(rustix::stdio::stdout(), buf)?)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The prompt a request asks for when the agent gives none.
const DEFAULT_PROMPT: &str = "Passphrase:";
/// Longest field caption taken from the agent.
const MAX_PROMPT_CHARS: usize = 60;

/// Turns the agent's requests into questions for a [`PromptProvider`].
pub struct Prompter<P> {
    provider: P,
    control: Option<Box<dyn PendingPinSink>>,
}

impl<P: PromptProvider> Prompter<P> {
    /// A handler that asks `provider` for a passphrase only.
    pub fn new(provider: P) -> Self {
        Self {
            provider,
            control: None,
        }
    }

    fn verified_form(&mut self, mut form: Form) -> Result<Form, ErrorCode> {
        if let Some(control) = &mut self.control {
            form.verification_phrase = control
                .verification_phrase()
                .map_err(|_| ErrorCode::new(Source::PINENTRY, Code::PIN_ENTRY))?
                .map(std::sync::Arc::new);
        }
        Ok(form)
    }

    /// Also asks for the Access PIN and sends it to `sink`.
    #[must_use]
    pub fn with_control(mut self, sink: impl PendingPinSink + 'static) -> Self {
        self.control = Some(Box::new(sink));
        self
    }
}

/// The key the agent named with `SETKEYINFO n/<keygrip>`, or `s/<keygrip>` for an ssh signature.
fn key_info_grip(request: &PinentryRequest) -> Option<Keygrip> {
    request
        .key_info
        .as_deref()
        .and_then(|info| info.split_once('/'))
        .and_then(|(_, grip)| Keygrip::parse(grip.as_bytes()))
}

/// The text the agent describes the request with, and the key it names, as dialog information.
fn base_form(mut form: Form, request: &PinentryRequest) -> Form {
    if let Some(grip) = request
        .key_info
        .as_deref()
        .and_then(|info| info.split_once('/'))
        .map(|(_, grip)| grip)
        .filter(|grip| !grip.is_empty())
    {
        form = form.with_info(
            InfoKind::Key,
            format!("keygrip {}", sereno_control::display_text(grip)),
        );
    }
    if let Some(description) = request.description.as_deref().filter(|d| !d.is_empty()) {
        form = form.with_info(
            InfoKind::UntrustedText,
            sereno_control::display_text(description),
        );
    }
    if let Some(error) = request.error.as_deref().filter(|e| !e.is_empty()) {
        form = form.with_error(sereno_control::display_text(error));
    }
    form
}

/// The dialog line that says which Socket a request came through.
#[must_use]
pub fn socket_line(socket: sereno_control::SocketKind) -> String {
    format!("Socket: {}", socket.describe())
}

/// Both helper dialogs use the same labelled, bounded Gate context.
#[must_use]
pub fn context_form(mut form: Form, context: &sereno_control::DialogContext) -> Form {
    form = form
        .with_info(
            InfoKind::Requester,
            sereno_control::display_text(&context.requester),
        )
        .with_info(InfoKind::Key, socket_line(context.socket))
        .with_info(
            InfoKind::Key,
            format!(
                "Operation: {}",
                sereno_control::display_text(&context.operation)
            ),
        )
        .with_info(
            InfoKind::Key,
            format!("User ID: {}", sereno_control::display_text(&context.uid)),
        )
        .with_info(
            InfoKind::Key,
            format!(
                "Fingerprint: {}",
                sereno_control::display_text(&context.fingerprint)
            ),
        )
        .with_info(
            InfoKind::CacheTime,
            sereno_control::display_text(&context.cache),
        );
    if context.weak {
        form = form.with_info(InfoKind::Notice,
            "Warning: weak identity. The parent chain could not be verified; only the connecting program is shown.");
    }
    if !context.description.is_empty() {
        form = form.with_info(
            InfoKind::UntrustedText,
            sereno_control::display_text(&context.description),
        );
    }
    form
}

/// Why the dialog asks for a PIN.
const PIN_NOTICE: &str =
    "Choose an Access PIN. Any other program that uses this key must enter it.";

fn passphrase_form(request: &PinentryRequest, with_pin: bool) -> Form {
    let label = request
        .prompt
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map_or_else(
            || DEFAULT_PROMPT.to_owned(),
            |p| {
                sereno_control::display_text(p)
                    .chars()
                    .take(MAX_PROMPT_CHARS)
                    .collect()
            },
        );
    let mut fields = vec![Field::passphrase(label)];
    if with_pin {
        fields.push(Field::access_pin(format!(
            "Access PIN ({} digits):",
            sereno_control::PIN_LEN
        )));
    }
    let form = base_form(Form::secrets(fields), request);
    if with_pin {
        form.with_info(InfoKind::Notice, PIN_NOTICE)
    } else {
        form
    }
}

/// The error the agent gets for a question that was not answered.
///
/// A timeout is a cancel: the agent then fails the request cleanly instead of counting a wrong
/// passphrase.
#[must_use]
pub fn error_code(error: &PromptError) -> ErrorCode {
    let pinentry = |code| ErrorCode::new(Source::PINENTRY, code);
    match error {
        PromptError::Cancelled | PromptError::TimedOut => ErrorCode::PINENTRY_CANCELED,
        PromptError::NotConfirmed => ErrorCode::PINENTRY_NOT_CONFIRMED,
        PromptError::WaylandOnly => pinentry(Code::NOT_SUPPORTED),
        PromptError::NoDisplay => pinentry(Code::NO_PIN_ENTRY),
        PromptError::Connect(_)
        | PromptError::GrabFailed(_)
        | PromptError::Unsupported(_)
        | PromptError::Failed(_)
        | _ => pinentry(Code::PIN_ENTRY),
    }
}

impl<P: PromptProvider> PinentryHandler for Prompter<P> {
    type Secret = Passphrase;

    fn get_pin(&mut self, request: &PinentryRequest) -> Result<Passphrase, ErrorCode> {
        // Setting a new passphrase is not what this program is for; it never gets this far
        // behind the Gate, and an unlock dialog must not pose as one.
        if request.repeat.is_some() {
            return Err(ErrorCode::new(Source::PINENTRY, Code::NOT_SUPPORTED));
        }
        // Behind the Gate every key unlock carries a PIN. Without the key the PIN cannot be tied
        // to anything, and an unlock the Gate cannot protect must not happen.
        let keygrip = key_info_grip(request);
        if self.control.is_some() && keygrip.is_none() {
            return Err(ErrorCode::new(Source::PINENTRY, Code::NOT_SUPPORTED));
        }
        let with_pin = self.control.is_some();
        let context = match (self.control.as_mut(), keygrip.as_ref()) {
            (Some(sink), Some(grip)) => sink
                .context(grip)
                .map_err(|_| ErrorCode::new(Source::PINENTRY, Code::PIN_ENTRY))?,
            _ => None,
        };
        let mut form = passphrase_form(request, with_pin);
        if let Some(mut context) = context {
            // Gate metadata first; agent SETDESC stays in its own untrusted block below.
            context.description.clear();
            let mut info = context_form(Form::message(), &context).info;
            info.append(&mut form.info);
            form.info = info;
        }
        let form = self.verified_form(form)?;
        let answer = self.provider.ask(&form);
        let (mut secrets, pasted) = match answer {
            Ok(Answer::Secrets { secrets, pasted })
                if secrets.len() == 1 + usize::from(with_pin) =>
            {
                (secrets, pasted)
            }
            Ok(_) => return Err(ErrorCode::new(Source::PINENTRY, Code::PIN_ENTRY)),
            Err(e) => return Err(error_code(&e)),
        };
        if pasted && let (Some(sink), Some(keygrip)) = (self.control.as_mut(), keygrip.as_ref()) {
            // The audit trail is best effort: a notice that does not arrive must not lose the
            // passphrase the user just typed.
            if let Err(e) = sink.pasted(keygrip) {
                eprintln!("sereno-pinentry: the Gate did not take the paste notice: {e}");
            }
        }
        if let (Some(sink), Some(keygrip)) = (self.control.as_mut(), keygrip) {
            let pin = secrets
                .pop()
                .ok_or(ErrorCode::new(Source::PINENTRY, Code::PIN_ENTRY))?;
            sink.send(&keygrip, pin.as_bytes()).map_err(|e| {
                // Nothing secret in the text. The agent only learns that the dialog failed.
                eprintln!("sereno-pinentry: the Access PIN did not reach the Gate: {e}");
                ErrorCode::new(Source::PINENTRY, Code::PIN_ENTRY)
            })?;
        }
        secrets
            .pop()
            .map(Passphrase)
            .ok_or(ErrorCode::new(Source::PINENTRY, Code::PIN_ENTRY))
    }

    fn confirm(&mut self, request: &PinentryRequest, one_button: bool) -> Result<(), ErrorCode> {
        let form = base_form(
            if one_button {
                Form::message()
            } else {
                Form::confirm()
            },
            request,
        );
        let form = self.verified_form(form)?;
        self.provider
            .ask(&form)
            .map(|_| ())
            .map_err(|e| error_code(&e))
    }

    fn message(&mut self, request: &PinentryRequest) -> Result<(), ErrorCode> {
        let form = self.verified_form(base_form(Form::message(), request))?;
        self.provider
            .ask(&form)
            .map(|_| ())
            .map_err(|e| error_code(&e))
    }
}

/// Serves one Assuan session on `input` and `output`.
///
/// `output` should not buffer: a passphrase is written to it.
///
/// # Errors
/// Fails when the stream breaks or the peer sends a truncated line.
pub fn serve<R: BufRead, W: Write, P: PromptProvider>(
    input: R,
    output: W,
    provider: P,
) -> Result<(), Error> {
    serve_with(input, output, Prompter::new(provider))
}

/// Like [`serve`], with a prompter that may also take the Access PIN.
///
/// # Errors
/// Fails when the stream breaks or the peer sends a truncated line.
pub fn serve_with<R: BufRead, W: Write, P: PromptProvider>(
    input: R,
    output: W,
    prompter: Prompter<P>,
) -> Result<(), Error> {
    let info = PinentryInfo {
        flavor: "sereno".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        pid: std::process::id(),
    };
    PinentryServer::new(input, output, info, prompter).run()
}
