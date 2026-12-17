//! What a program asks the user, and the seam that answers it.
//!
//! A [`Form`] is everything a dialog shows: information lines, input fields and a mode. It holds
//! its Verification Phrase in locked memory. Answers also carry locked, zero-on-drop buffers.
//!
//! The same [`Form`] drives the real X11 window ([`crate::X11Provider`]) and scripted providers in
//! tests, so a caller never depends on how the question is shown.

use std::fmt;
use std::sync::Arc;

use sereno_secmem::SecretBuf;

/// Most characters a field accepts unless the field says otherwise.
pub const DEFAULT_MAX_CHARS: usize = 1024;

/// What an input field collects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// The key's passphrase.
    Passphrase,
    /// The four-digit Access PIN. Accepts digits only.
    AccessPin,
}

/// One masked input field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// What the field collects.
    pub kind: FieldKind,
    /// The caption above the box.
    pub label: String,
    /// The longest input, in characters.
    pub max_chars: usize,
    /// The shortest input the dialog accepts: Enter does not submit while a field is shorter.
    pub min_chars: usize,
}

impl Field {
    /// A passphrase field.
    pub fn passphrase(label: impl Into<String>) -> Self {
        Self {
            kind: FieldKind::Passphrase,
            label: label.into(),
            max_chars: DEFAULT_MAX_CHARS,
            min_chars: 0,
        }
    }

    /// An Access PIN field: digits only, exactly four.
    pub fn access_pin(label: impl Into<String>) -> Self {
        Self {
            kind: FieldKind::AccessPin,
            label: label.into(),
            max_chars: 4,
            min_chars: 4,
        }
    }

    pub(crate) const fn accepts(&self, c: char) -> bool {
        match self.kind {
            FieldKind::Passphrase => !c.is_control(),
            FieldKind::AccessPin => c.is_ascii_digit(),
        }
    }
}

/// What an information line says. The kind decides its caption and its style: text that the
/// program itself vouches for looks different from text that came from a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfoKind {
    /// The program that wants the key and its parent chain.
    Requester,
    /// The key and the operation, as the program resolved them.
    Key,
    /// How long the cache lasts.
    CacheTime,
    /// The user's own phrase that proves the dialog is genuine.
    VerificationPhrase,
    /// Text the agent passed on. Untrusted: a program can put anything in it.
    UntrustedText,
    /// A short notice from this program.
    Notice,
}

impl InfoKind {
    pub(crate) const fn caption(self) -> &'static str {
        match self {
            Self::Requester => "Requested by",
            Self::Key => "Key",
            Self::CacheTime => "Cache",
            Self::VerificationPhrase => "Verification phrase",
            Self::UntrustedText => "Agent text (untrusted; supplied by requesting program)",
            Self::Notice => "Notice",
        }
    }

    /// The most lines the dialog shows for this kind; the text is cut after that.
    pub(crate) const fn max_lines(self) -> usize {
        match self {
            Self::UntrustedText => 8,
            Self::Requester | Self::Key | Self::VerificationPhrase | Self::Notice => 3,
            Self::CacheTime => 1,
        }
    }
}

/// One captioned block of text above the fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoLine {
    /// What the text is.
    pub kind: InfoKind,
    /// The text. Control characters are shown as spaces; line feeds break lines.
    pub text: String,
}

impl InfoLine {
    /// A line of the given kind.
    pub fn new(kind: InfoKind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
        }
    }
}

/// What the dialog asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Collect the secrets of the form's fields. Enter submits, Escape cancels.
    Secrets,
    /// A yes/no question. Enter confirms, Escape declines.
    Confirm,
    /// A message. Enter acknowledges.
    Message,
}

/// A question for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    /// What the dialog asks for.
    pub mode: Mode,
    /// Information, top to bottom.
    pub info: Vec<InfoLine>,
    /// An error to show above the fields, for example after a wrong passphrase. Untrusted.
    pub error: Option<String>,
    /// Input fields, top to bottom. Empty unless `mode` is [`Mode::Secrets`].
    pub fields: Vec<Field>,
    /// Optional startup phrase, never included as plain text in Debug or information strings.
    pub verification_phrase: Option<Arc<SecretBuf>>,
}

impl Form {
    /// A form that collects the secrets of `fields`.
    #[must_use]
    pub fn secrets(fields: Vec<Field>) -> Self {
        Self {
            mode: Mode::Secrets,
            info: Vec::new(),
            verification_phrase: None,
            error: None,
            fields,
        }
    }

    /// A yes/no question.
    #[must_use]
    pub fn confirm() -> Self {
        Self {
            mode: Mode::Confirm,
            info: Vec::new(),
            verification_phrase: None,
            error: None,
            fields: Vec::new(),
        }
    }

    /// A message that waits for acknowledgement.
    #[must_use]
    pub fn message() -> Self {
        Self {
            mode: Mode::Message,
            info: Vec::new(),
            verification_phrase: None,
            error: None,
            fields: Vec::new(),
        }
    }

    /// Adds an information line.
    #[must_use]
    pub fn with_info(mut self, kind: InfoKind, text: impl Into<String>) -> Self {
        self.info.push(InfoLine::new(kind, text));
        self
    }

    /// Sets the error text.
    #[must_use]
    pub fn with_error(mut self, text: impl Into<String>) -> Self {
        self.error = Some(text.into());
        self
    }
}

/// What the user gave.
#[derive(Debug)]
pub enum Answer {
    /// The secrets of the form.
    Secrets {
        /// One per field, in the order of the fields.
        secrets: Vec<SecretBuf>,
        /// Whether the user pasted text into a field. The text itself is never reported.
        pasted: bool,
    },
    /// The user confirmed or acknowledged.
    Confirmed,
}

/// Why a question got no answer.
#[derive(Debug)]
#[non_exhaustive]
pub enum PromptError {
    /// The user cancelled.
    Cancelled,
    /// The user declined a [`Mode::Confirm`] question.
    NotConfirmed,
    /// Nobody touched the dialog for the whole timeout. This is a cancel, not a failure.
    TimedOut,
    /// There is no X11 display to show a dialog on.
    NoDisplay,
    /// The session is Wayland-only, which is not supported.
    WaylandOnly,
    /// The X server could not be reached.
    Connect(String),
    /// The server refused the keyboard or pointer grab for the whole retry period.
    GrabFailed(String),
    /// The display cannot show the dialog (unsupported visual or pixel format).
    Unsupported(String),
    /// Any other failure: protocol error, no locked memory.
    Failed(String),
}

impl fmt::Display for PromptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("cancelled"),
            Self::NotConfirmed => f.write_str("not confirmed"),
            Self::TimedOut => f.write_str("timed out"),
            Self::NoDisplay => f.write_str("no X11 display (DISPLAY is not set)"),
            Self::WaylandOnly => f.write_str("a Wayland-only session is not supported"),
            Self::Connect(why) => write!(f, "cannot connect to the X server: {why}"),
            Self::GrabFailed(why) => write!(f, "cannot grab the keyboard and pointer: {why}"),
            Self::Unsupported(why) => write!(f, "unsupported display: {why}"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for PromptError {}

/// What the caller makes of an answer that [`PromptProvider::ask_until`] hands it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Review {
    /// The answer is final: close the dialog and return it.
    Done,
    /// The answer is not acceptable. The text is shown to the user in the same dialog, the fields
    /// are emptied and the dialog waits for the next answer.
    Retry(String),
}

/// Shows a [`Form`] and returns the answer.
///
/// The X11 dialog is the real implementation. A test implements this to script the user.
pub trait PromptProvider {
    /// Asks the question. Secrets in the answer are in locked memory.
    fn ask(&mut self, form: &Form) -> Result<Answer, PromptError>;

    /// Asks the question until `review` accepts the answer. `review` sees every answer the user
    /// submits; on [`Review::Retry`] the same dialog stays open (same window, same grabs, same
    /// place) with the retry text shown, the fields emptied and the inactivity timeout restarted.
    /// Cancel and timeout end the question as in [`ask`](Self::ask).
    ///
    /// The default asks again with the retry text as the form's error, which suits a provider
    /// that has no window to keep. The X11 dialog overrides it.
    fn ask_until(
        &mut self,
        form: &Form,
        review: &mut dyn FnMut(&Answer) -> Review,
    ) -> Result<Answer, PromptError> {
        let mut retry: Option<Form> = None;
        loop {
            let answer = self.ask(retry.as_ref().unwrap_or(form))?;
            match review(&answer) {
                Review::Done => return Ok(answer),
                Review::Retry(text) => retry = Some(form.clone().with_error(text)),
            }
        }
    }
}
