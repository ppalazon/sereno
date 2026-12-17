//! The server side of the pinentry command subset.
//!
//! [`PinentryServer`] speaks the protocol `gpg-agent` uses with a pinentry
//! program: it collects the `SET*` and `OPTION` commands into a
//! [`PinentryRequest`], calls a [`PinentryHandler`] on `GETPIN`, `CONFIRM`
//! and `MESSAGE`, and writes the replies. The handler is the only part that
//! shows a dialog.

use std::io::{BufRead, Write};

use crate::errcode::{Code, ErrorCode, Source};
use crate::escape;
use crate::{Error, Line, LineReader, LineWriter, ParseError};

/// The most `OPTION` entries a session keeps; further ones are refused.
pub const MAX_OPTIONS: usize = 64;

/// The source that errors from this server carry.
const SOURCE: Source = Source::PINENTRY;

/// What `GETINFO` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinentryInfo {
    /// Answer to `GETINFO flavor`, for example `sereno`.
    pub flavor: String,
    /// Answer to `GETINFO version`.
    pub version: String,
    /// Answer to `GETINFO pid`.
    pub pid: u32,
}

/// One `OPTION name[=value]` received from the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinentryOption {
    /// The option name.
    pub name: String,
    /// The value, if the client gave one.
    pub value: Option<String>,
}

/// The state set by `SET*` and `OPTION` commands before an action command.
///
/// All text is decoded (percent escapes resolved) and is client-controlled:
/// treat it as untrusted input. `None` means "never set since the last
/// `RESET`". `error` is cleared after each action command; everything else
/// stays until `RESET`, as `gpg-agent` expects.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PinentryRequest {
    /// `SETTITLE`.
    pub title: Option<String>,
    /// `SETDESC`.
    pub description: Option<String>,
    /// `SETPROMPT`.
    pub prompt: Option<String>,
    /// `SETERROR`.
    pub error: Option<String>,
    /// `SETOK`.
    pub ok_label: Option<String>,
    /// `SETCANCEL`.
    pub cancel_label: Option<String>,
    /// `SETNOTOK`.
    pub not_ok_label: Option<String>,
    /// `SETQUALITYBAR`: the label, empty when the client gave none.
    pub quality_bar: Option<String>,
    /// `SETKEYINFO`.
    pub key_info: Option<String>,
    /// `SETREPEAT`: the label of the confirmation field.
    pub repeat: Option<String>,
    /// `SETREPEATERROR`.
    pub repeat_error: Option<String>,
    /// `SETTIMEOUT`, in seconds.
    pub timeout_secs: Option<u32>,
    /// `OPTION`s, in order of arrival, one per name.
    pub options: Vec<PinentryOption>,
}

impl PinentryRequest {
    /// The value of option `name`, if the client set it.
    #[must_use]
    pub fn option(&self, name: &str) -> Option<&PinentryOption> {
        self.options.iter().find(|o| o.name == name)
    }

    fn reset(&mut self) {
        let options = std::mem::take(&mut self.options);
        *self = Self {
            options,
            ..Self::default()
        };
    }
}

/// Shows dialogs on behalf of a [`PinentryServer`].
pub trait PinentryHandler {
    /// The passphrase type, sent to the client in `D` lines and then dropped.
    /// A locked, zero-on-drop buffer is the intended choice.
    type Secret: AsRef<[u8]>;

    /// `GETPIN`: asks the user for a passphrase.
    ///
    /// `Err` is sent as `ERR`; use [`ErrorCode::PINENTRY_CANCELED`] for a
    /// cancel and [`ErrorCode::PINENTRY_TIMEOUT`] for a timeout.
    fn get_pin(&mut self, request: &PinentryRequest) -> Result<Self::Secret, ErrorCode>;

    /// `CONFIRM`: asks a yes/no question. `one_button` is set for `CONFIRM --one-button`.
    ///
    /// `Ok(())` means confirmed. A "not OK" answer is
    /// [`ErrorCode::PINENTRY_NOT_CONFIRMED`], a cancel [`ErrorCode::PINENTRY_CANCELED`].
    fn confirm(&mut self, request: &PinentryRequest, one_button: bool) -> Result<(), ErrorCode>;

    /// `MESSAGE`: shows a message and waits for acknowledgement.
    fn message(&mut self, request: &PinentryRequest) -> Result<(), ErrorCode>;
}

/// An Assuan server for the pinentry command subset.
///
/// Supported commands: `OPTION`, `SETDESC`, `SETPROMPT`, `SETTITLE`,
/// `SETERROR`, `SETOK`, `SETCANCEL`, `SETNOTOK`, `SETQUALITYBAR`,
/// `SETKEYINFO`, `SETREPEAT`, `SETREPEATERROR`, `SETTIMEOUT`, `CLEARPASSPHRASE`, `GETPIN`,
/// `CONFIRM`, `MESSAGE`, `GETINFO`, `RESET` and `BYE`. Anything else gets
/// `ERR` "Unknown IPC command"; a malformed line gets `ERR` and the session
/// continues. The session ends on `BYE`, on end of stream, or on an I/O error
/// or truncated line.
#[derive(Debug)]
pub struct PinentryServer<R, W, H> {
    reader: LineReader<R>,
    writer: LineWriter<W>,
    info: PinentryInfo,
    handler: H,
    request: PinentryRequest,
}

enum Flow {
    Continue,
    Bye,
}

impl<R: BufRead, W: Write, H: PinentryHandler> PinentryServer<R, W, H> {
    /// Creates a server over `input` and `output`.
    pub fn new(input: R, output: W, info: PinentryInfo, handler: H) -> Self {
        Self {
            reader: LineReader::new(input),
            writer: LineWriter::new(output),
            info,
            handler,
            request: PinentryRequest::default(),
        }
    }

    /// The handler, for inspection after [`run`](Self::run).
    pub fn handler(&self) -> &H {
        &self.handler
    }

    /// Runs the session: greets, then serves commands until `BYE` or end of input.
    pub fn run(&mut self) -> Result<(), Error> {
        self.writer.ok(b"Pleased to meet you")?;
        self.writer.flush()?;
        loop {
            let Self {
                reader,
                writer,
                info,
                handler,
                request,
            } = self;
            let flow = match reader.read_line() {
                Ok(Some(line)) => dispatch(&line, writer, info, handler, request)?,
                Ok(None) => return Ok(()),
                Err(Error::Parse(ParseError::Truncated)) => {
                    return Err(ParseError::Truncated.into());
                }
                Err(Error::Parse(e)) => {
                    writer.err(e.error_code(SOURCE))?;
                    Flow::Continue
                }
                Err(e) => return Err(e),
            };
            self.writer.flush()?;
            if matches!(flow, Flow::Bye) {
                return Ok(());
            }
        }
    }
}

fn text(params: &[u8]) -> Result<String, ErrorCode> {
    let bytes = escape::unescape_text(params).map_err(|e| e.error_code(SOURCE))?;
    String::from_utf8(bytes).map_err(|_| ParseError::InvalidUtf8.error_code(SOURCE))
}

fn set_text(slot: &mut Option<String>, params: &[u8]) -> Result<(), ErrorCode> {
    *slot = Some(text(params)?);
    Ok(())
}

fn option_name_end(c: char) -> bool {
    c == '=' || c.is_whitespace()
}

fn set_option(request: &mut PinentryRequest, params: &[u8]) -> Result<(), ErrorCode> {
    let params = core::str::from_utf8(params)
        .map_err(|_| ParseError::InvalidUtf8.error_code(SOURCE))?
        .trim_end();
    let name_len = params.find(option_name_end).unwrap_or(params.len());
    let (name, rest) = params.split_at(name_len);
    if name.is_empty() {
        return Err(ErrorCode::new(SOURCE, Code::ASS_PARAMETER));
    }
    let value = rest
        .trim_start_matches(char::is_whitespace)
        .trim_start_matches('=')
        .trim_start_matches(char::is_whitespace);
    let option = PinentryOption {
        name: name.to_owned(),
        value: if rest.is_empty() {
            None
        } else {
            Some(value.to_owned())
        },
    };
    if let Some(existing) = request.options.iter_mut().find(|o| o.name == name) {
        *existing = option;
    } else if request.options.len() >= MAX_OPTIONS {
        return Err(ErrorCode::new(SOURCE, Code::ASS_TOO_MUCH_DATA));
    } else {
        request.options.push(option);
    }
    Ok(())
}

fn getinfo(
    writer: &mut LineWriter<impl Write>,
    info: &PinentryInfo,
    params: &[u8],
) -> Result<Result<(), ErrorCode>, Error> {
    let answer = match params {
        b"version" => info.version.clone(),
        b"flavor" => info.flavor.clone(),
        b"pid" => info.pid.to_string(),
        b"ttyinfo" => "- - -".to_owned(),
        _ => return Ok(Err(ErrorCode::new(SOURCE, Code::ASS_PARAMETER))),
    };
    writer.write_data(answer.as_bytes())?;
    Ok(Ok(()))
}

fn dispatch<W: Write, H: PinentryHandler>(
    line: &Line<'_>,
    writer: &mut LineWriter<W>,
    info: &PinentryInfo,
    handler: &mut H,
    request: &mut PinentryRequest,
) -> Result<Flow, Error> {
    let (name, params) = match *line {
        Line::Comment(_) => return Ok(Flow::Continue),
        Line::Command { name, params } => (name, params),
        Line::Data(_)
        | Line::End
        | Line::Cancel
        | Line::Ok(_)
        | Line::Err { .. }
        | Line::Status { .. }
        | Line::Inquire { .. } => {
            writer.err(ErrorCode::new(SOURCE, Code::ASS_UNKNOWN_CMD))?;
            return Ok(Flow::Continue);
        }
    };
    let result: Result<(), ErrorCode> = match name {
        "BYE" => {
            writer.ok(b"closing connection")?;
            return Ok(Flow::Bye);
        }
        "RESET" => {
            request.reset();
            Ok(())
        }
        // The agent sends it with `CLEAR_PASSPHRASE`; there is nothing to forget here.
        "CLEARPASSPHRASE" => Ok(()),
        "OPTION" => set_option(request, params),
        "SETTITLE" => set_text(&mut request.title, params),
        "SETDESC" => set_text(&mut request.description, params),
        "SETPROMPT" => set_text(&mut request.prompt, params),
        "SETERROR" => set_text(&mut request.error, params),
        "SETOK" => set_text(&mut request.ok_label, params),
        "SETCANCEL" => set_text(&mut request.cancel_label, params),
        "SETNOTOK" => set_text(&mut request.not_ok_label, params),
        "SETQUALITYBAR" => set_text(&mut request.quality_bar, params),
        "SETKEYINFO" => set_text(&mut request.key_info, params),
        "SETREPEAT" => set_text(&mut request.repeat, params),
        "SETREPEATERROR" => set_text(&mut request.repeat_error, params),
        "SETTIMEOUT" => text(params).and_then(|t| {
            request.timeout_secs = Some(
                t.trim()
                    .parse()
                    .map_err(|_| ErrorCode::new(SOURCE, Code::ASS_PARAMETER))?,
            );
            Ok(())
        }),
        "GETINFO" => getinfo(writer, info, params)?,
        "GETPIN" => {
            let outcome = handler.get_pin(request);
            request.error = None;
            match outcome {
                Ok(secret) => {
                    writer.write_data(secret.as_ref())?;
                    Ok(())
                }
                Err(code) => Err(code),
            }
        }
        "CONFIRM" => {
            let one_button = params == b"--one-button";
            let outcome = handler.confirm(request, one_button);
            request.error = None;
            outcome
        }
        "MESSAGE" => {
            let outcome = handler.message(request);
            request.error = None;
            outcome
        }
        _ => Err(ErrorCode::new(SOURCE, Code::ASS_UNKNOWN_CMD)),
    };
    match result {
        Ok(()) => writer.ok(b"")?,
        Err(code) => writer.err(code)?,
    }
    Ok(Flow::Continue)
}
