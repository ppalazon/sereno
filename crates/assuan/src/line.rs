//! The Assuan line grammar.

use crate::errcode::ErrorCode;
use crate::escape;
use crate::{MAX_LINE_LEN, ParseError};

/// One Assuan line, without its terminating line feed.
///
/// Fields that carry text hold the bytes exactly as they appear on the wire
/// (still percent-escaped where the protocol escapes), validated but not
/// decoded. A relay forwards them verbatim; decode with
/// [`unescape`](crate::unescape) or [`Line::data`] when the content is needed.
/// Verbatim forwarding matters because some commands give `%XX` and `+` a
/// meaning of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line<'a> {
    /// `# text`: ignored by every peer.
    Comment(&'a [u8]),
    /// `NAME params`: a request. `name` matches `[A-Z][A-Z0-9_]*`; `params`
    /// holds escape-valid bytes with no NUL, CR or LF, without leading spaces.
    Command {
        /// The command name, for example `GETPIN` or `BYE`.
        name: &'a str,
        /// The parameters as sent (still escaped), possibly empty.
        params: &'a [u8],
    },
    /// `D payload`: data. `payload` is escaped with `%25`, `%0D` and `%0A`;
    /// it may contain raw NUL bytes, as the real agent sends in signatures.
    Data(&'a [u8]),
    /// `END`: closes the data sent in answer to an `INQUIRE`.
    End,
    /// `CAN`: cancels an `INQUIRE`.
    Cancel,
    /// `OK [text]`: success.
    Ok(&'a [u8]),
    /// `ERR code [description]`: failure.
    Err {
        /// The gpg-error value.
        code: ErrorCode,
        /// Free text, possibly empty.
        description: &'a [u8],
    },
    /// `S keyword [text]`: a status line.
    Status {
        /// The status keyword, for example `PROGRESS`.
        keyword: &'a str,
        /// Free text, possibly empty.
        text: &'a [u8],
    },
    /// `INQUIRE keyword [params]`: the server asks the client for data.
    Inquire {
        /// What is asked for.
        keyword: &'a str,
        /// Free text, possibly empty.
        params: &'a [u8],
    },
}

fn split_first_space(line: &[u8]) -> (&[u8], Option<&[u8]>) {
    match line.iter().position(|&b| b == b' ') {
        Some(index) => {
            let (head, tail) = line.split_at(index);
            (head, tail.get(1..))
        }
        None => (line, None),
    }
}

fn skip_spaces(mut bytes: &[u8]) -> &[u8] {
    while let [b' ', rest @ ..] = bytes {
        bytes = rest;
    }
    bytes
}

fn is_command_name(name: &[u8]) -> bool {
    match name {
        [first, rest @ ..] => {
            first.is_ascii_uppercase()
                && rest
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        }
        [] => false,
    }
}

fn keyword(bytes: &[u8]) -> Result<&str, ParseError> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_graphic) {
        return Err(ParseError::InvalidKeyword);
    }
    core::str::from_utf8(bytes).map_err(|_| ParseError::InvalidKeyword)
}

fn error_code(bytes: &[u8]) -> Result<ErrorCode, ParseError> {
    if bytes.is_empty() || bytes.len() > 10 || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(ParseError::InvalidErrorCode);
    }
    let text = core::str::from_utf8(bytes).map_err(|_| ParseError::InvalidErrorCode)?;
    text.parse::<u32>()
        .map(ErrorCode::from_raw)
        .map_err(|_| ParseError::InvalidErrorCode)
}

impl<'a> Line<'a> {
    /// Parses one line (no line terminator).
    ///
    /// Rejects: empty lines, more than [`MAX_LINE_LEN`] bytes, CR or LF, NUL
    /// (except raw in `D` payload), invalid `%` escapes in command parameters
    /// and `D` payload, lower-case command names, and malformed `ERR`, `S`,
    /// `INQUIRE`, `END` and `CAN` lines.
    pub fn parse(line: &'a [u8]) -> Result<Self, ParseError> {
        if line.len() > MAX_LINE_LEN {
            return Err(ParseError::TooLong);
        }
        if line.is_empty() {
            return Err(ParseError::Empty);
        }
        if line.contains(&b'\r') {
            return Err(ParseError::EmbeddedCr);
        }
        if line.contains(&b'\n') {
            return Err(ParseError::EmbeddedLf);
        }
        let (head, rest) = split_first_space(line);
        if head == b"D" {
            let payload = rest.unwrap_or_default();
            escape::validate(payload, true)?;
            return Ok(Self::Data(payload));
        }
        if line.contains(&0) {
            return Err(ParseError::EmbeddedNul);
        }
        if let [b'#', comment @ ..] = line {
            return Ok(Self::Comment(comment));
        }
        let text = rest.unwrap_or_default();
        match head {
            b"END" | b"CAN" => {
                if !text.is_empty() {
                    return Err(ParseError::UnexpectedParameters);
                }
                Ok(if head == b"END" {
                    Self::End
                } else {
                    Self::Cancel
                })
            }
            b"OK" => Ok(Self::Ok(text)),
            b"ERR" => {
                let (code, description) = split_first_space(text);
                Ok(Self::Err {
                    code: error_code(code)?,
                    description: description.unwrap_or_default(),
                })
            }
            b"S" => {
                let (word, text) = split_first_space(text);
                Ok(Self::Status {
                    keyword: keyword(word)?,
                    text: text.unwrap_or_default(),
                })
            }
            b"INQUIRE" => {
                let (word, params) = split_first_space(text);
                Ok(Self::Inquire {
                    keyword: keyword(word)?,
                    params: params.unwrap_or_default(),
                })
            }
            _ => {
                if !is_command_name(head) {
                    return Err(ParseError::InvalidName);
                }
                let params = skip_spaces(text);
                escape::validate(params, false)?;
                let name = core::str::from_utf8(head).map_err(|_| ParseError::InvalidName)?;
                Ok(Self::Command { name, params })
            }
        }
    }
}

impl Line<'_> {
    /// Appends the wire form of the line, without the terminator, to `out`.
    ///
    /// The result is checked: it must parse back to an equal line and fit
    /// [`MAX_LINE_LEN`]. On error `out` is left unchanged.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), ParseError> {
        let start = out.len();
        self.write_unchecked(out);
        let encoded = out.get(start..).unwrap_or_default();
        let checked = Line::parse(encoded).and_then(|parsed| {
            if parsed == *self {
                Ok(())
            } else {
                Err(ParseError::Unrepresentable)
            }
        });
        if checked.is_err() {
            out.truncate(start);
        }
        checked
    }

    fn write_unchecked(&self, out: &mut Vec<u8>) {
        fn with_text(out: &mut Vec<u8>, word: &[u8], text: &[u8]) {
            out.extend_from_slice(word);
            if !text.is_empty() {
                out.push(b' ');
                out.extend_from_slice(text);
            }
        }
        match *self {
            Self::Comment(text) => {
                out.push(b'#');
                out.extend_from_slice(text);
            }
            Self::Command { name, params } => with_text(out, name.as_bytes(), params),
            Self::Data(payload) => with_text(out, b"D", payload),
            Self::End => out.extend_from_slice(b"END"),
            Self::Cancel => out.extend_from_slice(b"CAN"),
            Self::Ok(text) => with_text(out, b"OK", text),
            Self::Err { code, description } => {
                out.extend_from_slice(b"ERR ");
                out.extend_from_slice(code.raw().to_string().as_bytes());
                if !description.is_empty() {
                    out.push(b' ');
                    out.extend_from_slice(description);
                }
            }
            Self::Status { keyword, text } => {
                out.extend_from_slice(b"S ");
                with_text(out, keyword.as_bytes(), text);
            }
            Self::Inquire { keyword, params } => {
                out.extend_from_slice(b"INQUIRE ");
                with_text(out, keyword.as_bytes(), params);
            }
        }
    }

    /// For a [`Line::Data`], the decoded payload; `None` for any other line.
    #[must_use]
    pub fn data(&self) -> Option<Vec<u8>> {
        match self {
            // The payload was validated when the line was parsed or encoded.
            Self::Data(payload) => escape::unescape(payload).ok(),
            _ => None,
        }
    }
}
