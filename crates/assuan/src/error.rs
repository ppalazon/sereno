//! Error types of the Assuan core.

use std::fmt;
use std::io;

use crate::errcode::{Code, ErrorCode, Source};

/// Why a byte sequence is not a well-formed Assuan line.
///
/// Every variant means "reject the line"; none is recoverable by guessing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParseError {
    /// The line is empty.
    Empty,
    /// The line is longer than [`MAX_LINE_LEN`](crate::MAX_LINE_LEN).
    TooLong,
    /// A NUL byte where none is allowed (everywhere except raw `D` payload).
    EmbeddedNul,
    /// A carriage return anywhere in the line.
    EmbeddedCr,
    /// A line feed inside the line (only possible through [`Line::parse`](crate::Line::parse)).
    EmbeddedLf,
    /// A `%` not followed by two hexadecimal digits.
    InvalidEscape,
    /// The input ended before the line terminator.
    Truncated,
    /// A command name that is not `[A-Z][A-Z0-9_]*`.
    InvalidName,
    /// A missing or malformed `S` or `INQUIRE` keyword.
    InvalidKeyword,
    /// A missing or malformed number after `ERR`.
    InvalidErrorCode,
    /// Parameters after a keyword that takes none (`END`, `CAN`).
    UnexpectedParameters,
    /// Text that must be UTF-8 is not.
    InvalidUtf8,
    /// A [`Line`](crate::Line) value that does not survive an encode and parse round trip.
    Unrepresentable,
}

impl ParseError {
    /// The gpg-error code a server should answer with, from the given `source`.
    #[must_use]
    pub const fn error_code(self, source: Source) -> ErrorCode {
        let code = match self {
            Self::TooLong => Code::ASS_LINE_TOO_LONG,
            Self::Truncated => Code::ASS_INCOMPLETE_LINE,
            Self::InvalidUtf8 => Code::ASS_PARAMETER,
            Self::Empty
            | Self::EmbeddedNul
            | Self::EmbeddedCr
            | Self::EmbeddedLf
            | Self::InvalidEscape
            | Self::InvalidName
            | Self::InvalidKeyword
            | Self::InvalidErrorCode
            | Self::UnexpectedParameters
            | Self::Unrepresentable => Code::ASS_SYNTAX,
        };
        ErrorCode::new(source, code)
    }

    const fn text(self) -> &'static str {
        match self {
            Self::Empty => "empty line",
            Self::TooLong => "line too long",
            Self::EmbeddedNul => "NUL byte in line",
            Self::EmbeddedCr => "carriage return in line",
            Self::EmbeddedLf => "line feed in line",
            Self::InvalidEscape => "invalid percent escape",
            Self::Truncated => "truncated line",
            Self::InvalidName => "invalid command name",
            Self::InvalidKeyword => "invalid keyword",
            Self::InvalidErrorCode => "invalid error code",
            Self::UnexpectedParameters => "unexpected parameters",
            Self::InvalidUtf8 => "text is not valid UTF-8",
            Self::Unrepresentable => "line cannot be represented on the wire",
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

impl std::error::Error for ParseError {}

/// Failure of an Assuan reader, writer, server or client.
#[derive(Debug)]
pub enum Error {
    /// The underlying stream failed.
    Io(io::Error),
    /// The peer sent a malformed line.
    Parse(ParseError),
    /// The peer closed the stream while a reply was still expected.
    UnexpectedEof,
    /// The peer sent a well-formed line that is not allowed at this point of the dialogue.
    UnexpectedLine,
    /// The agent greeted the client with `ERR` instead of `OK`.
    Refused(ErrorCode),
    /// A reply carried more data than the caller allowed.
    TooMuchData,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Parse(e) => write!(f, "malformed Assuan line: {e}"),
            Self::UnexpectedEof => f.write_str("peer closed the connection"),
            Self::UnexpectedLine => f.write_str("unexpected Assuan line"),
            Self::Refused(code) => write!(f, "peer refused the connection: {code}"),
            Self::TooMuchData => f.write_str("reply data exceeds the allowed size"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Parse(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ParseError> for Error {
    fn from(e: ParseError) -> Self {
        Self::Parse(e)
    }
}
