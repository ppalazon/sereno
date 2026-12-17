//! Line-oriented writing.

use std::hint::black_box;
use std::io::Write;

use crate::errcode::ErrorCode;
use crate::escape;
use crate::{Error, Line, MAX_LINE_LEN};

/// Longest escaped `D` payload that fits a line (`D ` takes two bytes).
const MAX_DATA_PAYLOAD: usize = MAX_LINE_LEN - 2;

/// Writes Assuan lines to a [`Write`].
///
/// Each line is assembled in one buffer and handed to the writer with a single
/// `write_all`, LF included. Nothing is flushed until [`flush`](Self::flush).
/// The assembly buffer is overwritten after every line, because it may hold a
/// secret (a passphrase in `D` lines). Give it an unbuffered writer such as a
/// socket if secrets must not be copied into another buffer.
#[derive(Debug)]
pub struct LineWriter<W> {
    inner: W,
    buf: Vec<u8>,
}

impl<W: Write> LineWriter<W> {
    /// Wraps `inner`.
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(MAX_LINE_LEN + 1),
        }
    }

    /// The wrapped writer.
    pub fn get_ref(&self) -> &W {
        &self.inner
    }

    /// Unwraps the writer.
    pub fn into_inner(self) -> W {
        self.inner
    }

    fn wipe(&mut self) {
        self.buf.fill(0);
        black_box(&self.buf);
        self.buf.clear();
    }

    fn send_buffer(&mut self) -> Result<(), Error> {
        self.buf.push(b'\n');
        let result = self.inner.write_all(&self.buf);
        self.wipe();
        result.map_err(Error::Io)
    }

    /// Flushes the wrapped writer.
    pub fn flush(&mut self) -> Result<(), Error> {
        self.inner.flush().map_err(Error::Io)
    }

    /// Writes `line` after checking that it is well formed and fits the line limit.
    pub fn write_line(&mut self, line: &Line<'_>) -> Result<(), Error> {
        self.buf.clear();
        if let Err(e) = line.encode_into(&mut self.buf) {
            self.wipe();
            return Err(e.into());
        }
        self.send_buffer()
    }

    /// Writes `data` as one or more `D` lines, escaping as needed. Writes nothing for empty data.
    pub fn write_data(&mut self, data: &[u8]) -> Result<(), Error> {
        let mut rest = data;
        while !rest.is_empty() {
            self.buf.clear();
            self.buf.extend_from_slice(b"D ");
            let mut used = 0;
            let mut payload = 0;
            for &byte in rest {
                let size = escape::data_escaped_len(byte);
                if payload + size > MAX_DATA_PAYLOAD {
                    break;
                }
                escape::escape_data_into(&[byte], &mut self.buf);
                payload += size;
                used += 1;
            }
            self.send_buffer()?;
            rest = rest.get(used..).unwrap_or_default();
        }
        Ok(())
    }

    /// Writes `OK`, with `text` if it is not empty.
    pub fn ok(&mut self, text: &[u8]) -> Result<(), Error> {
        self.write_line(&Line::Ok(text))
    }

    /// Writes `ERR <code> <standard description>`.
    pub fn err(&mut self, code: ErrorCode) -> Result<(), Error> {
        self.err_with(code, code.description().as_bytes())
    }

    /// Writes `ERR <code> <description>`.
    pub fn err_with(&mut self, code: ErrorCode, description: &[u8]) -> Result<(), Error> {
        self.write_line(&Line::Err { code, description })
    }

    /// Writes `S <keyword> <text>`.
    pub fn status(&mut self, keyword: &str, text: &[u8]) -> Result<(), Error> {
        self.write_line(&Line::Status { keyword, text })
    }

    /// Writes `INQUIRE <keyword> <params>`.
    pub fn inquire(&mut self, keyword: &str, params: &[u8]) -> Result<(), Error> {
        self.write_line(&Line::Inquire { keyword, params })
    }

    /// Writes `# <text>`.
    pub fn comment(&mut self, text: &[u8]) -> Result<(), Error> {
        self.write_line(&Line::Comment(text))
    }

    /// Writes a command whose parameters are already escaped (verbatim relay).
    pub fn command(&mut self, name: &str, escaped_params: &[u8]) -> Result<(), Error> {
        self.write_line(&Line::Command {
            name,
            params: escaped_params,
        })
    }

    /// Writes a command, escaping `params`. Parameters containing NUL are
    /// rejected with [`ParseError::EmbeddedNul`](crate::ParseError::EmbeddedNul).
    pub fn command_with_params(&mut self, name: &str, params: &[u8]) -> Result<(), Error> {
        let mut escaped = Vec::with_capacity(params.len());
        escape::escape_param_into(params, &mut escaped);
        let result = self.command(name, &escaped);
        escaped.fill(0);
        result
    }
}
