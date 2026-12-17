//! Bounded, line-oriented reading.

use std::io::{self, BufRead};

use crate::{Error, Line, MAX_LINE_LEN, ParseError};

/// Reads Assuan lines from a [`BufRead`] with bounded memory.
///
/// A line ends at LF. The reader never holds more than
/// [`MAX_LINE_LEN`] + 1 bytes of a line; an over-long line is skipped to its
/// terminator and reported as [`ParseError::TooLong`], so the stream stays in
/// sync and the caller may answer with `ERR` and continue.
#[derive(Debug)]
pub struct LineReader<R> {
    inner: R,
    buf: Vec<u8>,
}

impl<R: BufRead> LineReader<R> {
    /// Wraps `inner`.
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(MAX_LINE_LEN + 1),
        }
    }

    /// The wrapped reader.
    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    /// The wrapped reader, mutably. Reading from it directly desynchronises the line framing.
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Unwraps the reader. Any partially read line is lost.
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Reads the next raw line, without the LF.
    ///
    /// Returns `Ok(None)` at a clean end of stream (no bytes after the last
    /// LF). Returns [`ParseError::TooLong`] for an over-long line (already
    /// skipped) and [`ParseError::Truncated`] if the stream ends before a LF.
    pub fn read_raw(&mut self) -> Result<Option<&[u8]>, Error> {
        self.buf.clear();
        let mut too_long = false;
        let mut started = false;
        loop {
            let chunk = match self.inner.fill_buf() {
                Ok(chunk) => chunk,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::Io(e)),
            };
            if chunk.is_empty() {
                return if started {
                    Err(ParseError::Truncated.into())
                } else {
                    Ok(None)
                };
            }
            started = true;
            let (take, found) = match chunk.iter().position(|&b| b == b'\n') {
                Some(index) => (index, true),
                None => (chunk.len(), false),
            };
            if !too_long {
                if self.buf.len() + take > MAX_LINE_LEN {
                    too_long = true;
                    self.buf.clear();
                } else {
                    self.buf
                        .extend_from_slice(chunk.get(..take).unwrap_or_default());
                }
            }
            self.inner.consume(if found { take + 1 } else { take });
            if found {
                break;
            }
        }
        if too_long {
            Err(ParseError::TooLong.into())
        } else {
            Ok(Some(&self.buf))
        }
    }

    /// Reads and parses the next line. `Ok(None)` is a clean end of stream.
    pub fn read_line(&mut self) -> Result<Option<Line<'_>>, Error> {
        match self.read_raw()? {
            Some(raw) => Ok(Some(Line::parse(raw)?)),
            None => Ok(None),
        }
    }
}
