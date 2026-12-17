//! The client side: talking to a real agent socket on behalf of a peer.
//!
//! [`AgentClient`] is what the Gate uses to reach `gpg-agent`. It sends one
//! command and reads lines until the final `OK` or `ERR`, handing every line
//! to the caller so it can be relayed. `INQUIRE` is handled through an
//! [`InquiryAnswer`] that only accepts data, `END` and `CAN`, so a relayed
//! peer cannot slip a command into the middle of an inquiry.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::errcode::ErrorCode;
use crate::{Error, Line, LineReader, LineWriter, escape};

/// How a transaction ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The agent answered `OK`.
    Ok,
    /// The agent answered `ERR` with this code.
    Err(ErrorCode),
}

/// Writes the answer to an `INQUIRE` back to the agent.
///
/// The answer must end with [`end`](Self::end) or [`cancel`](Self::cancel).
#[derive(Debug)]
pub struct InquiryAnswer<'a, W> {
    writer: &'a mut LineWriter<W>,
    done: bool,
}

impl<W: Write> InquiryAnswer<'_, W> {
    /// Sends `data` as `D` lines, escaping it.
    pub fn data(&mut self, data: &[u8]) -> Result<(), Error> {
        self.writer.write_data(data)
    }

    /// Forwards a line the peer sent during the inquiry.
    ///
    /// Accepts `D` and comments (forwarded verbatim), `END` and `CAN` (which
    /// finish the answer). Any other line is [`Error::UnexpectedLine`] and is
    /// not forwarded.
    pub fn forward(&mut self, line: &Line<'_>) -> Result<(), Error> {
        match line {
            Line::Data(_) | Line::Comment(_) => self.writer.write_line(line),
            Line::End => self.end(),
            Line::Cancel => self.cancel(),
            _ => Err(Error::UnexpectedLine),
        }
    }

    /// Sends `END`: the data is complete.
    pub fn end(&mut self) -> Result<(), Error> {
        self.writer.write_line(&Line::End)?;
        self.done = true;
        Ok(())
    }

    /// Sends `CAN`: the client has nothing to send.
    pub fn cancel(&mut self) -> Result<(), Error> {
        self.writer.write_line(&Line::Cancel)?;
        self.done = true;
        Ok(())
    }
}

/// A complete reply collected by [`AgentClient::request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The decoded payload of all `D` lines, concatenated.
    pub data: Vec<u8>,
    /// `(keyword, text)` of every `S` line, in order.
    pub status: Vec<(String, Vec<u8>)>,
    /// The final line.
    pub outcome: Outcome,
}

/// The largest data payload [`AgentClient::request`] collects.
pub const MAX_RESPONSE_DATA: usize = 1 << 20;

/// A connection to an Assuan server (a `gpg-agent` socket).
#[derive(Debug)]
pub struct AgentClient<R, W> {
    reader: LineReader<R>,
    writer: LineWriter<W>,
}

impl AgentClient<BufReader<UnixStream>, UnixStream> {
    /// Connects to the Unix socket at `path` and reads the server greeting.
    pub fn connect_unix(path: impl AsRef<Path>) -> Result<Self, Error> {
        let stream = UnixStream::connect(path)?;
        let reader = BufReader::new(stream.try_clone()?);
        let mut client = Self::new(reader, stream);
        client.read_greeting()?;
        Ok(client)
    }
}

impl<R: BufRead, W: Write> AgentClient<R, W> {
    /// Wraps a connected pair of streams. Call [`read_greeting`](Self::read_greeting) first.
    pub fn new(input: R, output: W) -> Self {
        Self {
            reader: LineReader::new(input),
            writer: LineWriter::new(output),
        }
    }

    /// Reads the server's first line, which must be `OK`.
    ///
    /// An `ERR` greeting is [`Error::Refused`]; any other first line is
    /// [`Error::UnexpectedLine`].
    pub fn read_greeting(&mut self) -> Result<(), Error> {
        match self.recv()? {
            Line::Ok(_) => Ok(()),
            Line::Err { code, .. } => Err(Error::Refused(code)),
            _ => Err(Error::UnexpectedLine),
        }
    }

    /// Writes one line and flushes.
    pub fn send(&mut self, line: &Line<'_>) -> Result<(), Error> {
        self.writer.write_line(line)?;
        self.writer.flush()
    }

    /// Reads the next line from the server; a closed stream is [`Error::UnexpectedEof`].
    pub fn recv(&mut self) -> Result<Line<'_>, Error> {
        self.reader.read_line()?.ok_or(Error::UnexpectedEof)
    }

    /// Sends `command` and relays the reply.
    ///
    /// `command` must be a [`Line::Command`]. Every line the server sends,
    /// including the final `OK` or `ERR`, is passed to `on_line` in order.
    /// After an `INQUIRE` line, `on_inquire` is called to answer it and must
    /// finish with [`InquiryAnswer::end`] or [`InquiryAnswer::cancel`]
    /// (directly or through [`InquiryAnswer::forward`]), otherwise the
    /// transaction fails with [`Error::UnexpectedLine`]. A server line that
    /// can only come from a client (`END`, `CAN`, a command) is
    /// [`Error::UnexpectedLine`]. After any error the connection is out of
    /// sync and must be dropped.
    pub fn transact<F, G>(
        &mut self,
        command: &Line<'_>,
        mut on_line: F,
        mut on_inquire: G,
    ) -> Result<Outcome, Error>
    where
        F: FnMut(&Line<'_>) -> Result<(), Error>,
        G: FnMut(&mut InquiryAnswer<'_, W>) -> Result<(), Error>,
    {
        if !matches!(command, Line::Command { .. }) {
            return Err(Error::UnexpectedLine);
        }
        self.send(command)?;
        loop {
            let line = self.reader.read_line()?.ok_or(Error::UnexpectedEof)?;
            on_line(&line)?;
            match line {
                Line::Ok(_) => return Ok(Outcome::Ok),
                Line::Err { code, .. } => return Ok(Outcome::Err(code)),
                Line::Comment(_) | Line::Data(_) | Line::Status { .. } => {}
                Line::Inquire { .. } => {
                    let mut answer = InquiryAnswer {
                        writer: &mut self.writer,
                        done: false,
                    };
                    on_inquire(&mut answer)?;
                    if !answer.done {
                        return Err(Error::UnexpectedLine);
                    }
                    self.writer.flush()?;
                }
                Line::Command { .. } | Line::End | Line::Cancel => {
                    return Err(Error::UnexpectedLine);
                }
            }
        }
    }

    /// Sends a command and collects the whole reply.
    ///
    /// `escaped_params` are sent verbatim. Any `INQUIRE` is cancelled. Data
    /// beyond [`MAX_RESPONSE_DATA`] is [`Error::TooMuchData`].
    pub fn request(&mut self, name: &str, escaped_params: &[u8]) -> Result<Response, Error> {
        let command = Line::Command {
            name,
            params: escaped_params,
        };
        let mut data = Vec::new();
        let mut status = Vec::new();
        let outcome = self.transact(
            &command,
            |line| {
                match *line {
                    Line::Data(payload) => {
                        escape::unescape_into(payload, &mut data)?;
                        if data.len() > MAX_RESPONSE_DATA {
                            return Err(Error::TooMuchData);
                        }
                    }
                    Line::Status { keyword, text } => {
                        status.push((keyword.to_owned(), text.to_vec()));
                    }
                    _ => {}
                }
                Ok(())
            },
            // Not `InquiryAnswer::cancel`: a method path cannot be higher-ranked over the lifetime.
            #[allow(clippy::redundant_closure_for_method_calls)]
            |answer| answer.cancel(),
        )?;
        Ok(Response {
            data,
            status,
            outcome,
        })
    }
}
