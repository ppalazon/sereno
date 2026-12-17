//! Strict Assuan protocol parser and responder.
//!
//! This crate implements the subset of the Assuan protocol that the Gate, the
//! pinentry and the dialog helper need, without `libassuan`. It is
//! synchronous, `std::io` based and never panics on input: every malformed,
//! oversized or truncated line is an [`Error`].
//!
//! # Wire rules
//!
//! * A line ends at LF and has at most [`MAX_LINE_LEN`] bytes before it.
//! * CR and LF never occur inside a line. NUL occurs only raw in `D` payload:
//!   `gpg-agent` 2.4 sends binary signatures that way, so rejecting it would
//!   break real replies. A decoded NUL (`%00`) is rejected in command
//!   parameters.
//! * `%` must be followed by two hex digits in command parameters and `D`
//!   payload. Status text (`OK`, `ERR`, `S`, `INQUIRE`) is not escaped.
//! * Command names are `[A-Z][A-Z0-9_]*`. `libassuan` matches names
//!   case-insensitively, so accepting lower case here would let a relay's
//!   allowlist be bypassed: it is a syntax error instead.
//!
//! # Building blocks
//!
//! * [`Line`]: the grammar. [`Line::parse`] and [`Line::encode_into`] are
//!   inverse on everything the parser accepts.
//! * [`LineReader`] and [`LineWriter`]: bounded framing over `BufRead` and
//!   `Write`. A reader skips an over-long line and stays in sync.
//! * [`ErrorCode`]: gpg-error values (`source << 24 | code`) for `ERR` lines.
//! * [`PinentryServer`]: the pinentry side, used by `sereno-pinentry`. Implement
//!   [`PinentryHandler`] to show the dialogs.
//! * [`AgentClient`]: the Gate side, used by `sereno-gate`'s relay. [`AgentClient::transact`]
//!   forwards one command and relays every reply line; `INQUIRE` goes through
//!   [`InquiryAnswer`].
//!
//! # Relaying a client's command (Gate sketch)
//!
//! ```no_run
//! use sereno_assuan::{AgentClient, Line, LineReader, LineWriter, Outcome};
//! # fn relay(
//! #     agent: &mut AgentClient<std::io::BufReader<std::os::unix::net::UnixStream>, std::os::unix::net::UnixStream>,
//! #     peer_in: &mut LineReader<std::io::BufReader<std::os::unix::net::UnixStream>>,
//! #     peer_out: &mut LineWriter<std::os::unix::net::UnixStream>,
//! # ) -> Result<(), sereno_assuan::Error> {
//! // `command` was read from the peer with `peer_in.read_line()` and passed the policy.
//! let command = Line::Command { name: "GETINFO", params: b"version" };
//! let outcome = agent.transact(
//!     &command,
//!     |reply| peer_out.write_line(reply),
//!     |answer| loop {
//!         let line = peer_in.read_line()?.ok_or(sereno_assuan::Error::UnexpectedEof)?;
//!         answer.forward(&line)?;
//!         if matches!(line, Line::End | Line::Cancel) {
//!             return Ok(());
//!         }
//!     },
//! )?;
//! peer_out.flush()?;
//! # let _ = matches!(outcome, Outcome::Ok);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod client;
mod errcode;
mod error;
mod escape;
#[doc(hidden)]
pub mod fuzzing;
mod line;
mod reader;
pub mod server;
mod writer;

pub use client::{AgentClient, InquiryAnswer, Outcome, Response};
pub use errcode::{Code, ErrorCode, Source};
pub use error::{Error, ParseError};
pub use escape::{escape_data_into, escape_param_into, unescape, unescape_into, unescape_text};
pub use line::Line;
pub use reader::LineReader;
pub use server::{PinentryHandler, PinentryInfo, PinentryOption, PinentryRequest, PinentryServer};
pub use writer::LineWriter;

/// The longest line, in bytes, excluding the terminating LF (as in libassuan).
pub const MAX_LINE_LEN: usize = 1000;
