//! Entry point shared by the libFuzzer target and the `cargo test` smoke run.
//!
//! Not part of the supported API.

use std::io::Cursor;

use crate::client::AgentClient;
use crate::errcode::ErrorCode;
use crate::server::{PinentryHandler, PinentryInfo, PinentryRequest, PinentryServer};
use crate::{Error, Line, LineReader, ParseError};

/// An invariant of the crate that `exercise` found broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Violation(pub &'static str);

struct Fixed;

impl PinentryHandler for Fixed {
    type Secret = Vec<u8>;

    fn get_pin(&mut self, _: &PinentryRequest) -> Result<Self::Secret, ErrorCode> {
        Ok(b"pass%word\r\n\0".to_vec())
    }

    fn confirm(&mut self, _: &PinentryRequest, _: bool) -> Result<(), ErrorCode> {
        Err(ErrorCode::PINENTRY_NOT_CONFIRMED)
    }

    fn message(&mut self, _: &PinentryRequest) -> Result<(), ErrorCode> {
        Ok(())
    }
}

fn check_lines(data: &[u8]) -> Result<(), Violation> {
    let mut reader = LineReader::new(Cursor::new(data));
    let mut encoded = Vec::new();
    loop {
        match reader.read_line() {
            Ok(Some(line)) => {
                encoded.clear();
                line.encode_into(&mut encoded)
                    .map_err(|_| Violation("parsed line does not encode"))?;
                if Line::parse(&encoded) != Ok(line) {
                    return Err(Violation("encode/parse round trip differs"));
                }
                if matches!(line, Line::Data(_)) && line.data().is_none() {
                    return Err(Violation("valid data line does not decode"));
                }
            }
            Ok(None) | Err(Error::Parse(ParseError::Truncated) | Error::Io(_)) => return Ok(()),
            Err(Error::Parse(_)) => {}
            Err(_) => return Err(Violation("unexpected reader error")),
        }
    }
}

fn check_server(data: &[u8]) -> Result<(), Violation> {
    let info = PinentryInfo {
        flavor: "fuzz".to_owned(),
        version: "0".to_owned(),
        pid: 1,
    };
    let mut output = Vec::new();
    let _ = PinentryServer::new(Cursor::new(data), &mut output, info, Fixed).run();
    let mut reader = LineReader::new(Cursor::new(&output));
    let mut lines = 0_usize;
    loop {
        match reader.read_line() {
            Ok(Some(_)) => lines += 1,
            Ok(None) => break,
            Err(_) => return Err(Violation("server wrote a malformed line")),
        }
    }
    if lines == 0 {
        return Err(Violation("server wrote no greeting"));
    }
    Ok(())
}

fn check_client(data: &[u8]) -> Result<(), Violation> {
    let mut sent = Vec::new();
    let mut client = AgentClient::new(Cursor::new(data), &mut sent);
    let _ = client.read_greeting();
    let _ = client.request("GETINFO", b"version");
    let command = Line::Command {
        name: "PKSIGN",
        params: b"",
    };
    #[allow(clippy::redundant_closure_for_method_calls)]
    let _ = client.transact(&command, |_| Ok(()), |answer| answer.end());
    let mut reader = LineReader::new(Cursor::new(&sent));
    loop {
        match reader.read_line() {
            Ok(Some(_)) => {}
            Ok(None) => return Ok(()),
            Err(_) => return Err(Violation("client wrote a malformed line")),
        }
    }
}

/// Feeds `data` to the line reader, the pinentry server and the agent client.
///
/// Returns `Err` when an invariant breaks: a parsed line that does not
/// survive re-encoding, or a reply that the crate itself would reject. A
/// panic is a bug as well. Used by the fuzz target and the smoke test.
pub fn exercise(data: &[u8]) -> Result<(), Violation> {
    check_lines(data)?;
    check_server(data)?;
    check_client(data)
}
