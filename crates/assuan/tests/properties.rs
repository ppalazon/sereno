//! Property tests: round trips and "never panics" over arbitrary input.

// Tests may panic: a failed expectation is the failure report.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::io::{BufReader, Cursor};

use proptest::prelude::*;
use sereno_assuan::{
    Error, Line, LineReader, LineWriter, MAX_LINE_LEN, ParseError, escape_data_into,
    escape_param_into, fuzzing, unescape, unescape_text,
};

/// Bytes that make lines interesting: syntax characters, escapes, controls.
fn tricky_bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    let alphabet: Vec<u8> = b"ABDEKNOPRSTUXYZ_ 0123456789%aF#\n\r\0\xff".to_vec();
    prop::collection::vec(
        prop_oneof![
            4 => prop::sample::select(alphabet),
            1 => any::<u8>(),
        ],
        0..max,
    )
}

fn command_name() -> impl Strategy<Value = String> {
    "[A-Z][A-Z0-9_]{0,15}".prop_filter("reserved word", |n| {
        !matches!(
            n.as_str(),
            "D" | "END" | "CAN" | "OK" | "ERR" | "S" | "INQUIRE"
        )
    })
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn parse_never_panics_and_accepted_lines_round_trip(raw in tricky_bytes(1100)) {
        if let Ok(line) = Line::parse(&raw) {
            prop_assert!(raw.len() <= MAX_LINE_LEN);
            let mut out = Vec::new();
            line.encode_into(&mut out).expect("an accepted line encodes");
            prop_assert!(out.len() <= raw.len());
            prop_assert_eq!(Line::parse(&out), Ok(line));
        }
    }

    #[test]
    fn rejected_lines_never_hide_a_forbidden_byte(raw in tricky_bytes(300)) {
        let result = Line::parse(&raw);
        if raw.contains(&b'\r') {
            prop_assert!(result.is_err());
        }
        if raw.contains(&b'\n') {
            prop_assert!(result.is_err());
        }
        if raw.contains(&0) && !raw.starts_with(b"D ") {
            prop_assert!(result.is_err());
        }
        if raw.len() > MAX_LINE_LEN {
            prop_assert_eq!(result, Err(ParseError::TooLong));
        }
    }

    #[test]
    fn data_escaping_round_trips(data in prop::collection::vec(any::<u8>(), 0..2000)) {
        let mut escaped = Vec::new();
        escape_data_into(&data, &mut escaped);
        prop_assert!(!escaped.iter().any(|b| matches!(b, b'\r' | b'\n')));
        prop_assert_eq!(unescape(&escaped), Ok(data));
    }

    #[test]
    fn param_escaping_round_trips_text_and_rejects_nul(data in prop::collection::vec(any::<u8>(), 0..500)) {
        let mut escaped = Vec::new();
        escape_param_into(&data, &mut escaped);
        let decoded = unescape_text(&escaped);
        if data.contains(&0) {
            prop_assert_eq!(decoded, Err(ParseError::EmbeddedNul));
        } else {
            prop_assert_eq!(decoded, Ok(data));
        }
    }

    #[test]
    fn written_data_reads_back_identical(data in prop::collection::vec(any::<u8>(), 0..4000)) {
        let mut wire = Vec::new();
        LineWriter::new(&mut wire).write_data(&data).expect("writes");
        let mut reader = LineReader::new(Cursor::new(&wire));
        let mut back = Vec::new();
        while let Some(raw) = reader.read_raw().expect("raw") {
            prop_assert!(raw.len() <= MAX_LINE_LEN);
            let line = Line::parse(raw).expect("every written line parses");
            back.extend(line.data().expect("data line"));
        }
        prop_assert_eq!(back, data);
    }

    #[test]
    fn written_commands_read_back_equal(
        name in command_name(),
        params in prop::collection::vec(1_u8..=255, 0..300),
    ) {
        let mut wire = Vec::new();
        LineWriter::new(&mut wire)
            .command_with_params(&name, &params)
            .expect("writes");
        let mut reader = LineReader::new(Cursor::new(&wire));
        let Some(Line::Command { name: got, params: escaped }) = reader.read_line().expect("line") else {
            return Err(TestCaseError::fail("not a command"));
        };
        prop_assert_eq!(got, name.as_str());
        prop_assert_eq!(unescape_text(escaped), Ok(params));
    }

    #[test]
    fn reader_survives_any_stream_and_ignores_buffer_size(
        raw in tricky_bytes(6000),
        capacity in 1_usize..64,
    ) {
        fn drain<R: std::io::BufRead>(mut reader: LineReader<R>) -> Vec<Result<Vec<u8>, ParseError>> {
            let mut out = Vec::new();
            loop {
                match reader.read_raw() {
                    Ok(Some(line)) => out.push(Ok(line.to_vec())),
                    Ok(None) => return out,
                    Err(Error::Parse(e)) => {
                        out.push(Err(e));
                        if e == ParseError::Truncated {
                            return out;
                        }
                    }
                    Err(e) => panic!("unexpected {e}"),
                }
            }
        }
        let whole = drain(LineReader::new(Cursor::new(&raw)));
        let chunked = drain(LineReader::new(BufReader::with_capacity(capacity, Cursor::new(&raw))));
        prop_assert_eq!(&whole, &chunked);
        for line in whole.iter().flatten() {
            prop_assert!(line.len() <= MAX_LINE_LEN);
        }
    }

    #[test]
    fn servers_and_clients_hold_their_invariants_on_arbitrary_input(raw in tricky_bytes(3000)) {
        prop_assert_eq!(fuzzing::exercise(&raw), Ok(()));
    }
}
