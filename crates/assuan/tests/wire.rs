//! The line grammar, framing limits and error codes, through the public API.

// Tests may panic: a failed expectation is the failure report.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::io::Cursor;

use sereno_assuan::{
    Code, Error, ErrorCode, Line, LineReader, LineWriter, MAX_LINE_LEN, ParseError, Source,
    unescape, unescape_text,
};

fn encode(line: &Line<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    line.encode_into(&mut out).expect("encodes");
    out
}

#[test]
fn well_formed_lines_parse_to_their_variant() {
    let cases: Vec<(&[u8], Line<'_>)> = vec![
        (b"# hello", Line::Comment(b" hello")),
        (
            b"SETDESC Enter%0Apassphrase",
            Line::Command {
                name: "SETDESC",
                params: b"Enter%0Apassphrase",
            },
        ),
        (
            b"BYE",
            Line::Command {
                name: "BYE",
                params: b"",
            },
        ),
        (
            b"OPTION   lc-ctype=C",
            Line::Command {
                name: "OPTION",
                params: b"lc-ctype=C",
            },
        ),
        (b"D abc%25def", Line::Data(b"abc%25def")),
        (b"END", Line::End),
        (b"CAN", Line::Cancel),
        (b"OK", Line::Ok(b"")),
        (b"OK Pleased to meet you", Line::Ok(b"Pleased to meet you")),
        (
            b"ERR 83886179 Operation cancelled <Pinentry>",
            Line::Err {
                code: ErrorCode::PINENTRY_CANCELED,
                description: b"Operation cancelled <Pinentry>",
            },
        ),
        (
            b"S PROGRESS tick 1 2",
            Line::Status {
                keyword: "PROGRESS",
                text: b"tick 1 2",
            },
        ),
        (
            b"INQUIRE PASSPHRASE",
            Line::Inquire {
                keyword: "PASSPHRASE",
                params: b"",
            },
        ),
    ];
    for (wire, expected) in cases {
        assert_eq!(
            Line::parse(wire),
            Ok(expected),
            "{}",
            String::from_utf8_lossy(wire)
        );
    }
}

#[test]
fn encoding_a_parsed_line_gives_back_the_wire_form() {
    for wire in [
        &b"# hello"[..],
        b"SETDESC Enter%0Apassphrase",
        b"BYE",
        b"D abc%25def",
        b"END",
        b"OK Pleased to meet you",
        b"ERR 83886179 Operation cancelled <Pinentry>",
        b"ERR 275",
        b"S PROGRESS tick 1 2",
        b"INQUIRE PASSPHRASE",
    ] {
        let line = Line::parse(wire).expect("parses");
        assert_eq!(encode(&line), wire);
    }
}

#[test]
fn malformed_lines_are_rejected_with_a_reason() {
    let long = vec![b'A'; MAX_LINE_LEN + 1];
    let cases: Vec<(&[u8], ParseError)> = vec![
        (b"", ParseError::Empty),
        (&long, ParseError::TooLong),
        (b"SETDESC a\rb", ParseError::EmbeddedCr),
        (b"SETDESC a\r", ParseError::EmbeddedCr),
        (b"SETDESC a\nb", ParseError::EmbeddedLf),
        (b"SETDESC a\0b", ParseError::EmbeddedNul),
        (b"OK a\0b", ParseError::EmbeddedNul),
        (b"# a\0b", ParseError::EmbeddedNul),
        (b"SETDESC a%00b", ParseError::EmbeddedNul),
        (b"SETDESC 100%", ParseError::InvalidEscape),
        (b"SETDESC 100%4", ParseError::InvalidEscape),
        (b"SETDESC 100%zz", ParseError::InvalidEscape),
        (b"D a%2", ParseError::InvalidEscape),
        (b"setdesc a", ParseError::InvalidName),
        (b"SET-DESC a", ParseError::InvalidName),
        (b"1CMD", ParseError::InvalidName),
        (b" CMD", ParseError::InvalidName),
        (b"ERR", ParseError::InvalidErrorCode),
        (b"ERR abc", ParseError::InvalidErrorCode),
        (b"ERR -1", ParseError::InvalidErrorCode),
        (b"ERR 4294967296", ParseError::InvalidErrorCode),
        (b"S", ParseError::InvalidKeyword),
        (b"INQUIRE ", ParseError::InvalidKeyword),
        (b"END now", ParseError::UnexpectedParameters),
        (b"CAN x", ParseError::UnexpectedParameters),
    ];
    for (wire, expected) in cases {
        assert_eq!(
            Line::parse(wire),
            Err(expected),
            "{}",
            String::from_utf8_lossy(wire)
        );
    }
}

#[test]
fn a_data_line_may_carry_a_raw_nul_as_the_real_agent_sends_it() {
    assert_eq!(Line::parse(b"D a\0b"), Ok(Line::Data(b"a\0b")));
    let line = Line::parse(b"D a\0b%25").expect("parses");
    assert_eq!(line.data(), Some(b"a\0b%".to_vec()));
}

#[test]
fn line_limit_is_a_thousand_bytes_before_the_line_feed() {
    let mut ok = b"SETDESC ".to_vec();
    ok.resize(MAX_LINE_LEN, b'a');
    assert!(Line::parse(&ok).is_ok());
    ok.push(b'a');
    assert_eq!(Line::parse(&ok), Err(ParseError::TooLong));
}

#[test]
fn reader_splits_lines_and_reports_a_clean_end() {
    let mut reader = LineReader::new(Cursor::new(&b"BYE\n# c\n"[..]));
    assert_eq!(
        reader.read_line().expect("line"),
        Some(Line::Command {
            name: "BYE",
            params: b""
        })
    );
    assert_eq!(
        reader.read_line().expect("line"),
        Some(Line::Comment(b" c"))
    );
    assert!(reader.read_line().expect("eof").is_none());
}

#[test]
fn reader_rejects_a_line_without_terminator_at_end_of_stream() {
    let mut reader = LineReader::new(Cursor::new(&b"BYE"[..]));
    assert!(matches!(
        reader.read_line(),
        Err(Error::Parse(ParseError::Truncated))
    ));
}

#[test]
fn reader_skips_an_oversize_line_and_stays_in_sync() {
    let mut input = vec![b'A'; 5000];
    input.push(b'\n');
    input.extend_from_slice(b"BYE\n");
    // A tiny buffer capacity forces the line to arrive in many chunks.
    let mut reader = LineReader::new(std::io::BufReader::with_capacity(7, Cursor::new(input)));
    assert!(matches!(
        reader.read_line(),
        Err(Error::Parse(ParseError::TooLong))
    ));
    assert_eq!(
        reader.read_line().expect("next line"),
        Some(Line::Command {
            name: "BYE",
            params: b""
        })
    );
}

#[test]
fn reader_accepts_exactly_the_longest_line_and_rejects_one_more() {
    let mut line = b"SETDESC ".to_vec();
    line.resize(MAX_LINE_LEN, b'a');
    let mut input = line.clone();
    input.push(b'\n');
    line.push(b'a');
    input.extend_from_slice(&line);
    input.push(b'\n');
    let mut reader = LineReader::new(Cursor::new(input));
    assert!(reader.read_line().expect("max line").is_some());
    assert!(matches!(
        reader.read_line(),
        Err(Error::Parse(ParseError::TooLong))
    ));
}

#[test]
fn reader_rejects_cr_nul_and_bad_escapes_in_a_stream() {
    let mut reader = LineReader::new(Cursor::new(
        &b"SETDESC a\r\nSETDESC b\0\nSETDESC %x\nBYE\n"[..],
    ));
    assert!(matches!(
        reader.read_line(),
        Err(Error::Parse(ParseError::EmbeddedCr))
    ));
    assert!(matches!(
        reader.read_line(),
        Err(Error::Parse(ParseError::EmbeddedNul))
    ));
    assert!(matches!(
        reader.read_line(),
        Err(Error::Parse(ParseError::InvalidEscape))
    ));
    assert!(reader.read_line().expect("line").is_some());
}

#[test]
fn writer_escapes_data_and_splits_it_into_lines_within_the_limit() {
    let data: Vec<u8> = (0..5000_u32)
        .map(|i| match i % 7 {
            0 => b'%',
            1 => b'\n',
            2 => b'\r',
            3 => 0,
            _ => b'a',
        })
        .collect();
    let mut out = Vec::new();
    {
        let mut writer = LineWriter::new(&mut out);
        writer.write_data(&data).expect("writes");
        writer.ok(b"").expect("ok");
    }
    assert!(out.ends_with(b"OK\n"));
    let mut reader = LineReader::new(Cursor::new(&out));
    let mut decoded = Vec::new();
    let mut lines = 0;
    while let Some(raw) = reader.read_raw().expect("raw") {
        assert!(raw.len() <= MAX_LINE_LEN);
        if let Ok(Line::Data(payload)) = Line::parse(raw) {
            decoded.extend(unescape(payload).expect("decodes"));
            lines += 1;
        }
    }
    assert!(lines > 1);
    assert_eq!(decoded, data);
}

#[test]
fn writer_never_emits_an_unparseable_or_oversize_line() {
    let mut out = Vec::new();
    let mut writer = LineWriter::new(&mut out);
    let too_long = vec![b'a'; MAX_LINE_LEN];
    assert!(matches!(
        writer.ok(&too_long),
        Err(Error::Parse(ParseError::TooLong))
    ));
    assert!(matches!(
        writer.status("PROGRESS", b"a\nb"),
        Err(Error::Parse(ParseError::EmbeddedLf))
    ));
    assert!(matches!(
        writer.command_with_params("SETDESC", b"a\0b"),
        Err(Error::Parse(ParseError::EmbeddedNul))
    ));
    assert!(matches!(
        writer.status("BAD KEYWORD", b""),
        Err(Error::Parse(_))
    ));
    assert_eq!(out, b"");
}

#[test]
fn command_parameters_round_trip_through_escaping() {
    let params = b" leading space, 100% sure\nsecond line\r";
    let mut out = Vec::new();
    LineWriter::new(&mut out)
        .command_with_params("SETDESC", params)
        .expect("writes");
    assert_eq!(
        out,
        b"SETDESC %20leading space, 100%25 sure%0Asecond line%0D\n"
    );
    let mut reader = LineReader::new(Cursor::new(&out));
    let Some(Line::Command {
        name,
        params: escaped,
    }) = reader.read_line().expect("line")
    else {
        panic!("not a command");
    };
    assert_eq!(name, "SETDESC");
    assert_eq!(unescape_text(escaped).expect("decodes"), params);
}

#[test]
fn error_codes_use_the_gpg_error_layout() {
    assert_eq!(ErrorCode::PINENTRY_CANCELED.raw(), 83_886_179);
    assert_eq!(ErrorCode::PINENTRY_NOT_CONFIRMED.raw(), 83_886_194);
    assert_eq!(ErrorCode::PINENTRY_TIMEOUT.raw(), 83_886_142);
    assert_eq!(
        ErrorCode::new(Source::GPG_AGENT, Code::CANCELED).raw(),
        67_108_864 + 99
    );
    assert_eq!(
        ErrorCode::new(Source::GPG_AGENT, Code::NOT_SUPPORTED).raw(),
        67_108_864 + 60
    );
    assert_eq!(
        ErrorCode::new(Source::ASSUAN, Code::ASS_SYNTAX).raw(),
        251_658_240 + 276
    );
    let code = ErrorCode::from_raw(83_886_355);
    assert_eq!(code.source(), Source::PINENTRY);
    assert_eq!(code.code(), Code::ASS_UNKNOWN_CMD);
    assert_eq!(code.description(), "Unknown IPC command <Pinentry>");
    assert_eq!(
        ErrorCode::new(Source::GPG_AGENT, Code::NOT_IMPLEMENTED)
            .with_source(Source::PINENTRY)
            .raw(),
        83_886_080 + 69
    );
}

#[test]
fn parse_errors_map_to_assuan_codes() {
    let code = |e: ParseError| e.error_code(Source::PINENTRY).raw();
    assert_eq!(code(ParseError::TooLong), 83_886_080 + 263);
    assert_eq!(code(ParseError::Truncated), 83_886_080 + 262);
    assert_eq!(code(ParseError::InvalidEscape), 83_886_080 + 276);
    assert_eq!(code(ParseError::InvalidUtf8), 83_886_080 + 280);
}
