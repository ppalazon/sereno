//! The pinentry server, driven by a scripted Assuan client over in-memory streams.

// Tests may panic: a failed expectation is the failure report.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::io::Cursor;

use sp_assuan::{ErrorCode, PinentryHandler, PinentryInfo, PinentryRequest, PinentryServer};

struct Scripted {
    pin: Result<Vec<u8>, ErrorCode>,
    confirm: Result<(), ErrorCode>,
    seen: Vec<(&'static str, PinentryRequest)>,
}

impl Scripted {
    fn with_pin(pin: &[u8]) -> Self {
        Self {
            pin: Ok(pin.to_vec()),
            confirm: Ok(()),
            seen: Vec::new(),
        }
    }
}

impl PinentryHandler for Scripted {
    type Secret = Vec<u8>;

    fn get_pin(&mut self, request: &PinentryRequest) -> Result<Vec<u8>, ErrorCode> {
        self.seen.push(("GETPIN", request.clone()));
        self.pin.clone()
    }

    fn confirm(&mut self, request: &PinentryRequest, one_button: bool) -> Result<(), ErrorCode> {
        self.seen.push((
            if one_button { "CONFIRM1" } else { "CONFIRM" },
            request.clone(),
        ));
        self.confirm
    }

    fn message(&mut self, request: &PinentryRequest) -> Result<(), ErrorCode> {
        self.seen.push(("MESSAGE", request.clone()));
        Ok(())
    }
}

fn info() -> PinentryInfo {
    PinentryInfo {
        flavor: "sp".to_owned(),
        version: "0.1".to_owned(),
        pid: 4242,
    }
}

/// Runs a session and returns the output, the handler and the result of `run`.
fn session(input: &[u8], handler: Scripted) -> (String, Scripted, Result<(), String>) {
    let mut output = Vec::new();
    let mut server = PinentryServer::new(Cursor::new(input.to_vec()), &mut output, info(), handler);
    let result = server.run().map_err(|e| e.to_string());
    let Scripted { pin, confirm, seen } = Scripted {
        pin: server.handler().pin.clone(),
        confirm: server.handler().confirm,
        seen: server.handler().seen.clone(),
    };
    drop(server);
    (
        String::from_utf8(output).expect("ASCII output"),
        Scripted { pin, confirm, seen },
        result,
    )
}

#[test]
fn a_getpin_exchange_returns_the_secret_in_a_data_line() {
    let script = b"OPTION lc-ctype=en_US.UTF-8\n\
        SETDESC Unlock%0Akey 1%2F2\n\
        SETPROMPT Passphrase:\n\
        SETTITLE Secure Pinentry\n\
        SETERROR Bad passphrase\n\
        SETOK _OK\n\
        SETCANCEL _Cancel\n\
        SETNOTOK _No\n\
        SETQUALITYBAR\n\
        GETPIN\n\
        BYE\n";
    let (out, handler, result) = session(script, Scripted::with_pin(b"s3cr%t\n"));
    assert_eq!(result, Ok(()));
    assert_eq!(
        out,
        "OK Pleased to meet you\n\
         OK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\n\
         D s3cr%25t%0A\nOK\n\
         OK closing connection\n"
    );
    let (command, request) = handler.seen.first().expect("handler called");
    assert_eq!(*command, "GETPIN");
    assert_eq!(request.description.as_deref(), Some("Unlock\nkey 1/2"));
    assert_eq!(request.prompt.as_deref(), Some("Passphrase:"));
    assert_eq!(request.title.as_deref(), Some("Secure Pinentry"));
    assert_eq!(request.error.as_deref(), Some("Bad passphrase"));
    assert_eq!(request.ok_label.as_deref(), Some("_OK"));
    assert_eq!(request.cancel_label.as_deref(), Some("_Cancel"));
    assert_eq!(request.not_ok_label.as_deref(), Some("_No"));
    assert_eq!(request.quality_bar.as_deref(), Some(""));
    let option = request.option("lc-ctype").expect("option stored");
    assert_eq!(option.value.as_deref(), Some("en_US.UTF-8"));
}

#[test]
fn a_cancelled_getpin_answers_err_with_the_pinentry_cancel_code() {
    let mut handler = Scripted::with_pin(b"");
    handler.pin = Err(ErrorCode::PINENTRY_CANCELED);
    let (out, _, _) = session(b"GETPIN\n", handler);
    assert_eq!(
        out,
        "OK Pleased to meet you\nERR 83886179 Operation cancelled <Pinentry>\n"
    );
}

#[test]
fn a_timeout_is_reported_as_a_timeout_not_a_cancel() {
    let mut handler = Scripted::with_pin(b"");
    handler.pin = Err(ErrorCode::PINENTRY_TIMEOUT);
    let (out, _, _) = session(b"GETPIN\n", handler);
    assert!(out.contains("ERR 83886142 Timeout <Pinentry>\n"));
}

#[test]
fn confirm_and_message_reach_the_handler_with_their_flags() {
    let mut handler = Scripted::with_pin(b"");
    handler.confirm = Err(ErrorCode::PINENTRY_NOT_CONFIRMED);
    let script = b"SETDESC Really?\nCONFIRM\nCONFIRM --one-button\nMESSAGE\n";
    let (out, handler, _) = session(script, handler);
    assert_eq!(
        out,
        "OK Pleased to meet you\nOK\n\
         ERR 83886194 Not confirmed <Pinentry>\n\
         ERR 83886194 Not confirmed <Pinentry>\n\
         OK\n"
    );
    let names: Vec<_> = handler.seen.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, ["CONFIRM", "CONFIRM1", "MESSAGE"]);
}

#[test]
fn setting_the_error_text_applies_to_one_action_only() {
    let script = b"SETDESC d\nSETERROR bad\nGETPIN\nGETPIN\n";
    let (_, handler, _) = session(script, Scripted::with_pin(b"x"));
    let errors: Vec<_> = handler.seen.iter().map(|(_, r)| r.error.clone()).collect();
    assert_eq!(errors, [Some("bad".to_owned()), None]);
    assert_eq!(handler.seen[1].1.description.as_deref(), Some("d"));
}

#[test]
fn reset_clears_texts_but_keeps_options() {
    let script = b"OPTION grab\nSETDESC d\nRESET\nGETPIN\n";
    let (out, handler, _) = session(script, Scripted::with_pin(b"x"));
    assert!(out.starts_with("OK Pleased to meet you\nOK\nOK\nOK\nD x\nOK\n"));
    let request = &handler.seen[0].1;
    assert_eq!(request.description, None);
    assert!(request.option("grab").is_some());
}

#[test]
fn getinfo_answers_known_queries_and_rejects_others() {
    let script = b"GETINFO version\nGETINFO pid\nGETINFO flavor\nGETINFO nonsense\n";
    let (out, _, _) = session(script, Scripted::with_pin(b""));
    assert_eq!(
        out,
        "OK Pleased to meet you\nD 0.1\nOK\nD 4242\nOK\nD sp\nOK\n\
         ERR 83886360 IPC parameter error <Pinentry>\n"
    );
}

#[test]
fn unknown_and_misplaced_lines_are_errors_and_the_session_continues() {
    let script = b"NOSUCHCMD arg\nD abc\nEND\nOK\nsetdesc lower\nSETDESC fine\nBYE\n";
    let (out, _, result) = session(script, Scripted::with_pin(b""));
    assert_eq!(result, Ok(()));
    assert_eq!(
        out,
        "OK Pleased to meet you\n\
         ERR 83886355 Unknown IPC command <Pinentry>\n\
         ERR 83886355 Unknown IPC command <Pinentry>\n\
         ERR 83886355 Unknown IPC command <Pinentry>\n\
         ERR 83886355 Unknown IPC command <Pinentry>\n\
         ERR 83886356 IPC syntax error <Pinentry>\n\
         OK\nOK closing connection\n"
    );
}

#[test]
fn hostile_input_gets_an_error_each_and_never_reaches_the_handler() {
    let mut script = Vec::new();
    script.extend_from_slice(b"SETDESC ");
    script.extend(std::iter::repeat_n(b'a', 4000));
    script.extend_from_slice(
        b"\nSETDESC bad%zz\nSETDESC nul%00\nSETDESC a\0b\nSETDESC \xff\xfe\nSETDESC cr\r\n\n",
    );
    script.extend_from_slice(b"GETPIN\n");
    let (out, handler, result) = session(&script, Scripted::with_pin(b"x"));
    assert_eq!(result, Ok(()));
    assert_eq!(
        out,
        "OK Pleased to meet you\n\
         ERR 83886343 Line passed to IPC too long <Pinentry>\n\
         ERR 83886356 IPC syntax error <Pinentry>\n\
         ERR 83886356 IPC syntax error <Pinentry>\n\
         ERR 83886356 IPC syntax error <Pinentry>\n\
         ERR 83886360 IPC parameter error <Pinentry>\n\
         ERR 83886356 IPC syntax error <Pinentry>\n\
         ERR 83886356 IPC syntax error <Pinentry>\n\
         D x\nOK\n"
    );
    let request = &handler.seen[0].1;
    assert_eq!(request.description, None);
}

#[test]
fn a_truncated_last_line_ends_the_session_with_an_error() {
    let (out, _, result) = session(b"SETDESC a\nGETP", Scripted::with_pin(b""));
    assert_eq!(out, "OK Pleased to meet you\nOK\n");
    assert!(result.is_err());
}

#[test]
fn end_of_input_ends_the_session_cleanly() {
    let (out, _, result) = session(b"", Scripted::with_pin(b""));
    assert_eq!(out, "OK Pleased to meet you\n");
    assert_eq!(result, Ok(()));
}

#[test]
fn a_long_secret_is_split_over_data_lines_that_decode_to_the_secret() {
    let secret: Vec<u8> = std::iter::repeat_n(b"p%\n", 700)
        .flatten()
        .copied()
        .collect();
    let (out, _, _) = session(b"GETPIN\n", Scripted::with_pin(&secret));
    let mut decoded = Vec::new();
    for line in out.lines().filter_map(|l| l.strip_prefix("D ")) {
        assert!(line.len() + 2 <= 1000);
        decoded.extend(sp_assuan::unescape(line.as_bytes()).expect("decodes"));
    }
    assert_eq!(decoded, secret);
}

#[test]
fn options_are_bounded() {
    let mut script = Vec::new();
    for i in 0..70 {
        script.extend_from_slice(format!("OPTION name{i}=v\n").as_bytes());
    }
    let (out, _, _) = session(&script, Scripted::with_pin(b""));
    let errs = out
        .lines()
        .filter(|l| l.starts_with("ERR 83886353 "))
        .count();
    assert_eq!(errs, 6);
}

#[test]
fn clearpassphrase_is_acknowledged_with_ok() {
    let (output, handler, result) = session(
        b"CLEARPASSPHRASE n/D1B10964EEF440C171B08245F67E9240C4DDD145\nBYE\n",
        Scripted::with_pin(b""),
    );
    result.expect("a clean session");
    assert_eq!(
        output,
        "OK Pleased to meet you\nOK\nOK closing connection\n"
    );
    assert_eq!(handler.seen, []);
}
