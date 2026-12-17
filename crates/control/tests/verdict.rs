//! The Gate's verdict on a PIN, as the PIN prompt helper reads it from its stdin pipe.
#![allow(clippy::unwrap_used)]

use std::io::{self, Cursor};

use sereno_control::PinVerdict;

fn read(bytes: &[u8]) -> io::Result<PinVerdict> {
    PinVerdict::read_from(&mut Cursor::new(bytes))
}

#[test]
fn every_verdict_survives_the_wire() {
    for verdict in [
        PinVerdict::Accepted,
        PinVerdict::Wrong { attempts_left: 1 },
        PinVerdict::Wrong { attempts_left: 2 },
        PinVerdict::LockedOut,
        PinVerdict::Closed,
    ] {
        let mut wire = Vec::new();
        verdict.write_to(&mut wire).unwrap();
        assert_eq!(read(&wire).unwrap(), verdict);
    }
}

#[test]
fn only_a_wrong_pin_keeps_the_prompt_open() {
    assert!(PinVerdict::Accepted.ends_prompt());
    assert!(PinVerdict::LockedOut.ends_prompt());
    assert!(PinVerdict::Closed.ends_prompt());
    assert!(!PinVerdict::Wrong { attempts_left: 2 }.ends_prompt());
}

#[test]
fn verdicts_come_one_line_at_a_time() {
    let mut input = Cursor::new(&b"wrong 2\nwrong 1\nlocked-out\n"[..]);
    assert_eq!(
        PinVerdict::read_from(&mut input).unwrap(),
        PinVerdict::Wrong { attempts_left: 2 }
    );
    assert_eq!(
        PinVerdict::read_from(&mut input).unwrap(),
        PinVerdict::Wrong { attempts_left: 1 }
    );
    assert_eq!(
        PinVerdict::read_from(&mut input).unwrap(),
        PinVerdict::LockedOut
    );
    assert_eq!(
        PinVerdict::read_from(&mut input).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn anything_but_a_verdict_is_an_error() {
    for bad in [
        &b""[..],
        b"\n",
        b"accepted",
        b"accepted\r\n",
        b"ACCEPTED\n",
        b"accepted \n",
        b"wrong\n",
        b"wrong \n",
        b"wrong 0\n",
        b"wrong 256\n",
        b"wrong 1234\n",
        b"wrong -1\n",
        b"wrong 2 3\n",
        b"wrong two\n",
        b"1234\n",
        b"this line is far longer than any verdict needs to be\n",
        b"\xff\xfe\n",
    ] {
        assert!(read(bad).is_err(), "{bad:?}");
    }
}
