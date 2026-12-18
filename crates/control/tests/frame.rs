//! The control socket frame, through a socket pair as the Gate and the pinentry use it.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use sereno_control::{
    FrameError, Keygrip, Reply, SendError, read_paste_notice, read_pending_pin, send_paste_notice,
    send_pending_pin, write_reply,
};

const GRIP: &str = "D1B10964EEF440C171B08245F67E9240C4DDD145";

fn socket_path(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("spc-{label}-{}", std::process::id()))
}

#[test]
fn a_pin_reaches_the_receiver_with_its_keygrip() {
    let path = socket_path("ok");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let (done, server) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let pending = read_pending_pin(&mut stream).unwrap();
        write_reply(&mut stream, Reply::Accepted).unwrap();
        done.send(pending).unwrap();
    });
    let grip = Keygrip::parse(GRIP.to_ascii_lowercase().as_bytes()).unwrap();
    send_pending_pin(&path, &grip, b"0427").unwrap();
    // A sender that never connected fails here, instead of leaving the test waiting for ever.
    let pending = server.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(pending.keygrip.as_str(), GRIP);
    assert_eq!(pending.pin.as_bytes(), b"0427");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_refusal_is_an_error_for_the_sender() {
    let path = socket_path("refused");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = read_pending_pin(&mut stream).unwrap();
        write_reply(&mut stream, Reply::Rejected).unwrap();
    });
    let grip = Keygrip::parse(GRIP.as_bytes()).unwrap();
    let err = send_pending_pin(&path, &grip, b"0427").unwrap_err();
    assert!(matches!(err, SendError::Refused(Reply::Rejected)), "{err}");
    server.join().unwrap();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn only_four_digits_are_sent() {
    let grip = Keygrip::parse(GRIP.as_bytes()).unwrap();
    let path = socket_path("never");
    for pin in [&b"123"[..], b"12345", b"12a4", b""] {
        assert!(matches!(
            send_pending_pin(&path, &grip, pin),
            Err(SendError::Invalid)
        ));
    }
}

#[test]
fn malformed_frames_are_refused() {
    let good = {
        let mut frame = vec![1u8];
        frame.extend_from_slice(GRIP.as_bytes());
        frame.extend_from_slice(b"1234");
        frame
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("bad version", {
            let mut f = good.clone();
            f[0] = 2;
            f
        }),
        ("bad grip", {
            let mut f = good.clone();
            f[5] = b'Z';
            f
        }),
        ("bad digit", {
            let mut f = good.clone();
            f[41] = b'x';
            f
        }),
    ];
    for (label, frame) in cases {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        // A reader that wants more bytes than the frame has fails here instead of hanging.
        b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        a.write_all(&frame).unwrap();
        assert!(
            matches!(read_pending_pin(&mut b), Err(FrameError::Malformed)),
            "{label}"
        );
    }
    // A short frame is an I/O error, not a panic.
    let (mut a, mut b) = UnixStream::pair().unwrap();
    a.write_all(&good[..10]).unwrap();
    drop(a);
    assert!(matches!(read_pending_pin(&mut b), Err(FrameError::Io(_))));
}

#[test]
fn a_paste_notice_reaches_the_receiver_with_its_keygrip() {
    let path = socket_path("paste");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let (done, server) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let keygrip = read_paste_notice(&mut stream).unwrap();
        write_reply(&mut stream, Reply::Accepted).unwrap();
        done.send(keygrip).unwrap();
    });
    let grip = Keygrip::parse(GRIP.as_bytes()).unwrap();
    send_paste_notice(&path, &grip).unwrap();
    assert_eq!(
        server
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .as_str(),
        GRIP
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_paste_notice_with_a_bad_keygrip_is_malformed() {
    let mut frame = vec![3u8];
    frame.extend_from_slice(b"not a keygrip, not a keygrip, not a keygr");
    assert!(matches!(
        read_paste_notice(&mut frame.as_slice()),
        Err(FrameError::Malformed)
    ));
    let mut wrong_kind = vec![1u8];
    wrong_kind.extend_from_slice(GRIP.as_bytes());
    assert!(matches!(
        read_paste_notice(&mut wrong_kind.as_slice()),
        Err(FrameError::Malformed)
    ));
}

/// What a fake Gate saw of one `send_pending_pin`.
struct Seen {
    /// The first 45 bytes: the version, the keygrip and the PIN.
    frame: [u8; 45],
    /// Whatever came after them, until the sender closed the connection.
    trailing: Vec<u8>,
}

/// A Gate that reads exactly one 45-byte frame and answers with the raw byte `reply`. It tells
/// the test that the frame arrived before it answers, so a sender that never connected is
/// noticed without waiting for a thread.
fn fake_gate(label: &str, reply: u8) -> (PathBuf, Receiver<()>, JoinHandle<Seen>) {
    let path = socket_path(label);
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let (arrived, received) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut frame = [0u8; 45];
        stream.read_exact(&mut frame).unwrap();
        arrived.send(()).unwrap();
        stream.write_all(&[reply]).unwrap();
        let mut trailing = Vec::new();
        stream.read_to_end(&mut trailing).unwrap();
        Seen { frame, trailing }
    });
    (path, received, server)
}

#[test]
fn the_frame_on_the_wire_is_45_bytes_and_a_reply_of_zero_is_success() {
    let (path, received, server) = fake_gate("wire", 0);
    let grip = Keygrip::parse(GRIP.to_ascii_lowercase().as_bytes()).unwrap();
    send_pending_pin(&path, &grip, b"0427").unwrap();
    received
        .try_recv()
        .expect("send_pending_pin returned Ok without sending anything to the Gate");
    let seen = server.join().unwrap();
    let mut expected = vec![1u8];
    expected.extend_from_slice(GRIP.as_bytes());
    expected.extend_from_slice(b"0427");
    assert_eq!(seen.frame.as_slice(), expected.as_slice());
    assert!(seen.trailing.is_empty(), "{:?}", seen.trailing);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn each_reply_byte_has_its_own_error_for_the_sender() {
    let grip = Keygrip::parse(GRIP.as_bytes()).unwrap();
    for (byte, label) in [(1, "r1"), (2, "r2"), (3, "r3"), (4, "r4"), (255, "r255")] {
        let (path, _received, _server) = fake_gate(label, byte);
        let err = send_pending_pin(&path, &grip, b"0427").unwrap_err();
        match (byte, &err) {
            (1, SendError::Refused(Reply::Rejected))
            | (2, SendError::Refused(Reply::Invalid))
            | (3, SendError::Refused(Reply::Failed))
            | (4 | 255, SendError::BadReply) => {}
            _ => panic!("reply byte {byte}: {err:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }
}

#[test]
fn a_gate_that_rejects_the_frame_makes_the_send_fail() {
    let (path, _received, _server) = fake_gate("rejects", Reply::Rejected as u8);
    let grip = Keygrip::parse(GRIP.as_bytes()).unwrap();
    assert!(send_pending_pin(&path, &grip, b"0427").is_err());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn every_reply_byte_the_gate_writes_is_understood_by_the_pinentry() {
    for (reply, byte) in [
        (Reply::Accepted, 0u8),
        (Reply::Rejected, 1),
        (Reply::Invalid, 2),
        (Reply::Failed, 3),
    ] {
        let mut wire = Vec::new();
        write_reply(&mut wire, reply).unwrap();
        assert_eq!(wire, [byte]);
    }
}
