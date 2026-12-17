//! The control socket frame, through a socket pair as the Gate and the pinentry use it.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;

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
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let pending = read_pending_pin(&mut stream).unwrap();
        write_reply(&mut stream, Reply::Accepted).unwrap();
        pending
    });
    let grip = Keygrip::parse(GRIP.to_ascii_lowercase().as_bytes()).unwrap();
    send_pending_pin(&path, &grip, b"0427").unwrap();
    let pending = server.join().unwrap();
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
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let keygrip = read_paste_notice(&mut stream).unwrap();
        write_reply(&mut stream, Reply::Accepted).unwrap();
        keygrip
    });
    let grip = Keygrip::parse(GRIP.as_bytes()).unwrap();
    send_paste_notice(&path, &grip).unwrap();
    assert_eq!(server.join().unwrap().as_str(), GRIP);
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
