#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use sereno_gate::verification_phrase::{from_command, from_reader};
use std::time::Duration;
#[test]
fn command_and_fd_input_are_bounded_and_sanitized() {
    let phrase = from_command("/usr/bin/printf 'blue\\n bird'", Duration::from_secs(1)).unwrap();
    assert_eq!(phrase.as_bytes(), b"blue bird");
    let phrase = from_reader(&b"\x1b[31mred\x1b[0m\xe2\x80\xaebird\n"[..]).unwrap();
    assert_eq!(phrase.as_bytes(), b"redbird");
    let input = [b'x'; 300];
    assert_eq!(from_reader(&input[..]).unwrap().as_bytes(), &[b'x'; 200]);
}
#[test]
fn cli_rejects_conflicting_invalid_options_and_consumes_an_inherited_fd() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let bin = env!("CARGO_BIN_EXE_sereno-gate");
    for args in [
        vec!["--verification-phrase-fd", "2"],
        vec!["--verification-phrase-fd", "bad"],
        vec!["--verification-phrase-fd"],
        vec![
            "--verification-phrase=/usr/bin/seq 3",
            "--verification-phrase-fd",
            "3",
        ],
        vec![
            "--verification-phrase=/usr/bin/seq 3",
            "--verification-phrase=/usr/bin/seq 4",
        ],
    ] {
        let out = Command::new(bin).args(args).env_clear().output().unwrap();
        assert!(!out.status.success());
        let error = String::from_utf8_lossy(&out.stderr);
        let first = error.lines().next().unwrap();
        assert!(
            first.contains("Verification Phrase")
                || first.contains("--verification-phrase-fd needs a value"),
            "{first}"
        );
    }
    // A home of its own: the Gate asks `gpgconf` for the socket directory of this home, and
    // `gpgconf` makes it.
    let home = common::TestHome::empty();
    let mut child = Command::new("/bin/sh").args(["-c", "exec 3<&0; exec \"$0\" --verification-phrase-fd 3 --pinentry-program /nonexistent --pin-prompt-program /nonexistent", bin])
        .env_clear().env("GNUPGHOME", &home.home)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"moonlit otter watches")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("Verification Phrase unavailable"));
    assert!(
        !out.stderr
            .windows(21)
            .any(|s| s == b"moonlit otter watches")
    );
}

#[test]
fn inherited_fd_is_closed_after_reading() {
    use std::io::{Read, Write};
    use std::os::fd::IntoRawFd;
    let (reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
    writer.write_all(b"blue bird").unwrap();
    writer.shutdown(std::net::Shutdown::Write).unwrap();
    // Fd numbers are reused by concurrent tests, so observe the close from the
    // peer: its read stays pending while the reader is open and returns EOF
    // once `from_fd` has closed it.
    writer
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let fd = reader.into_raw_fd();
    let phrase = sereno_gate::verification_phrase::from_fd(fd, Duration::from_secs(1)).unwrap();
    assert_eq!(phrase.as_bytes(), b"blue bird");
    assert_eq!(writer.read(&mut [0u8; 1]).unwrap(), 0);
}

#[test]
fn command_failure_empty_and_timeout_refuse() {
    for command in [
        "/not/a/program",
        "/usr/bin/false",
        "/usr/bin/printf ''",
        "'unterminated",
    ] {
        assert!(from_command(command, Duration::from_millis(100)).is_err());
    }
    assert!(from_command("/usr/bin/sleep 5", Duration::from_millis(30)).is_err());
    assert!(from_reader(&[b'x'; 8193][..]).is_err());
    assert!(from_reader(&b"\x1b[31m\n"[..]).is_err());
    assert_eq!(
        sereno_gate::verification_phrase::argv("prog 'one two' \"three four\" five\\ six $HOME;")
            .unwrap(),
        ["prog", "one two", "three four", "five six", "$HOME;"]
    );
}
