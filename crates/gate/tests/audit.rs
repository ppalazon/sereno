//! The journal writer, as `journald` sees it: a datagram socket that receives one native-protocol
//! entry per event. The test binds a socket of its own where the real journal would be.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::collections::HashMap;
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

use common::TempDir;
use sereno_assuan::{Code, ErrorCode, Source};
use sereno_control::{Keygrip, SocketKind};
use sereno_gate::{Audit, AuditEvent, Blocked, GatedOperation, Journal};

const GRIP: &str = "D1B10964EEF440C171B08245F67E9240C4DDD145";

/// A stand-in for `journald`.
struct FakeJournald {
    _dir: TempDir,
    socket: UnixDatagram,
    path: std::path::PathBuf,
}

impl FakeJournald {
    fn start() -> Self {
        let dir = TempDir::new("jrnl");
        let path = dir.path().join("journal");
        let socket = UnixDatagram::bind(&path).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        Self {
            _dir: dir,
            socket,
            path,
        }
    }

    fn journal(&self) -> Journal {
        Journal::at(&self.path).unwrap()
    }

    /// The next entry, as its fields.
    fn entry(&self) -> HashMap<String, String> {
        let mut buf = vec![0u8; 65_536];
        let n = self.socket.recv(&mut buf).expect("an entry");
        let text = String::from_utf8(buf[..n].to_vec()).unwrap();
        text.lines()
            .map(|line| {
                let (name, value) = line.split_once('=').expect("NAME=value");
                (name.to_owned(), value.to_owned())
            })
            .collect()
    }

    fn nothing_more(&self) -> bool {
        let mut buf = [0u8; 16];
        self.socket.recv(&mut buf).is_err()
    }
}

fn grip() -> Keygrip {
    Keygrip::parse(GRIP.as_bytes()).unwrap()
}

fn forbidden() -> ErrorCode {
    ErrorCode::new(Source::GPG_AGENT, Code::FORBIDDEN)
}

#[test]
fn every_decision_becomes_an_entry_of_its_own_kind() {
    let journald = FakeJournald::start();
    let journal = journald.journal();
    let requester = "git \u{2190} bash (pid 42)".to_owned();
    let events = [
        (
            AuditEvent::Allowed {
                requester: requester.clone(),
                socket: SocketKind::Ssh,
                operation: GatedOperation::Sign,
                keygrip: Some(grip()),
            },
            "allowed",
            "6",
        ),
        (
            AuditEvent::Denied {
                requester: requester.clone(),
                socket: SocketKind::Ssh,
                operation: GatedOperation::Decrypt,
                keygrip: Some(grip()),
                code: forbidden(),
                reason: Some("Wrong Access PIN".to_owned()),
            },
            "denied",
            "5",
        ),
        (
            AuditEvent::Blocked {
                requester: requester.clone(),
                socket: SocketKind::Ssh,
                command: "GET_PASSPHRASE".to_owned(),
                option: None,
                action: Blocked::Refused(forbidden()),
            },
            "blocked",
            "5",
        ),
        (
            AuditEvent::Lockout {
                requester: requester.clone(),
                socket: SocketKind::Ssh,
                keygrip: grip(),
            },
            "lockout",
            "4",
        ),
        (
            AuditEvent::Paste {
                requester: Some(requester.clone()),
                socket: Some(SocketKind::Ssh),
                keygrip: grip(),
            },
            "paste",
            "6",
        ),
    ];
    for (event, kind, priority) in &events {
        journal.record(event);
        let entry = journald.entry();
        assert_eq!(entry["SERENO_EVENT"], *kind);
        assert_eq!(entry["PRIORITY"], *priority, "{kind}");
        assert_eq!(entry["SYSLOG_IDENTIFIER"], "sereno-gate");
        assert!(entry["MESSAGE"].contains(kind), "{kind}: {entry:?}");
        assert_eq!(entry["SERENO_REQUESTER"], requester);
        assert_eq!(entry["SERENO_SOCKET"], "ssh", "{kind}");
        assert!(entry["MESSAGE"].contains("ssh socket"), "{kind}: {entry:?}");
    }
    assert!(journald.nothing_more());
}

#[test]
fn an_entry_says_who_what_and_which_key() {
    let journald = FakeJournald::start();
    let journal = journald.journal();
    journal.record(&AuditEvent::Denied {
        requester: "git (pid 7)".to_owned(),
        socket: SocketKind::Extra,
        operation: GatedOperation::Decrypt,
        keygrip: Some(grip()),
        code: forbidden(),
        reason: Some("Wrong Access PIN".to_owned()),
    });
    let entry = journald.entry();
    assert_eq!(entry["SERENO_OPERATION"], "decrypt");
    assert_eq!(entry["SERENO_SOCKET"], "extra");
    assert_eq!(entry["SERENO_KEYGRIP"], GRIP);
    assert_eq!(entry["SERENO_ERROR_CODE"], forbidden().raw().to_string());
    assert_eq!(entry["SERENO_REASON"], "Wrong Access PIN");

    journal.record(&AuditEvent::Blocked {
        requester: "git (pid 7)".to_owned(),
        socket: SocketKind::Extra,
        command: "OPTION".to_owned(),
        option: Some("putenv".to_owned()),
        action: Blocked::Dropped,
    });
    let entry = journald.entry();
    assert_eq!(entry["SERENO_COMMAND"], "OPTION");
    assert_eq!(entry["SERENO_SOCKET"], "extra");
    assert_eq!(entry["SERENO_OPTION"], "putenv");
    assert_eq!(entry["SERENO_ACTION"], "dropped");

    // An ssh request has no error code: the client got the one-byte failure.
    journal.record(&AuditEvent::Blocked {
        requester: "ssh (pid 8)".to_owned(),
        socket: SocketKind::Ssh,
        command: "ssh-agent request 17".to_owned(),
        option: None,
        action: Blocked::SshFailure,
    });
    let entry = journald.entry();
    assert_eq!(entry["SERENO_COMMAND"], "ssh-agent request 17");
    assert_eq!(entry["SERENO_SOCKET"], "ssh");
    assert_eq!(entry["SERENO_ACTION"], "refused");
    assert!(!entry.contains_key("SERENO_ERROR_CODE"), "{entry:?}");
}

#[test]
fn an_entry_names_the_browser_socket() {
    let journald = FakeJournald::start();
    journald.journal().record(&AuditEvent::Denied {
        requester: "tool (pid 7)".to_owned(),
        socket: SocketKind::Browser,
        operation: GatedOperation::Sign,
        keygrip: Some(grip()),
        code: forbidden(),
        reason: None,
    });
    let entry = journald.entry();
    assert_eq!(entry["SERENO_SOCKET"], "browser");
    assert!(
        entry["MESSAGE"].contains("on the web browser socket"),
        "{entry:?}"
    );
}

#[test]
fn an_ssh_sign_reads_authenticate_ssh_in_the_text_and_keeps_its_machine_field() {
    let journald = FakeJournald::start();
    let journal = journald.journal();
    journal.record(&AuditEvent::Allowed {
        requester: "ssh (pid 7)".to_owned(),
        socket: SocketKind::Ssh,
        operation: GatedOperation::Authenticate,
        keygrip: Some(grip()),
    });
    journal.record(&AuditEvent::Denied {
        requester: "ssh (pid 7)".to_owned(),
        socket: SocketKind::Ssh,
        operation: GatedOperation::Authenticate,
        keygrip: Some(grip()),
        code: forbidden(),
        reason: None,
    });
    for kind in ["allowed", "denied"] {
        let entry = journald.entry();
        assert_eq!(entry["SERENO_EVENT"], kind);
        assert_eq!(entry["SERENO_OPERATION"], "authenticate", "{kind}");
        assert!(
            entry["MESSAGE"].contains(&format!("{kind} authenticate (ssh) with key")),
            "{kind}: {entry:?}"
        );
    }
}

#[test]
fn text_chosen_by_a_process_cannot_forge_a_field_or_an_entry() {
    let journald = FakeJournald::start();
    let journal = journald.journal();
    journal.record(&AuditEvent::Blocked {
        requester: "evil\nSP_EVENT=allowed\nPRIORITY=0\u{202e}".to_owned(),
        socket: SocketKind::Browser,
        command: "X\nMESSAGE=forged".to_owned(),
        option: Some("a".repeat(10_000)),
        action: Blocked::Dropped,
    });
    // One datagram, one entry, one of each name.
    let mut buf = vec![0u8; 65_536];
    let n = journald.socket.recv(&mut buf).unwrap();
    let text = String::from_utf8(buf[..n].to_vec()).unwrap();
    assert!(n < 2_000, "values are bounded: {n} bytes");
    for name in ["SERENO_EVENT=", "PRIORITY=", "MESSAGE="] {
        let starts = text.lines().filter(|line| line.starts_with(name)).count();
        assert_eq!(starts, 1, "{name} in {text}");
    }
    assert!(text.contains("SERENO_EVENT=blocked\n"), "{text}");
    assert!(text.lines().all(|line| line.contains('=')), "{text}");
    assert!(!text.contains('\u{202e}'));
    assert!(journald.nothing_more());
}

#[test]
fn a_journal_that_is_not_there_does_not_stop_the_gate() {
    let dir = TempDir::new("nojrnl");
    let journal = Journal::at(dir.path().join("missing")).unwrap();
    for _ in 0..3 {
        journal.record(&AuditEvent::Lockout {
            requester: "git (pid 7)".to_owned(),
            socket: SocketKind::OpenPgp,
            keygrip: grip(),
        });
    }
}
