//! The Gate's public socket against a real `gpg-agent`, without namespaces.
//!
//! These tests use the unisolated launcher, so they run on any host. What the namespace adds is
//! tested in `namespace.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::Duration;

use common::clients::Bounded;
use common::{Client, Launcher, RunningGate, TestHome, process_alive, text, wait_for};
use sereno_assuan::{Code, ErrorCode, Source};
use sereno_gate::{Command, Error, Policy, SessionPolicy, SocketKind, Verdict};

fn gate(home: &TestHome) -> RunningGate {
    RunningGate::start(home.config(), Launcher::Unisolated).unwrap()
}

#[test]
fn gpg_sign_through_the_gate_with_an_unprotected_key() {
    let home = TestHome::with_key();
    let gate = gate(&home);
    let message = home.dir.path().join("message");
    let signed = home.dir.path().join("message.gpg");
    fs::write(&message, "signed through the gate\n").unwrap();

    let out = home
        .gpg(&["--sign", "--output"])
        .arg(&signed)
        .arg(&message)
        .bounded_output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(signed.metadata().unwrap().len() > 0);

    let out = home
        .gpg(&["--verify"])
        .arg(&signed)
        .bounded_output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Good signature"));
    gate.stop();
}

#[test]
fn gpg_decrypt_through_the_gate_relays_the_inquiry() {
    let home = TestHome::with_key();
    let gate = gate(&home);
    let plain = home.dir.path().join("plain");
    let cipher = home.dir.path().join("plain.gpg");
    fs::write(&plain, "decrypted through the gate\n").unwrap();

    let out = home
        .gpg(&["--encrypt", "--recipient", &home.fingerprint(), "--output"])
        .arg(&cipher)
        .arg(&plain)
        .bounded_output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));

    // PKDECRYPT makes the agent send `INQUIRE CIPHERTEXT`, which the relay must carry both ways.
    let out = home
        .gpg(&["--decrypt"])
        .arg(&cipher)
        .bounded_output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(out.stdout, b"decrypted through the gate\n");
    gate.stop();
}

#[test]
fn replies_come_back_as_the_agent_wrote_them() {
    let home = TestHome::empty();
    let gate = gate(&home);
    let mut client = gate.client();

    // The greeting names a process, and which one depends on the agent's libassuan. Compare it
    // with what the agent says to a client of this same process, which has no Gate in between.
    let greeting = client.line().unwrap();
    assert!(
        greeting.starts_with("OK Pleased to meet you"),
        "{greeting:?}"
    );
    let direct = Client::connect(&gate.runtime_dir.join("agent").join("S.gpg-agent"))
        .line()
        .unwrap();
    assert_eq!(greeting, direct);
    let version = client.command("GETINFO version");
    assert_eq!(version.len(), 2);
    assert!(version[0].starts_with("D 2.4."), "{version:?}");
    assert_eq!(version[1], "OK");

    // The agent's own error, number and text included.
    assert_eq!(
        client.command("FROBNICATE now"),
        ["ERR 67109139 Unknown IPC command <GPG Agent>"]
    );
    assert_eq!(client.command("NOP"), ["OK"]);

    assert_eq!(client.command("BYE"), ["OK closing connection"]);
    assert_eq!(client.line(), None, "the Gate closes the session after BYE");
    gate.stop();
}

#[test]
fn bad_lines_from_the_peer_get_an_error_and_the_session_goes_on() {
    let home = TestHome::empty();
    let gate = gate(&home);
    let mut client = gate.client();
    client.line().unwrap();

    let syntax = ErrorCode::new(Source::GPG_AGENT, Code::ASS_SYNTAX).raw();
    let too_long = ErrorCode::new(Source::GPG_AGENT, Code::ASS_LINE_TOO_LONG).raw();
    // libassuan matches names case-insensitively; the Gate must not pass a spelling the policy
    // would not recognise.
    let reply = client.command("getinfo version");
    assert!(reply[0].starts_with(&format!("ERR {syntax} ")), "{reply:?}");
    let reply = client.command(&format!("NOP {}", "x".repeat(1100)));
    assert!(
        reply[0].starts_with(&format!("ERR {too_long} ")),
        "{reply:?}"
    );
    let reply = client.command("OPTION lc-ctype=%zz");
    assert!(reply[0].starts_with(&format!("ERR {syntax} ")), "{reply:?}");

    assert_eq!(client.command("NOP"), ["OK"]);
    gate.stop();
}

#[test]
fn sessions_are_served_concurrently() {
    let home = TestHome::empty();
    let gate = gate(&home);
    let mut first = gate.client();
    let mut second = gate.client();
    first.line().unwrap();
    second.line().unwrap();

    first.send("GETINFO version");
    second.send("NOP");
    assert_eq!(second.reply(), ["OK"]);
    assert_eq!(first.reply().last().unwrap(), "OK");
    drop(first);
    assert_eq!(second.command("NOP"), ["OK"]);
    gate.stop();
}

#[test]
fn only_the_openpgp_socket_is_exposed() {
    let home = TestHome::with_key();
    let gate = gate(&home);
    // Use the agent the way gpg does, so it has every reason to open more sockets.
    let out = home.gpg(&["--list-secret-keys"]).bounded_output().unwrap();
    assert!(out.status.success(), "{}", text(&out));

    for kind in [SocketKind::Ssh, SocketKind::Extra, SocketKind::Browser] {
        let path = home.socket_path(kind);
        assert!(!path.exists(), "{} exists", path.display());
        assert!(UnixStream::connect(&path).is_err());
    }
    // The public socket, the agent's own socket in its private directory and the Gate's control
    // socket for the pinentry (in the Gate's private directory, mode 0600). Nothing else.
    let runtime = gate.runtime_dir.strip_prefix(home.dir.path()).unwrap();
    let mut expected = [
        home.label(&home.public_socket()),
        runtime.join("agent/S.gpg-agent"),
        runtime.join("control"),
    ];
    expected.sort();
    assert_eq!(home.host_sockets(), expected);
    let mode = fs::metadata(gate.runtime_dir.join("control"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "control socket mode {mode:o}");
    gate.stop();
}

#[test]
fn the_public_socket_is_private_to_the_user_and_the_agent_is_non_dumpable() {
    let home = TestHome::empty();
    let gate = gate(&home);
    let mode = fs::metadata(&gate.public_socket)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "socket mode {mode:o}");
    // The stock agent marks itself non-dumpable; the flag cannot be set from outside.
    let error = fs::read(format!("/proc/{}/environ", gate.agent_pid)).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    gate.stop();
}

#[test]
fn stopping_the_gate_removes_the_socket_and_the_agent() {
    let home = TestHome::empty();
    let gate = gate(&home);
    let pid = gate.agent_pid;
    let runtime = gate.runtime_dir.clone();
    assert!(home.public_socket().exists());
    gate.stop();
    assert!(!home.public_socket().exists());
    assert!(!runtime.exists());
    assert!(wait_for(Duration::from_secs(10), || !process_alive(pid)));
}

#[test]
fn the_gate_stops_when_the_agent_dies() {
    let home = TestHome::empty();
    let gate = gate(&home);
    let out = std::process::Command::new("kill")
        .args(["-9", &gate.agent_pid.to_string()])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(wait_for(Duration::from_secs(10), || gate.is_finished()));
    assert!(matches!(gate.join(), Err(Error::AgentExited)));
    // Fail closed: no socket is left for clients to find.
    assert!(!home.public_socket().exists());
}

#[test]
fn an_existing_agent_or_file_is_not_taken_over() {
    let home = TestHome::empty();
    let path = home.public_socket();

    let live = UnixListener::bind(&path).unwrap();
    let err = RunningGate::start(home.config(), Launcher::Unisolated)
        .err()
        .unwrap();
    assert!(matches!(err, Error::AlreadyListening(_)), "{err}");

    drop(live);
    // A socket nobody listens on is a leftover and is replaced.
    let gate = gate(&home);
    assert!(UnixStream::connect(&path).is_ok());
    gate.stop();

    fs::write(&path, "not a socket").unwrap();
    let err = RunningGate::start(home.config(), Launcher::Unisolated)
        .err()
        .unwrap();
    assert!(matches!(err, Error::NotASocket(_)), "{err}");
    assert_eq!(fs::read(&path).unwrap(), b"not a socket");
}

struct Scripted;

impl Policy for Scripted {
    fn open_session(&self, _peer: &sereno_gate::Peer) -> Box<dyn SessionPolicy> {
        Box::new(Self)
    }

    fn open_ssh_session(
        &self,
        _peer: &sereno_gate::Peer,
    ) -> Box<dyn sereno_gate::SshSessionPolicy> {
        Box::new(sereno_gate::AllowAll)
    }
}

impl SessionPolicy for Scripted {
    fn check(&mut self, command: &Command<'_>) -> Verdict {
        match (command.name, command.params) {
            ("GETINFO", b"pid") => {
                Verdict::Deny(ErrorCode::new(Source::GPG_AGENT, Code::NOT_SUPPORTED))
            }
            ("HELP", _) => Verdict::Swallow,
            _ => Verdict::Forward,
        }
    }
}

#[test]
fn the_policy_decides_what_reaches_the_agent() {
    let home = TestHome::empty();
    let gate =
        RunningGate::start_with(home.config(), Launcher::Unisolated, Arc::new(Scripted)).unwrap();
    let mut client = gate.client();
    client.line().unwrap();

    let denied = client.command("GETINFO pid");
    assert_eq!(
        denied,
        [format!("ERR {} Not supported <GPG Agent>", 67_108_864 + 60)]
    );
    // The agent's `HELP` answers with many comment lines; a swallowed command gets only `OK`.
    assert_eq!(client.command("HELP"), ["OK"]);
    // Parameters are the peer's bytes, still escaped.
    assert_eq!(client.command("GETINFO version").last().unwrap(), "OK");
    gate.stop();
}

/// Records what the relay tells the session policy.
#[derive(Default, Clone)]
struct Recorder(Arc<std::sync::Mutex<Vec<String>>>);

impl Policy for Recorder {
    fn open_session(&self, _peer: &sereno_gate::Peer) -> Box<dyn SessionPolicy> {
        Box::new(self.clone())
    }

    fn open_ssh_session(
        &self,
        _peer: &sereno_gate::Peer,
    ) -> Box<dyn sereno_gate::SshSessionPolicy> {
        Box::new(sereno_gate::AllowAll)
    }
}

impl SessionPolicy for Recorder {
    fn check(&mut self, _command: &Command<'_>) -> Verdict {
        Verdict::Forward
    }

    fn completed(&mut self, command: &Command<'_>, outcome: sereno_assuan::Outcome) {
        let outcome = match outcome {
            sereno_assuan::Outcome::Ok => "OK".to_owned(),
            sereno_assuan::Outcome::Err(code) => format!("ERR {}", code.raw()),
        };
        self.0
            .lock()
            .unwrap()
            .push(format!("{} {outcome}", command.name));
    }
}

#[test]
fn the_policy_sees_the_agents_final_answer_before_the_peer_does() {
    let home = TestHome::with_key();
    let recorder = Recorder::default();
    let gate = RunningGate::start_with(
        home.config(),
        Launcher::Unisolated,
        Arc::new(recorder.clone()),
    )
    .unwrap();
    let mut client = gate.client();
    client.line().unwrap();

    // The agent fails the command: no key selected. By the time the error reaches the peer the
    // policy already knows.
    let reply = client.command("PKSIGN");
    assert!(reply[0].starts_with("ERR "), "{reply:?}");
    assert_eq!(
        *recorder.0.lock().unwrap(),
        [format!("PKSIGN ERR {}", 67_108_864 + 17)]
    );
    assert_eq!(client.command("NOP"), ["OK"]);
    assert_eq!(recorder.0.lock().unwrap().last().unwrap(), "NOP OK");
    gate.stop();
}
