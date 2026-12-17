//! The namespace launcher: refusal where namespaces are missing, isolation where they exist.
//!
//! Which half runs depends on the host. A host that refuses unprivileged user namespaces runs the
//! refusal tests. A host that allows them runs the `real_namespace_*` tests. Whichever half cannot
//! run prints a `SKIPPED:` line to stderr, so a green run never hides what was not verified.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::fs;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{
    Launcher, RunningGate, TestHome, skipped, sockets_below, text, user_namespaces_available,
};
use sereno_gate::Error;

#[test]
fn the_gate_refuses_to_start_without_user_namespaces() {
    if user_namespaces_available() {
        skipped(
            "the_gate_refuses_to_start_without_user_namespaces",
            "this host allows user namespaces, so the refusal cannot be observed here",
        );
        return;
    }
    let home = TestHome::empty();
    let err = RunningGate::start(home.config(), Launcher::Namespace)
        .err()
        .expect("the Gate must not start");
    assert!(
        matches!(err, Error::UserNamespacesUnavailable(_)),
        "{err:?}"
    );
    assert!(err.to_string().contains("user namespaces"), "{err}");

    // Fail closed: no public socket, and nothing left behind in the runtime directory.
    assert!(!home.public_socket().exists());
    assert_eq!(fs::read_dir(&home.runtime).unwrap().count(), 0);
}

#[test]
fn the_gate_program_refuses_to_start_without_user_namespaces() {
    if user_namespaces_available() {
        skipped(
            "the_gate_program_refuses_to_start_without_user_namespaces",
            "this host allows user namespaces, so the refusal cannot be observed here",
        );
        return;
    }
    let home = TestHome::empty();
    let mut child = Command::new(env!("CARGO_BIN_EXE_sereno-gate"))
        .env("GNUPGHOME", &home.home)
        .env("XDG_RUNTIME_DIR", &home.runtime)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the Gate program kept running without isolation"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let out = child.wait_with_output().unwrap();
    assert_eq!(status.code(), Some(1), "{}", text(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("user namespaces"), "{}", text(&out));
    assert!(!home.public_socket().exists());
}

#[test]
fn real_namespace_hides_the_agent_socket_and_relays() {
    if !user_namespaces_available() {
        skipped(
            "real_namespace_hides_the_agent_socket_and_relays",
            "this host refuses unprivileged user namespaces; the real isolation is NOT verified",
        );
        return;
    }
    let home = TestHome::empty();
    let gate = RunningGate::start(home.config(), Launcher::Namespace).unwrap();
    let mut client = gate.client();
    assert!(client.line().unwrap().starts_with("OK Pleased to meet you"));
    assert_eq!(client.agent_pid(), gate.agent_pid);

    // From the host, the agent's socket directory is an empty directory...
    let private = gate.runtime_dir.join("agent");
    assert_eq!(fs::read_dir(&private).unwrap().count(), 0);
    // ...and the only sockets in the whole tree are the public one and the Gate's control
    // socket.
    assert_eq!(
        sockets_below(home.dir.path()),
        [
            PathBuf::from("home/S.gpg-agent"),
            gate.runtime_dir
                .strip_prefix(home.dir.path())
                .unwrap()
                .join("control"),
        ]
    );
    // The agent's own idea of its socket path does not exist outside its namespace.
    let reply = client.command("GETINFO socket_name");
    let name = reply[0].strip_prefix("D ").unwrap();
    assert!(
        !std::path::Path::new(name).exists(),
        "{name} is visible on the host"
    );
    assert!(UnixStream::connect(name).is_err());
    gate.stop();
}

#[test]
fn real_namespace_gpg_sign_through_the_gate() {
    if !user_namespaces_available() {
        skipped(
            "real_namespace_gpg_sign_through_the_gate",
            "this host refuses unprivileged user namespaces; signing through the real launcher is NOT verified",
        );
        return;
    }
    let home = TestHome::with_key();
    let gate = RunningGate::start(home.config(), Launcher::Namespace).unwrap();
    let message = home.dir.path().join("message");
    fs::write(&message, "signed in a namespace\n").unwrap();
    let out = home
        .gpg(&["--sign", "--output"])
        .arg(home.dir.path().join("message.gpg"))
        .arg(&message)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    gate.stop();
}
