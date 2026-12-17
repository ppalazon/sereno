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
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{Launcher, RunningGate, TestHome, skipped, text, user_namespaces_available};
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
    common::isolation::the_openpgp_socket_hides_the_agent_socket_and_relays();
}

#[test]
fn real_namespace_gpg_sign_through_the_gate() {
    common::isolation::gpg_signs_through_the_gate_in_real_namespaces();
}
