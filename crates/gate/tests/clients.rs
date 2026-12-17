//! The clients the tests run never wait for a person, and a client that does not finish fails
//! the test within its deadline.
#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/clients.rs"]
mod clients;

use std::panic::AssertUnwindSafe;
use std::time::{Duration, Instant};

use clients::{Bounded, command, expect_panic};

#[test]
fn a_client_is_the_leader_of_a_session_of_its_own() {
    let out = command("cat")
        .arg("/proc/self/stat")
        .bounded_output()
        .unwrap();
    let stat = String::from_utf8(out.stdout).unwrap();
    let pid = stat.split(' ').next().unwrap();
    // After the name: state, parent, process group, session.
    let after_name = stat.rsplit_once(')').unwrap().1;
    let session = after_name.split_whitespace().nth(3).unwrap();
    assert_eq!(session, pid, "{stat}");
}

/// Under a terminal, this is what stops `ssh-add -x` asking for a password on it.
#[test]
fn a_client_cannot_open_the_terminal() {
    let out = command("sh")
        .args(["-c", "exec 3</dev/tty"])
        .bounded_output()
        .unwrap();
    assert!(!out.status.success(), "the client opened /dev/tty");
}

#[test]
fn a_client_reads_its_answers_from_the_input_it_is_given() {
    let out = command("sh")
        .args(["-c", "read first; read second; echo \"$second$first\""])
        .bounded_output_fed(b"one\ntwo\n")
        .unwrap();
    assert_eq!(out.stdout, b"twoone\n");
    let out = command("sh")
        .args(["-c", "read first || echo no answer"])
        .bounded_output()
        .unwrap();
    assert_eq!(out.stdout, b"no answer\n");
}

#[test]
fn what_a_client_leaves_running_is_waited_for_like_std_does() {
    let out = command("sh")
        .args(["-c", "(sleep 1; echo late) & echo early"])
        .bounded_output()
        .unwrap();
    assert_eq!(out.stdout, b"early\nlate\n");
}

#[test]
fn a_client_that_does_not_finish_is_killed_and_the_test_fails_with_what_it_wrote() {
    let started = Instant::now();
    let failure = expect_panic(AssertUnwindSafe(|| {
        let _ = command("sh")
            .args(["-c", "echo Enter lock password:; sleep 300"])
            .output_fed_within(&[], Duration::from_millis(500));
    }))
    .unwrap_err();
    let message = failure.downcast_ref::<String>().unwrap();
    assert!(message.contains("did not finish"), "{message}");
    assert!(message.contains("Enter lock password:"), "{message}");
    assert!(started.elapsed() < Duration::from_secs(10));
}
