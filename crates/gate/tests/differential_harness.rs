//! The decisions of the differential harness itself: a Gate answer more permissive than the
//! reference's fails, a stricter one fails unless the deviation list covers it, and a skip is
//! visible, leaves a `not run` row and fails when the release check requires the tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use common::differential::{
    AssuanReply, Deviation, Failure, Reply, SshReply, Verdict, compare, recorded,
    skip_not_run_unless,
};
use sereno_gate::SocketKind;

const FORBIDDEN: &str = "ERR 67109115 Forbidden <GPG Agent>";

const LISTING: Deviation = Deviation {
    name: "listing",
    sockets: &[SocketKind::Extra],
    applies: |_| true,
    gate_code: "67109115",
    why: "the Gate cannot read Remote-list",
};

fn ok(data: &[&str]) -> AssuanReply {
    let mut lines = data.to_vec();
    lines.push("OK");
    AssuanReply::of(&lines, false)
}

fn err(line: &str) -> AssuanReply {
    AssuanReply::of(&[line], false)
}

#[test]
fn a_gate_answer_more_permissive_than_the_reference_fails() {
    let verdict = compare(&err(FORBIDDEN), &ok(&["D 1"]), None);
    assert!(
        matches!(verdict, Err(Failure::MorePermissive { .. })),
        "{verdict:?}"
    );
    // A deviation never excuses it: it covers only a stricter Gate.
    let verdict = compare(&err(FORBIDDEN), &ok(&[]), Some(&LISTING));
    assert!(matches!(verdict, Err(Failure::MorePermissive { .. })));
    // An inquiry the Gate lets through is an allowed request.
    let inquiry = AssuanReply::of(&["INQUIRE CIPHERTEXT", "ERR 83886179 cancelled"], true);
    let verdict = compare(&err(FORBIDDEN), &inquiry, None);
    assert!(matches!(verdict, Err(Failure::MorePermissive { .. })));
}

#[test]
fn a_gate_answer_stricter_than_the_reference_fails_unless_the_deviation_list_says_so() {
    let verdict = compare(&ok(&["D keys"]), &err(FORBIDDEN), None);
    assert!(
        matches!(verdict, Err(Failure::UnlistedDeviation { .. })),
        "{verdict:?}"
    );
    assert_eq!(
        compare(&ok(&["D keys"]), &err(FORBIDDEN), Some(&LISTING)),
        Ok(Verdict::Stricter("listing"))
    );
    // The row names the refusal; another one is not what the list promised.
    let verdict = compare(
        &ok(&["D keys"]),
        &err("ERR 67109139 Unknown IPC command <GPG Agent>"),
        Some(&LISTING),
    );
    assert!(
        matches!(verdict, Err(Failure::WrongRefusal { .. })),
        "{verdict:?}"
    );
}

#[test]
fn equal_answers_pass_and_the_data_lines_are_compared() {
    assert_eq!(
        compare(&ok(&["D 2.4.9"]), &ok(&["D 2.4.9"]), None),
        Ok(Verdict::Same)
    );
    let verdict = compare(&ok(&["D 2.4.9"]), &ok(&["D 2.4.8"]), None);
    assert!(
        matches!(verdict, Err(Failure::DataDiffers { .. })),
        "{verdict:?}"
    );
    // Descriptions are not compared; a refusal by both is not a failure, whatever the code.
    assert_eq!(
        compare(
            &err(FORBIDDEN),
            &err("ERR 67109115 No way <GPG Agent>"),
            None
        ),
        Ok(Verdict::Same)
    );
    assert_eq!(
        compare(
            &err(FORBIDDEN),
            &err("ERR 67109139 Unknown IPC command <GPG Agent>"),
            None
        ),
        Ok(Verdict::BothRefuse)
    );
}

const SSH_DEVIATION: Deviation = Deviation {
    name: "ssh listing",
    sockets: &[SocketKind::Ssh],
    applies: |_| true,
    gate_code: "failure",
    why: "the Gate refuses what the agent answers",
};

#[test]
fn on_the_ssh_socket_a_failure_frame_and_a_closed_connection_are_refusals() {
    let list = SshReply::Frame(vec![12, 0, 0, 0, 0]);
    let success = SshReply::Frame(vec![6]);
    let failure = SshReply::Frame(vec![5]);

    // The Gate answering where the agent refuses is a failure, in any form of answer.
    for refused in [&failure, &SshReply::Closed, &SshReply::Silent] {
        let verdict = compare(refused, &success, Some(&SSH_DEVIATION));
        assert!(
            matches!(verdict, Err(Failure::MorePermissive { .. })),
            "{refused:?}: {verdict:?}"
        );
    }
    // The agent's answer and a failure frame from the Gate: only a deviation excuses it, and it
    // must name the failure frame.
    let verdict = compare(&list, &failure, None);
    assert!(
        matches!(verdict, Err(Failure::UnlistedDeviation { .. })),
        "{verdict:?}"
    );
    assert_eq!(
        compare(&list, &failure, Some(&SSH_DEVIATION)),
        Ok(Verdict::Stricter("ssh listing"))
    );
    let verdict = compare(&list, &SshReply::Closed, Some(&SSH_DEVIATION));
    assert!(
        matches!(verdict, Err(Failure::WrongRefusal { .. })),
        "{verdict:?}"
    );
    // The same bytes are the same answer; other bytes are not.
    assert_eq!(compare(&list, &list, None), Ok(Verdict::Same));
    let verdict = compare(&list, &SshReply::Frame(vec![12, 0, 0, 0, 1]), None);
    assert!(
        matches!(verdict, Err(Failure::DataDiffers { .. })),
        "{verdict:?}"
    );
    // Both ending the connection in their own way is no failure.
    assert_eq!(
        compare(&SshReply::Closed, &failure, None),
        Ok(Verdict::BothRefuse)
    );
}

#[test]
fn a_skipped_row_is_visible_and_recorded_and_fails_when_the_tests_are_required() {
    skip_not_run_unless(
        false,
        &[SocketKind::Extra],
        "harness self-test row",
        "a prerequisite is missing",
    );
    let rows = recorded();
    let row = rows
        .iter()
        .find(|row| row.case == "harness self-test row")
        .expect("the skipped row is recorded");
    assert_eq!(row.socket, SocketKind::Extra);
    assert_eq!(
        row.verdict,
        Verdict::NotRun("a prerequisite is missing".to_owned())
    );

    let required = common::clients::expect_panic(|| {
        skip_not_run_unless(
            true,
            &[SocketKind::Extra],
            "harness required row",
            "a prerequisite is missing",
        );
    });
    assert!(required.is_err(), "a required test must not skip");
    // The failing skip still left its row.
    assert!(
        recorded()
            .iter()
            .any(|row| row.case == "harness required row")
    );
}

#[test]
fn a_signature_answer_is_shown_the_same_whatever_the_length_of_the_signature() {
    // RSA signatures lose a leading zero byte now and then: the length is a volatile value.
    let mut long = vec![14, 0, 0, 1, 0];
    long.extend([1; 256]);
    let mut short = long.clone();
    short.pop();
    assert_eq!(
        SshReply::Frame(long).answer(),
        SshReply::Frame(short).answer()
    );
}

#[test]
fn a_refusal_from_the_smartcard_daemon_is_shown_the_same_whatever_the_card_state() {
    // Which error scdaemon gives depends on the reader it found and on what it did before.
    assert_eq!(
        err("ERR 100663406 Card removed <SCD>").answer(),
        err("ERR 100696144 No such device <SCD>").answer()
    );
    // The error of the agent itself is shown as it is.
    assert_eq!(err(FORBIDDEN).answer(), FORBIDDEN);
}
