//! The published security tests document (`docs/security-tests.md`): its results matrix is the
//! rows the differential suites record, and a test fails when the checked-in matrix is not the
//! one a run produces.
//!
//! `SERENO_UPDATE_DOCS=1 cargo test -p sereno-gate --test security_doc` rewrites the matrix and
//! the host block. With `SERENO_REQUIRE_SECURITY_TESTS=1` every skip, and so every row that
//! would be `not run`, fails the run.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::path::PathBuf;

use common::differential::{Row, Verdict, recorded};
use common::matrix::{self, Host};
use common::{isolation, restricted, ssh};
use sereno_gate::SocketKind;

fn document() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/security-tests.md")
}

fn updating() -> bool {
    std::env::var("SERENO_UPDATE_DOCS").is_ok_and(|value| value == "1")
}

/// Runs every suite that leaves rows, in a fixed order, and returns the rows.
fn run_every_suite() -> Vec<Row> {
    for socket in [SocketKind::Extra, SocketKind::Browser] {
        restricted::every_command_is_classified("every command, OPTION and GETINFO name", socket);
    }
    ssh::every_message_type_and_malformed_frame("every message type and malformed frame");
    ssh::listing_gets_the_agents_own_answer("listing");
    ssh::a_listed_key_gets_the_agents_own_signature("sign with a listed key");
    ssh::the_rsa_sign_flags("sign with the RSA flags");
    ssh::the_blob_of_a_key_that_is_not_an_ssh_key("sign with a key that is not an ssh key");
    for socket in [SocketKind::Extra, SocketKind::Browser, SocketKind::Ssh] {
        isolation::the_program_offers_the_socket_only_with_its_flag(
            env!("CARGO_BIN_EXE_sereno-gate"),
            socket,
        );
        isolation::the_agent_gets_no_socket_of_its_own(socket);
    }
    isolation::the_openpgp_socket_hides_the_agent_socket_and_relays();
    isolation::gpg_signs_through_the_gate_in_real_namespaces();
    matrix::merge(&recorded()).unwrap()
}

/// The deviations of a compared Socket that no row of the matrix shows. A Socket none of whose
/// rows were compared (every suite skipped) has nothing to show.
fn deviations_without_a_row(rows: &[Row]) -> Vec<String> {
    let mut missing = Vec::new();
    for deviation in restricted::DEVIATIONS.iter().chain(ssh::DEVIATIONS) {
        for socket in deviation.sockets {
            let compared = rows.iter().any(|row| {
                row.socket == *socket
                    && matches!(
                        row.verdict,
                        Verdict::Same | Verdict::BothRefuse | Verdict::Stricter(_)
                    )
            });
            let shown = rows.iter().any(|row| {
                row.socket == *socket && row.verdict == Verdict::Stricter(deviation.name)
            });
            if compared && !shown {
                missing.push(format!(
                    "{} on the {} Socket",
                    deviation.name,
                    socket.as_str()
                ));
            }
        }
    }
    missing
}

#[test]
fn the_published_matrix_is_what_the_suites_produce() {
    let rows = run_every_suite();
    let missing = deviations_without_a_row(&rows);
    assert!(
        missing.is_empty(),
        "deviations on the harness lists that no row of the matrix shows: {missing:?}"
    );
    let path = document();
    let doc = std::fs::read_to_string(&path).unwrap();
    if updating() {
        let doc = matrix::update(&doc, &Host::detect(), &rows).unwrap();
        std::fs::write(&path, doc).unwrap();
        return;
    }
    if let Err(problems) = matrix::check(&doc, &Host::detect(), &rows) {
        panic!(
            "docs/security-tests.md is not what this run produced; regenerate it with \
             SERENO_UPDATE_DOCS=1 cargo test -p sereno-gate --test security_doc\n{problems}"
        );
    }
}

/// The deviation headings of the document: the `###` headings of the `## Deviations` chapter.
fn explained_deviations(doc: &str) -> Vec<String> {
    let mut inside = false;
    let mut names = Vec::new();
    for line in doc.lines() {
        if let Some(chapter) = line.strip_prefix("## ") {
            inside = chapter.trim() == "Deviations";
        } else if let Some(name) = line.strip_prefix("### ").filter(|_| inside) {
            names.push(name.trim().to_owned());
        }
    }
    names
}

#[test]
fn every_deviation_the_harness_lists_is_explained_in_the_document_and_nothing_else() {
    let doc = std::fs::read_to_string(document()).unwrap();
    let mut listed: Vec<String> = restricted::DEVIATIONS
        .iter()
        .chain(ssh::DEVIATIONS)
        .map(|deviation| deviation.name.to_owned())
        .collect();
    let mut explained = explained_deviations(&doc);
    listed.sort();
    explained.sort();
    assert_eq!(
        explained, listed,
        "the headings of the Deviations chapter must be the names on the harness lists"
    );
}

// ---------------------------------------------------------------------------------------------
// The matrix machinery, on rows written out.

fn row(socket: SocketKind, case: &str, reference: &str, gate: &str, verdict: Verdict) -> Row {
    Row {
        socket,
        case: case.to_owned(),
        reference: reference.to_owned(),
        gate: gate.to_owned(),
        verdict,
    }
}

fn same(socket: SocketKind, case: &str, answer: &str) -> Row {
    row(socket, case, answer, answer, Verdict::Same)
}

fn not_run(socket: SocketKind, case: &str) -> Row {
    row(
        socket,
        case,
        "not run",
        "not run",
        Verdict::NotRun("no user namespaces".to_owned()),
    )
}

fn host() -> Host {
    Host {
        gnupg: "gpg-agent (GnuPG) 2.4.9".to_owned(),
        kernel: "6.1.0".to_owned(),
        user_namespaces: false,
    }
}

const SKELETON: &str = "Prose.\n\n<!-- host:begin -->\nold host\n<!-- host:end -->\n\nMore prose.\n\n<!-- matrix:begin -->\nold matrix\n<!-- matrix:end -->\n\nEnd.\n";

fn rows() -> Vec<Row> {
    vec![
        same(SocketKind::Extra, "NOP", "OK"),
        row(
            SocketKind::Extra,
            "GETINFO pid",
            "D, OK",
            "ERR 67109115 Forbidden <GPG Agent>",
            Verdict::Stricter("GETINFO other than version, restricted"),
        ),
        same(SocketKind::Ssh, "ssh type 11", "IDENTITIES_ANSWER (1 keys)"),
    ]
}

fn published(rows: &[Row]) -> String {
    matrix::update(SKELETON, &host(), rows).unwrap()
}

#[test]
fn a_document_made_from_rows_matches_those_rows_and_keeps_its_prose() {
    let doc = published(&rows());
    assert!(doc.starts_with("Prose.\n"));
    assert!(doc.contains("More prose.") && doc.ends_with("End.\n"));
    assert_eq!(matrix::check(&doc, &host(), &rows()), Ok(()));
    assert!(doc.contains("| extra | `NOP` | `OK` | `OK` | same |"));
    assert!(doc.contains("- GnuPG: gpg-agent (GnuPG) 2.4.9"));
    assert!(doc.contains("This was a full run"));
}

#[test]
fn another_gnupg_version_does_not_compare_the_reference_answer_or_the_verdict() {
    let doc = published(&rows());
    let other = Host {
        gnupg: "gpg-agent (GnuPG) 2.4.4".to_owned(),
        ..host()
    };
    let mut refused_earlier = rows();
    refused_earlier[0] = row(
        SocketKind::Extra,
        "NOP",
        "ERR 1 Forbidden <GPG Agent>",
        "OK",
        Verdict::BothRefuse,
    );
    assert_eq!(matrix::check(&doc, &other, &refused_earlier), Ok(()));
    assert!(matrix::check(&doc, &host(), &refused_earlier).is_err());
    // The Gate's answer, the rows and their order are still compared.
    let mut changed = rows();
    changed[1].gate = "OK".to_owned();
    assert!(matrix::check(&doc, &other, &changed).is_err());
    assert!(matrix::check(&doc, &other, &rows()[..2]).is_err());
}

#[test]
fn a_changed_answer_a_changed_verdict_and_a_missing_row_make_the_document_stale() {
    let doc = published(&rows());
    let mut changed = rows();
    changed[1].gate = "OK".to_owned();
    let error = matrix::check(&doc, &host(), &changed).unwrap_err();
    assert!(error.contains("GETINFO pid"), "{error}");

    let mut verdict = rows();
    verdict[0].verdict = Verdict::BothRefuse;
    assert!(matrix::check(&doc, &host(), &verdict).is_err());

    let mut more = rows();
    more.push(same(SocketKind::Browser, "NOP", "OK"));
    assert!(
        matrix::check(&doc, &host(), &more)
            .unwrap_err()
            .contains("missing from the document")
    );
}

#[test]
fn on_a_full_run_a_row_the_code_no_longer_produces_makes_the_document_stale() {
    let doc = published(&rows());
    let fewer = rows()[..2].to_vec();
    assert!(
        matrix::check(&doc, &host(), &fewer)
            .unwrap_err()
            .contains("no longer produced")
    );
    let mut reordered = rows();
    reordered.swap(0, 1);
    assert!(
        matrix::check(&doc, &host(), &reordered)
            .unwrap_err()
            .contains("another order")
    );
}

#[test]
fn a_row_that_did_not_run_is_not_compared_but_the_rows_that_ran_still_are() {
    // The document comes from a host that ran the isolation row.
    let ran = row(
        SocketKind::Extra,
        "real namespaces: isolation",
        "-",
        "the host holds only the Gate's sockets",
        Verdict::Verified,
    );
    let mut full = rows();
    full.push(ran);
    let doc = published(&full);
    // This host could not run it.
    let mut partial = rows();
    partial.push(not_run(SocketKind::Extra, "real namespaces: isolation"));
    assert_eq!(matrix::check(&doc, &host(), &partial), Ok(()));
    // A row that ran is still compared, and a row that ran with no counterpart in the document
    // is stale.
    partial[0].gate = "ERR 1".to_owned();
    assert!(matrix::check(&doc, &host(), &partial).is_err());
    partial[0] = same(SocketKind::Extra, "NOP (new)", "OK");
    assert!(
        matrix::check(&doc, &host(), &partial)
            .unwrap_err()
            .contains("missing from the document")
    );
}

#[test]
fn a_document_made_on_a_host_that_could_not_run_a_row_says_so_and_the_row_stays_not_run() {
    let mut partial = rows();
    partial.push(not_run(SocketKind::Ssh, "real namespaces: isolation"));
    let doc = published(&partial);
    assert!(doc.contains("- Rows: 3 ran, 1 did not run"));
    assert!(doc.contains("This was not a full run"));
    assert!(doc.contains("- User namespaces: not available"));
    assert!(doc.contains(
        "| ssh | `real namespaces: isolation` | not run | not run | not run: no user namespaces |"
    ));
    assert_eq!(matrix::check(&doc, &host(), &partial), Ok(()));
}

#[test]
fn a_deviation_no_row_shows_is_found_unless_nothing_was_compared() {
    assert_eq!(deviations_without_a_row(&[]), Vec::<String>::new());
    assert_eq!(
        deviations_without_a_row(&[not_run(SocketKind::Extra, "x")]),
        Vec::<String>::new()
    );
    let compared = vec![same(SocketKind::Extra, "NOP", "OK")];
    let missing = deviations_without_a_row(&compared);
    assert!(
        missing.contains(&"SCD on the extra Socket".to_owned()),
        "{missing:?}"
    );
    assert!(missing.iter().all(|m| m.ends_with("the extra Socket")));
    let mut shown = compared;
    for deviation in restricted::DEVIATIONS {
        shown.push(row(
            SocketKind::Extra,
            deviation.name,
            "OK",
            "ERR 1",
            Verdict::Stricter(deviation.name),
        ));
    }
    assert_eq!(deviations_without_a_row(&shown), Vec::<String>::new());
}

#[test]
fn a_pipe_in_a_command_survives_the_table() {
    let rows = vec![same(SocketKind::Extra, "NOP a|b", "OK a|b")];
    let doc = published(&rows);
    assert_eq!(matrix::check(&doc, &host(), &rows), Ok(()));
}

#[test]
fn rows_recorded_twice_the_same_are_one_row_and_two_different_rows_for_one_case_are_an_error() {
    let rows = vec![
        same(SocketKind::Ssh, "ssh type 11", "A"),
        same(SocketKind::Extra, "NOP", "OK"),
        same(SocketKind::Ssh, "ssh type 11", "A"),
    ];
    let merged = matrix::merge(&rows).unwrap();
    assert_eq!(merged.len(), 2);
    assert_eq!(merged[0].socket, SocketKind::Extra, "grouped by Socket");
    let clash = vec![
        same(SocketKind::Ssh, "ssh type 11", "A"),
        same(SocketKind::Ssh, "ssh type 11", "B"),
    ];
    assert!(matrix::merge(&clash).is_err());
}

#[test]
fn a_document_without_its_markers_or_with_a_marker_twice_is_refused() {
    assert!(matrix::update("no markers", &host(), &rows()).is_err());
    let twice = format!("{SKELETON}\n<!-- matrix:begin -->\n");
    assert!(matrix::update(&twice, &host(), &rows()).is_err());
    assert!(matrix::check("no markers", &host(), &rows()).is_err());
}
