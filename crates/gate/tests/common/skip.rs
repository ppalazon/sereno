//! The visible skip, in one file: the Gate's tests (`common`) and the pinentry crate's tests
//! include it, so `SERENO_REQUIRE_SECURITY_TESTS` means the same in both.
#![allow(dead_code)]

use std::io::Write;

/// Whether a skipped test must fail instead: `SERENO_REQUIRE_SECURITY_TESTS=1`, for a release
/// check that must not pass with nothing run.
pub(crate) fn security_tests_required() -> bool {
    std::env::var("SERENO_REQUIRE_SECURITY_TESTS").is_ok_and(|value| value == "1")
}

/// A visible skip: written straight to stderr, so the test harness does not capture it. Fails
/// the test when [`security_tests_required`].
pub(crate) fn skipped(test: &str, why: &str) {
    skipped_unless(security_tests_required(), test, why);
}

/// A test that has nothing to observe on this host, which is not a prerequisite that is missing:
/// the refusal of a Gate to start without user namespaces cannot happen where they exist. Written
/// like a skip, as `NOT APPLICABLE:`, and never a failure: `SERENO_REQUIRE_SECURITY_TESTS=1`
/// asks that what can run runs, not that every host has every condition.
pub(crate) fn not_applicable(test: &str, why: &str) {
    let _ = writeln!(std::io::stderr(), "\nNOT APPLICABLE: {test}: {why}");
}

/// [`skipped`] with the requirement given, so it can be tried without the environment.
pub(crate) fn skipped_unless(required: bool, test: &str, why: &str) {
    let _ = writeln!(std::io::stderr(), "\nSKIPPED: {test}: {why}");
    assert!(
        !required,
        "SERENO_REQUIRE_SECURITY_TESTS=1 turns the skip of {test} into a failure: {why}"
    );
}
