//! The dialog timeout the pinentry reads from its environment.
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use sereno_control::{MAX_DIALOG_TIMEOUT_SECS, parse_dialog_timeout};

#[test]
fn whole_seconds_from_one_to_the_maximum_are_accepted() {
    assert_eq!(parse_dialog_timeout("1"), Some(Duration::from_secs(1)));
    assert_eq!(parse_dialog_timeout("60"), Some(Duration::from_mins(1)));
    assert_eq!(
        parse_dialog_timeout(&MAX_DIALOG_TIMEOUT_SECS.to_string()),
        Some(Duration::from_secs(MAX_DIALOG_TIMEOUT_SECS))
    );
}

#[test]
fn zero_and_anything_above_the_maximum_are_refused() {
    assert_eq!(parse_dialog_timeout("0"), None);
    assert_eq!(parse_dialog_timeout("000"), None);
    assert_eq!(
        parse_dialog_timeout(&(MAX_DIALOG_TIMEOUT_SECS + 1).to_string()),
        None
    );
    assert_eq!(parse_dialog_timeout("99999999999999999999999"), None);
}

#[test]
fn only_plain_digits_are_accepted() {
    for bad in [
        "", "+5", "-5", "+0", " 5", "5 ", "5s", "5.0", "1e3", "0x10", "five", "٥",
    ] {
        assert_eq!(parse_dialog_timeout(bad), None, "{bad:?}");
    }
}
