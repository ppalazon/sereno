//! Timing policy is rejected at the CLI before the Gate attempts to start an agent.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_sereno-gate");

#[test]
fn invalid_timing_values_fail_before_startup() {
    for flag in [
        "--cache-ttl",
        "--session-idle-timeout",
        "--session-hard-cap",
        "--dialog-timeout",
    ] {
        for value in [
            "0",
            "0m",
            "-1",
            "1.5",
            "1w",
            "",
            "2147483648",
            "18446744073709551615d",
            "18446744073709551616",
        ] {
            let out = Command::new(BIN).args([flag, value]).output().unwrap();
            assert!(!out.status.success(), "{flag} {value}");
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(
                error.starts_with(&format!("sereno-gate: {flag}:")),
                "{flag} {value}: {error}"
            );
        }
    }
    let out = Command::new(BIN)
        .args(["--session-idle-timeout=10m", "--session-hard-cap", "599s"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .starts_with("sereno-gate: invalid configuration: the session hard cap")
    );
}

#[test]
fn help_explains_every_timing_flag_and_default() {
    let out = Command::new(BIN).arg("--help").output().unwrap();
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    for text in [
        "--cache-ttl",
        "--session-idle-timeout",
        "--session-hard-cap",
        "--dialog-timeout",
        "default: 8h",
        "default: 5m",
        "default: 30m",
        "default: 60s",
        "s, m, h or d",
    ] {
        assert!(help.contains(text), "missing {text}: {help}");
    }
}
