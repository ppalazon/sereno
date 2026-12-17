//! The configured lifetimes reach the real `gpg-agent`, and a configuration that cannot be kept
//! stops the Gate before anything starts. No namespaces needed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::fs;
use std::time::Duration;

use common::{Launcher, RunningGate, TestHome};
use sereno_gate::{Error, SessionTimings};

fn agent_arguments(pid: u32) -> Vec<String> {
    let raw = fs::read(format!("/proc/{pid}/cmdline")).unwrap();
    raw.split(|b| *b == 0)
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

fn value_after<'a>(arguments: &'a [String], flag: &str) -> Option<&'a str> {
    let at = arguments.iter().position(|a| a == flag)?;
    arguments.get(at + 1).map(String::as_str)
}

#[test]
fn the_cache_lifetime_reaches_the_agents_command_line() {
    let home = TestHome::empty();
    let mut config = home.config();
    config.cache_ttl = Duration::from_secs(1234);
    let gate = RunningGate::start(config, Launcher::Unisolated).unwrap();
    let arguments = agent_arguments(gate.agent_pid);
    // `default-cache-ttl` slides and `max-cache-ttl` is absolute: both set, so a key never
    // outlives the configured lifetime and a PIN record can end with it.
    assert_eq!(
        value_after(&arguments, "--default-cache-ttl"),
        Some("1234"),
        "{arguments:?}"
    );
    assert_eq!(
        value_after(&arguments, "--max-cache-ttl"),
        Some("1234"),
        "{arguments:?}"
    );
    gate.stop();
}

#[test]
fn the_ssh_cache_lifetimes_equal_the_cache_lifetime() {
    // The agent ages a passphrase cached by an ssh sign with its own, shorter `-ssh` lifetimes
    // (30 minutes and 2 hours). Left alone they would end the unlock before the Access PIN.
    let home = TestHome::empty();
    let mut config = home.config();
    config.cache_ttl = Duration::from_secs(1234);
    let gate = RunningGate::start(config, Launcher::Unisolated).unwrap();
    let arguments = agent_arguments(gate.agent_pid);
    assert_eq!(
        value_after(&arguments, "--default-cache-ttl-ssh"),
        Some("1234"),
        "{arguments:?}"
    );
    assert_eq!(
        value_after(&arguments, "--max-cache-ttl-ssh"),
        Some("1234"),
        "{arguments:?}"
    );
    gate.stop();
}

#[test]
fn the_default_cache_lifetime_is_eight_hours() {
    let home = TestHome::empty();
    let gate = RunningGate::start(home.config(), Launcher::Unisolated).unwrap();
    let arguments = agent_arguments(gate.agent_pid);
    assert_eq!(
        value_after(&arguments, "--default-cache-ttl"),
        Some("28800")
    );
    assert_eq!(value_after(&arguments, "--max-cache-ttl"), Some("28800"));
    gate.stop();
}

#[test]
fn a_configuration_that_cannot_be_kept_stops_the_gate_before_the_agent_starts() {
    type ConfigChange = fn(&mut sereno_gate::GateConfig);
    let bad: &[(&str, ConfigChange)] = &[
        ("zero cache lifetime", |c| c.cache_ttl = Duration::ZERO),
        ("zero idle time", |c| {
            c.session_timings.idle = Duration::ZERO;
        }),
        ("zero hard cap", |c| c.session_timings.hard = Duration::ZERO),
        ("zero dialog timeout", |c| c.dialog_timeout = Duration::ZERO),
        ("overflowing cache lifetime", |c| {
            c.cache_ttl = Duration::MAX;
        }),
        ("hard cap below idle time", |c| {
            c.session_timings = SessionTimings {
                idle: Duration::from_secs(600),
                hard: Duration::from_secs(599),
            };
        }),
        ("fractional dialog timeout", |c| {
            c.dialog_timeout = Duration::from_millis(1500);
        }),
    ];
    for (name, change) in bad {
        let home = TestHome::empty();
        let mut config = home.config();
        change(&mut config);
        match RunningGate::start(config, Launcher::Unisolated) {
            Err(Error::InvalidConfig(_)) => {}
            Err(other) => panic!("{name}: wrong error {other}"),
            Ok(_) => panic!("{name}: the Gate started"),
        }
        assert!(
            !home.public_socket().exists(),
            "{name}: a socket was created"
        );
    }
}
