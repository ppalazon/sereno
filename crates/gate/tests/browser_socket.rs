//! The browser Socket: its listener, that it answers as the extra Socket does, and its command
//! table in the differential suite.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::fs;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use common::{Launcher, RunningGate, TestHome};
use sereno_gate::{CommandPolicy, DisplayEnv, Error, SocketKind};

fn socket_path(home: &TestHome, name: &str) -> PathBuf {
    let out = Command::new("gpgconf")
        .env("GNUPGHOME", &home.home)
        .args(["--list-dirs", name])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim_end().into()
}

fn browser_path(home: &TestHome) -> PathBuf {
    socket_path(home, "agent-browser-socket")
}

#[test]
fn the_browser_socket_exists_only_when_enabled_and_at_the_gpgconf_path() {
    let home = TestHome::empty();
    let path = browser_path(&home);

    let gate = RunningGate::start(home.config(), Launcher::Unisolated).unwrap();
    assert!(!path.exists(), "no flag, no browser socket");
    assert_eq!(gate.socket(SocketKind::Browser), None);
    gate.stop();

    let mut config = home.config();
    config.browser_socket = true;
    let gate = RunningGate::start(config, Launcher::Unisolated).unwrap();
    assert_eq!(gate.socket(SocketKind::Browser), Some(path.as_path()));
    assert_eq!(
        gate.socket(SocketKind::Extra),
        None,
        "each Socket has its own flag"
    );
    assert!(!socket_path(&home, "agent-extra-socket").exists());
    let mut client = gate.client_on(SocketKind::Browser);
    assert!(client.line().unwrap().starts_with("OK "));
    assert_eq!(client.command("NOP"), ["OK"]);
    gate.stop();
    assert!(!path.exists(), "the socket goes with the Gate");
}

#[test]
fn a_rival_on_the_browser_path_stops_the_gate_and_a_stale_file_is_replaced() {
    let home = TestHome::empty();
    let path = browser_path(&home);
    let mut config = home.config();
    config.browser_socket = true;

    let rival = UnixListener::bind(&path).unwrap();
    let err = RunningGate::start(config.clone(), Launcher::Unisolated)
        .err()
        .unwrap();
    assert!(
        matches!(err, Error::AlreadyListening(ref p) if *p == path),
        "{err}"
    );
    // Nothing was left behind for the OpenPGP socket either.
    assert!(!home.public_socket().exists());

    // A socket file nobody listens on is stale.
    drop(rival);
    assert!(path.exists());
    let gate = RunningGate::start(config.clone(), Launcher::Unisolated).unwrap();
    assert!(UnixStream::connect(&path).is_ok());
    gate.stop();

    fs::write(&path, "not a socket").unwrap();
    let err = RunningGate::start(config, Launcher::Unisolated)
        .err()
        .unwrap();
    assert!(matches!(err, Error::NotASocket(_)), "{err}");
}

#[test]
fn the_flag_is_documented_and_takes_no_value() {
    let bin = env!("CARGO_BIN_EXE_sereno-gate");
    let out = Command::new(bin).arg("--help").output().unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("--enable-browser-socket"), "{help}");
    let out = Command::new(bin)
        .arg("--enable-browser-socket=yes")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unexpected argument"),
        "{}",
        common::text(&out)
    );
}

#[test]
fn the_gate_program_listens_on_the_browser_socket_only_with_the_flag() {
    common::isolation::the_program_offers_the_socket_only_with_its_flag(
        env!("CARGO_BIN_EXE_sereno-gate"),
        SocketKind::Browser,
    );
}

#[test]
fn real_namespace_the_agent_gets_no_browser_socket_of_its_own() {
    common::isolation::the_agent_gets_no_socket_of_its_own(SocketKind::Browser);
}

#[test]
fn the_browser_socket_answers_as_restricted_as_the_extra_socket() {
    let home = TestHome::with_key();
    let mut config = home.config();
    config.extra_socket = true;
    config.browser_socket = true;
    let policy = Arc::new(CommandPolicy::new(DisplayEnv::from_process_env()));
    let gate = RunningGate::start_with(config, Launcher::Unisolated, policy).unwrap();
    let grip = &common::keygrips(&home)[0];
    let requests = [
        "GETINFO restricted".to_owned(),
        "GETINFO version".to_owned(),
        "GETINFO pid".to_owned(),
        "KEYINFO --list".to_owned(),
        "KEYINFO --ssh-list".to_owned(),
        format!("KEYINFO {grip}"),
        format!("HAVEKEY {grip}"),
        "HAVEKEY --list".to_owned(),
        "READKEY 0123".to_owned(),
        "OPTION display=:0".to_owned(),
        "OPTION pretend-request-origin=remote".to_owned(),
        "OPTION agent-awareness=2.1.0".to_owned(),
        "UPDATESTARTUPTTY".to_owned(),
        "CLEAR_PASSPHRASE n/0123456789ABCDEF0123456789ABCDEF01234567".to_owned(),
        "NO_SUCH_COMMAND".to_owned(),
    ];
    let mut extra = gate.client_on(SocketKind::Extra);
    let mut browser = gate.client_on(SocketKind::Browser);
    extra.line().unwrap();
    browser.line().unwrap();
    for request in &requests {
        assert_eq!(
            browser.command(request),
            extra.command(request),
            "{request}"
        );
    }
    assert_eq!(browser.command("GETINFO restricted"), ["OK"]);
    assert_eq!(
        browser.command("KEYINFO --list"),
        ["ERR 67109115 Forbidden <GPG Agent>"]
    );
    gate.stop();
}

// ---------------------------------------------------------------------------------------------
// The differential suite: the same scripted sessions on a stock agent's browser socket and on the
// Gate's, with the rules of `common::differential`. The enumeration, the deviations and the
// expected answers are the extra Socket's: one table.

#[test]
fn every_command_of_the_reference_is_classified_and_the_gate_is_no_more_permissive() {
    common::restricted::every_command_is_classified(
        "every_command_of_the_reference_is_classified_and_the_gate_is_no_more_permissive",
        SocketKind::Browser,
    );
}

#[test]
fn each_deviation_is_a_refusal_with_the_code_the_list_names() {
    common::restricted::each_deviation_is_a_refusal(
        "each_deviation_is_a_refusal_with_the_code_the_list_names",
        SocketKind::Browser,
    );
}

#[test]
fn the_forbidden_answer_is_the_agents_own_wire_value() {
    common::restricted::the_forbidden_answer_is_the_agents_own_wire_value(
        "the_forbidden_answer_is_the_agents_own_wire_value",
        SocketKind::Browser,
    );
}
