//! The extra Socket: its listener, and its command table in the differential suite.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::fs;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Command;

use common::{Launcher, RunningGate, TestHome};
use sereno_gate::{Error, SocketKind};

fn extra_path(home: &TestHome) -> std::path::PathBuf {
    home.socket_path(SocketKind::Extra)
}

#[test]
fn the_extra_socket_exists_only_when_enabled_and_at_the_gpgconf_path() {
    let home = TestHome::empty();
    let path = extra_path(&home);

    let gate = RunningGate::start(home.config(), Launcher::Unisolated).unwrap();
    assert!(!path.exists(), "no flag, no extra socket");
    assert_eq!(gate.socket(SocketKind::Extra), None);
    gate.stop();

    let mut config = home.config();
    config.extra_socket = true;
    let gate = RunningGate::start(config, Launcher::Unisolated).unwrap();
    assert_eq!(gate.socket(SocketKind::Extra), Some(path.as_path()));
    let mut client = gate.client_on(SocketKind::Extra);
    assert!(client.line().unwrap().starts_with("OK "));
    assert_eq!(client.command("NOP"), ["OK"]);
    gate.stop();
    assert!(!path.exists(), "the socket goes with the Gate");
}

#[test]
fn a_rival_on_the_extra_path_stops_the_gate_and_a_stale_file_is_replaced() {
    let home = TestHome::empty();
    let path = extra_path(&home);
    let mut config = home.config();
    config.extra_socket = true;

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
    assert!(help.contains("--enable-extra-socket"), "{help}");
    let out = Command::new(bin)
        .arg("--enable-extra-socket=yes")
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
fn the_gate_program_listens_on_the_extra_socket_only_with_the_flag() {
    common::isolation::the_program_offers_the_socket_only_with_its_flag(
        env!("CARGO_BIN_EXE_sereno-gate"),
        SocketKind::Extra,
    );
}

#[test]
fn real_namespace_the_agent_gets_no_extra_socket_of_its_own() {
    common::isolation::the_agent_gets_no_socket_of_its_own(SocketKind::Extra);
}

// ---------------------------------------------------------------------------------------------
// The differential suite: the same scripted sessions on a stock agent's extra socket and on the
// Gate's, with the rules of `common::differential`.

#[test]
fn every_command_of_the_reference_is_classified_and_the_gate_is_no_more_permissive() {
    common::restricted::every_command_is_classified(
        "every_command_of_the_reference_is_classified_and_the_gate_is_no_more_permissive",
        SocketKind::Extra,
    );
}

#[test]
fn each_deviation_is_a_refusal_with_the_code_the_list_names() {
    common::restricted::each_deviation_is_a_refusal(
        "each_deviation_is_a_refusal_with_the_code_the_list_names",
        SocketKind::Extra,
    );
}

#[test]
fn the_forbidden_answer_is_the_agents_own_wire_value() {
    common::restricted::the_forbidden_answer_is_the_agents_own_wire_value(
        "the_forbidden_answer_is_the_agents_own_wire_value",
        SocketKind::Extra,
    );
}
