//! Killing the Gate kills the agent.
//!
//! The Gate runs in a child process (this test binary, re-executed as `helper_gate`) so the test
//! can `SIGKILL` it, which gives the Gate no chance to clean up.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use common::{
    Client, Launcher, TestHome, process_alive, skipped, user_namespaces_available, wait_for,
};
use sereno_gate::{AllowAll, Gate};

const MODE: &str = "SERENO_GATE_HELPER";
const HOME: &str = "SERENO_GATE_HELPER_HOME";
const RUNTIME: &str = "SERENO_GATE_HELPER_RUNTIME";

/// The Gate process. Does nothing when run as a normal test.
#[test]
fn helper_gate() {
    let Ok(mode) = std::env::var(MODE) else {
        return;
    };
    // As `main` does. A non-dumpable Gate is what the real launcher has to cope with.
    sereno_secmem::harden_process().unwrap();
    let launcher = match mode.as_str() {
        "namespace" => Launcher::Namespace,
        _ => Launcher::Unisolated,
    };
    let config = sereno_gate::GateConfig {
        gnupg_home: Some(PathBuf::from(std::env::var(HOME).unwrap())),
        runtime_dir: Some(PathBuf::from(std::env::var(RUNTIME).unwrap())),
        ..sereno_gate::GateConfig::default()
    };
    let launcher = launcher.get();
    match Gate::start(&config, launcher.as_ref(), std::sync::Arc::new(AllowAll)) {
        // Printed with a leading newline: libtest prefixes `test name ... ` to the first line.
        Ok(gate) => {
            println!("\nREADY {}", gate.public_socket().display());
            let _ = gate.serve(&AtomicBool::new(false));
        }
        Err(e) => println!("\nFAILED {e}"),
    }
}

#[allow(clippy::zombie_processes)] // the caller kills and waits for the child
fn spawn_gate(home: &TestHome, launcher: &str) -> (Child, PathBuf) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "helper_gate", "--nocapture", "--test-threads=1"])
        .env(MODE, launcher)
        .env(HOME, &home.home)
        .env(RUNTIME, &home.runtime)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    while let Some(line) = lines.next() {
        let line = line.unwrap();
        if let Some(path) = line.strip_prefix("READY ") {
            // Keep draining so the helper never blocks on a full pipe.
            std::thread::spawn(move || lines.for_each(drop));
            return (child, PathBuf::from(path));
        }
        assert!(
            !line.starts_with("FAILED"),
            "the helper Gate failed to start: {line}"
        );
    }
    panic!("the helper Gate exited without becoming ready");
}

fn killing_the_gate_kills_the_agent(launcher: &str) {
    let home = TestHome::empty();
    let (mut gate, socket) = spawn_gate(&home, launcher);

    let mut client = Client::connect(&socket);
    client.line().unwrap();
    let agent = client.agent_pid();
    assert!(process_alive(agent));
    drop(client);

    // SIGKILL: the Gate cannot run any cleanup. Only the kernel can take the agent down.
    gate.kill().unwrap();
    gate.wait().unwrap();
    assert!(
        wait_for(Duration::from_secs(10), || !process_alive(agent)),
        "the agent {agent} survived the Gate"
    );
}

#[test]
fn killing_the_gate_kills_the_agent_without_namespaces() {
    killing_the_gate_kills_the_agent("unisolated");
}

#[test]
fn real_namespace_killing_the_gate_kills_the_agent() {
    if !user_namespaces_available() {
        skipped(
            "real_namespace_killing_the_gate_kills_the_agent",
            "this host refuses unprivileged user namespaces; kill-with-gate NOT verified with the real launcher",
        );
        return;
    }
    killing_the_gate_kills_the_agent("namespace");
}
