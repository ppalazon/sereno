//! The checks that need real user and mount namespaces, one set per Socket. Each leaves a row
//! for the results matrix: `verified` when it ran and held, `not run` when the host refuses
//! unprivileged user namespaces. `extra_socket.rs`, `browser_socket.rs`, `ssh_socket.rs`,
//! `namespace.rs` and `security_doc.rs` run them.

use std::fs;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use sereno_gate::{CommandPolicy, DisplayEnv, GateConfig, SocketKind};

use super::differential::{Row, Verdict, record, skip_not_run};
use super::{Launcher, RunningGate, TestHome, text, user_namespaces_available, wait_for};

/// The Gate with a Socket enabled, in real namespaces, under the policy that holds the
/// restricted table of the extra and browser Sockets. A plain pass-through would hand
/// `GETINFO restricted` to the agent, which answers `False` on a connection of its own that is
/// not restricted.
fn start_in_namespaces(config: GateConfig) -> RunningGate {
    let policy = Arc::new(CommandPolicy::new(DisplayEnv::none()));
    RunningGate::start_with(config, Launcher::Namespace, policy).unwrap()
}

/// What a skip says: the claim is not verified on this host.
fn refused(what: &str) -> String {
    format!("this host refuses unprivileged user namespaces; {what} is NOT verified")
}

/// Leaves the row of a check that ran and held.
fn verified(socket: SocketKind, case: &str, observed: &str) {
    record(Row {
        socket,
        case: case.to_owned(),
        reference: "-".to_owned(),
        gate: observed.to_owned(),
        verdict: Verdict::Verified,
    });
}

/// The Socket's `--enable-...-socket` flag.
fn flag(socket: SocketKind) -> &'static str {
    match socket {
        SocketKind::Extra => "--enable-extra-socket",
        SocketKind::Browser => "--enable-browser-socket",
        SocketKind::Ssh => "--enable-ssh-socket",
        SocketKind::OpenPgp => panic!("the OpenPGP socket has no flag"),
    }
}

/// The real `sereno-gate` program (`program` is the path of the binary) offers the Socket only
/// with its flag.
pub fn the_program_offers_the_socket_only_with_its_flag(program: &str, socket: SocketKind) {
    let case = format!(
        "real program: the {} socket exists only with {}",
        socket.as_str(),
        flag(socket)
    );
    if !user_namespaces_available() {
        skip_not_run(&[socket], &case, &refused("the real sereno-gate program"));
        return;
    }
    for flagged in [false, true] {
        let home = TestHome::empty();
        let path = home.socket_path(socket);
        let public = home.public_socket();
        let mut command = Command::new(program);
        command
            .args(["--pinentry-program", "/bin/true"])
            .args(["--pin-prompt-program", "/bin/true"])
            .arg("--journal-socket")
            .arg(home.dir.path().join("journal"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("GNUPGHOME", &home.home)
            .env("XDG_RUNTIME_DIR", &home.runtime)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if flagged {
            command.arg(flag(socket));
        }
        let mut child = command.spawn().unwrap();
        let up = wait_for(Duration::from_secs(20), || {
            UnixStream::connect(&public).is_ok()
        });
        let offered = path.exists();
        let reachable = UnixStream::connect(&path).is_ok();
        let _ = child.kill();
        let _ = child.wait();
        assert!(up, "the Gate never listened");
        assert_eq!(offered, flagged, "flag {flagged}");
        assert_eq!(reachable, flagged, "flag {flagged}");
    }
    verified(socket, &case, "absent without the flag, listening with it");
}

/// In real namespaces the agent has no extra or browser socket of its own, and the agent's ssh
/// socket is reachable only through the Gate: besides the control socket, the host holds only
/// the Gate's sockets.
pub fn the_agent_gets_no_socket_of_its_own(socket: SocketKind) {
    let case = match socket {
        SocketKind::Ssh => {
            "real namespaces: the agent's ssh socket is reachable only through the Gate".to_owned()
        }
        _ => format!(
            "real namespaces: the agent gets no {} socket of its own",
            socket.as_str()
        ),
    };
    if !user_namespaces_available() {
        skip_not_run(
            &[socket],
            &case,
            &refused(&format!(
                "the {} socket in real namespaces",
                socket.as_str()
            )),
        );
        return;
    }
    let home = TestHome::empty();
    let mut config = home.config();
    match socket {
        SocketKind::Extra => config.extra_socket = true,
        SocketKind::Browser => config.browser_socket = true,
        SocketKind::Ssh => config.ssh_socket = true,
        SocketKind::OpenPgp => panic!("the OpenPGP socket is checked on its own"),
    }
    let gate = start_in_namespaces(config);
    if socket == SocketKind::Ssh {
        let path = gate.socket(socket).unwrap();
        let mut stream = UnixStream::connect(path).unwrap();
        std::io::Write::write_all(&mut stream, &[0, 0, 0, 1, 11]).unwrap();
        let mut reply = [0u8; 9];
        std::io::Read::read_exact(&mut stream, &mut reply).unwrap();
        assert_eq!(reply, [0, 0, 0, 5, 12, 0, 0, 0, 0]);
    } else {
        let mut client = gate.client_on(socket);
        assert!(client.line().unwrap().starts_with("OK "));
        assert_eq!(client.command("GETINFO restricted"), ["OK"]);
    }
    let mut expected = [
        home.label(&home.public_socket()),
        home.label(gate.socket(socket).unwrap()),
        gate.runtime_dir
            .strip_prefix(home.dir.path())
            .unwrap()
            .join("control"),
    ];
    expected.sort();
    assert_eq!(home.host_sockets(), expected);
    gate.stop();
    verified(
        socket,
        &case,
        "the host holds only the Gate's sockets and the control socket",
    );
}

/// In real namespaces the agent's own socket is hidden from the host and the Gate relays.
pub fn the_openpgp_socket_hides_the_agent_socket_and_relays() {
    let case = "real namespaces: the agent's socket is hidden from the host and the Gate relays";
    if !user_namespaces_available() {
        skip_not_run(&[SocketKind::OpenPgp], case, &refused("the real isolation"));
        return;
    }
    let home = TestHome::empty();
    let gate = RunningGate::start(home.config(), Launcher::Namespace).unwrap();
    let mut client = gate.client();
    assert!(client.line().unwrap().starts_with("OK Pleased to meet you"));
    assert_eq!(client.agent_pid(), gate.agent_pid);

    // From the host, the agent's socket directory is an empty directory...
    let private = gate.runtime_dir.join("agent");
    assert_eq!(fs::read_dir(&private).unwrap().count(), 0);
    // ...and the only sockets in the whole tree are the public one and the Gate's control
    // socket.
    let mut expected = [
        home.label(&home.public_socket()),
        gate.runtime_dir
            .strip_prefix(home.dir.path())
            .unwrap()
            .join("control"),
    ];
    expected.sort();
    assert_eq!(home.host_sockets(), expected);
    // The agent's own idea of its socket path does not exist outside its namespace.
    let reply = client.command("GETINFO socket_name");
    let name = reply[0].strip_prefix("D ").unwrap();
    assert!(
        !std::path::Path::new(name).exists(),
        "{name} is visible on the host"
    );
    assert!(UnixStream::connect(name).is_err());
    gate.stop();
    verified(
        SocketKind::OpenPgp,
        case,
        "the host holds only the Gate's sockets and the control socket",
    );
}

/// `gpg` signs through the Gate over the real launcher.
pub fn gpg_signs_through_the_gate_in_real_namespaces() {
    let case = "real namespaces: gpg signs through the Gate";
    if !user_namespaces_available() {
        skip_not_run(
            &[SocketKind::OpenPgp],
            case,
            &refused("signing through the real launcher"),
        );
        return;
    }
    let home = TestHome::with_key();
    let gate = RunningGate::start(home.config(), Launcher::Namespace).unwrap();
    let message = home.dir.path().join("message");
    fs::write(&message, "signed in a namespace\n").unwrap();
    let out = home
        .gpg(&["--sign", "--output"])
        .arg(home.dir.path().join("message.gpg"))
        .arg(&message)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    gate.stop();
    verified(SocketKind::OpenPgp, case, "a signature was made");
}
