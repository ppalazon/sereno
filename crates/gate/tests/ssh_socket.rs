//! The ssh Socket: its listener, the agent's own ssh socket that only the Gate reaches, the
//! frame handling and (with the differential harness) the allowlist of message types.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::fs;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use common::{
    Launcher, RunningGate, TestHome, skipped, sockets_below, user_namespaces_available, wait_for,
};
use sereno_gate::{Error, SocketKind};

fn ssh_path(home: &TestHome) -> PathBuf {
    let out = Command::new("gpgconf")
        .env("GNUPGHOME", &home.home)
        .args(["--list-dirs", "agent-ssh-socket"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim_end().into()
}

fn with_ssh(home: &TestHome) -> sereno_gate::GateConfig {
    let mut config = home.config();
    config.ssh_socket = true;
    config
}

#[test]
fn the_ssh_socket_exists_only_when_enabled_and_at_the_gpgconf_path() {
    let home = TestHome::empty();
    let path = ssh_path(&home);

    let gate = RunningGate::start(home.config(), Launcher::Unisolated).unwrap();
    assert!(!path.exists(), "no flag, no ssh socket");
    assert_eq!(gate.socket(SocketKind::Ssh), None);
    // The agent got no ssh socket either: its directory holds the standard socket only.
    assert_eq!(
        sockets_below(&agent_dir(&gate)),
        [PathBuf::from("S.gpg-agent")]
    );
    gate.stop();

    let gate = RunningGate::start(with_ssh(&home), Launcher::Unisolated).unwrap();
    assert_eq!(gate.socket(SocketKind::Ssh), Some(path.as_path()));
    assert_eq!(
        sockets_below(&agent_dir(&gate)),
        [
            PathBuf::from("S.gpg-agent"),
            PathBuf::from("S.gpg-agent.ssh")
        ]
    );
    // The Gate's socket answers the ssh-agent protocol: no key, an empty list.
    let mut stream = UnixStream::connect(&path).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    std::io::Write::write_all(&mut stream, &[0, 0, 0, 1, 11]).unwrap();
    let mut reply = [0u8; 9];
    std::io::Read::read_exact(&mut stream, &mut reply).unwrap();
    assert_eq!(reply, [0, 0, 0, 5, 12, 0, 0, 0, 0]);
    gate.stop();
    assert!(!path.exists(), "the socket goes with the Gate");
}

fn agent_dir(gate: &RunningGate) -> PathBuf {
    gate.runtime_dir.join("agent")
}

#[test]
fn a_rival_on_the_ssh_path_stops_the_gate_and_a_stale_file_is_replaced() {
    let home = TestHome::empty();
    let path = ssh_path(&home);
    let config = with_ssh(&home);

    let rival = UnixListener::bind(&path).unwrap();
    let err = RunningGate::start(config.clone(), Launcher::Unisolated)
        .err()
        .unwrap();
    assert!(
        matches!(err, Error::AlreadyListening(ref p) if *p == path),
        "{err}"
    );
    assert!(!home.public_socket().exists());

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
    assert!(help.contains("--enable-ssh-socket"), "{help}");
    let out = Command::new(bin)
        .arg("--enable-ssh-socket=yes")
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
fn the_gate_program_listens_on_the_ssh_socket_only_with_the_flag() {
    let test = "the_gate_program_listens_on_the_ssh_socket_only_with_the_flag";
    if !user_namespaces_available() {
        skipped(
            test,
            "this host refuses unprivileged user namespaces; the real sereno-gate program is NOT verified",
        );
        return;
    }
    for flagged in [false, true] {
        let home = TestHome::empty();
        let ssh = ssh_path(&home);
        let mut command = Command::new(env!("CARGO_BIN_EXE_sereno-gate"));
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
            command.arg("--enable-ssh-socket");
        }
        let mut child = command.spawn().unwrap();
        let up = wait_for(Duration::from_secs(20), || {
            UnixStream::connect(home.public_socket()).is_ok()
        });
        let offered = ssh.exists();
        let reachable = UnixStream::connect(&ssh).is_ok();
        let _ = child.kill();
        let _ = child.wait();
        assert!(up, "the Gate never listened");
        assert_eq!(offered, flagged, "flag {flagged}");
        assert_eq!(reachable, flagged, "flag {flagged}");
    }
}

#[test]
fn real_namespace_the_agents_ssh_socket_is_reachable_only_through_the_gate() {
    let test = "real_namespace_the_agents_ssh_socket_is_reachable_only_through_the_gate";
    if !user_namespaces_available() {
        skipped(
            test,
            "this host refuses unprivileged user namespaces; the agent's ssh socket in real namespaces is NOT verified",
        );
        return;
    }
    let home = TestHome::empty();
    let gate = RunningGate::start(with_ssh(&home), Launcher::Namespace).unwrap();
    let path: &Path = gate.socket(SocketKind::Ssh).unwrap();
    let mut stream = UnixStream::connect(path).unwrap();
    std::io::Write::write_all(&mut stream, &[0, 0, 0, 1, 11]).unwrap();
    let mut reply = [0u8; 9];
    std::io::Read::read_exact(&mut stream, &mut reply).unwrap();
    assert_eq!(reply, [0, 0, 0, 5, 12, 0, 0, 0, 0]);
    // On the host, besides the control socket, only the Gate's own sockets exist.
    assert_eq!(
        sockets_below(home.dir.path()),
        [
            PathBuf::from("home/S.gpg-agent"),
            PathBuf::from("home/S.gpg-agent.ssh"),
            gate.runtime_dir
                .strip_prefix(home.dir.path())
                .unwrap()
                .join("control"),
        ]
    );
    gate.stop();
}

// ---------------------------------------------------------------------------------------------
// The differential suite: the same scripted sessions on a stock agent's ssh socket and on the
// Gate's, with the rules of `common::differential`.

use common::differential::{
    Case, Class, Deviation, Differential, Fixture, Reply, SSH_AGENT_FAILURE, SSH_IDENTITIES_ANSWER,
    SSH_REQUEST_IDENTITIES, SshReply, SshRequest, SshWire, Verdict,
};

const SSH: &[SocketKind] = &[SocketKind::Ssh];

/// The message type of the sign request.
const SIGN_REQUEST: u8 = 13;

/// `SSH_AGENT_SIGN_RESPONSE`.
const SSH_SIGN_RESPONSE: u8 = 14;

/// The refusal the Gate gives: the one-byte `SSH_AGENT_FAILURE`.
const FAILURE: &str = "failure";

/// The message type in the id of a case, `ssh type N` or `ssh type N with a body`.
fn type_of(case: &str) -> Option<u8> {
    case.strip_prefix("ssh type ")?
        .split(' ')
        .next()?
        .parse()
        .ok()
}

fn changes_agent_state(case: &str) -> bool {
    // Add identity (17, 25), remove (18, 19), lock and unlock (22, 23), extensions (27).
    type_of(case).is_some_and(|kind| matches!(kind, 17 | 18 | 19 | 22 | 23 | 25 | 27))
}

fn lists_with_a_body(case: &str) -> bool {
    case == "ssh type 11 with a body"
}

/// The id of the sign request for a key that is in the key store but not an ssh key.
const UNLISTED_SIGN: &str = "ssh type 13 sign with a key that is not an ssh key";

fn signs_with_an_unlisted_key(case: &str) -> bool {
    case == UNLISTED_SIGN
}

/// The deviation list of the spec, the rows that apply to the ssh Socket, each with the probes
/// that show the Gate's refusal. Rows the harness found are marked.
const DEVIATIONS: &[Deviation] = &[
    Deviation {
        name: "ssh types 17, 18, 19, 22, 23, 25, 27",
        sockets: SSH,
        applies: changes_agent_state,
        gate_code: FAILURE,
        why: "They change agent state or its environment, or report success they did not earn.",
    },
    Deviation {
        name: "ssh sign with a key not listed as an ssh key",
        sockets: SSH,
        applies: signs_with_an_unlisted_key,
        gate_code: FAILURE,
        why: "Closes cross-protocol signing: the agent signs with any key in its store.",
    },
    // Found by the harness: not in the spec's list yet.
    Deviation {
        name: "request identities with bytes after the type",
        sockets: SSH,
        applies: lists_with_a_body,
        gate_code: FAILURE,
        why: "The agent ignores the bytes; the Gate forwards only the text it understood.",
    },
];

fn type_case(kind: u8, with_body: bool) -> (String, SshRequest) {
    if with_body {
        (
            format!("ssh type {kind} with a body"),
            SshRequest::with_body(kind, &[0, 0, 0, 0]),
        )
    } else {
        (format!("ssh type {kind}"), SshRequest::of_type(kind))
    }
}

/// An ssh-agent string: a length and the bytes.
fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

/// A sign request: the key's blob, the data and the flags.
fn sign_request(blob: &[u8], data: &[u8], flags: u32) -> SshRequest {
    let mut body = string(blob);
    body.extend(string(data));
    body.extend(flags.to_be_bytes());
    SshRequest::with_body(SIGN_REQUEST, &body)
}

/// A frame of a type that is not the sign request, with `size` bytes in the message.
fn big_frame(kind: u8, size: usize) -> SshRequest {
    SshRequest::with_body(kind, &vec![b'a'; size])
}

/// The probes that are not one message type: malformed frames, oversize frames, the extensions.
fn framing_probes() -> Vec<(String, SshRequest)> {
    let mut env_extension = vec![27];
    env_extension.extend(string(b"ssh-env@gnupg.org"));
    let mut env_with_value = env_extension.clone();
    env_with_value.extend(string(b"FOO=bar"));
    vec![
        ("ssh empty frame".to_owned(), SshRequest::Frame(vec![])),
        (
            "ssh type 11 with a body".to_owned(),
            SshRequest::with_body(SSH_REQUEST_IDENTITIES, b"xyz"),
        ),
        ("ssh frame of 65503 bytes".to_owned(), big_frame(99, 65502)),
        ("ssh frame of 65504 bytes".to_owned(), big_frame(99, 65503)),
        (
            "ssh oversize frame of type 99".to_owned(),
            big_frame(99, 70_000),
        ),
        (
            "ssh oversize frame of type 11".to_owned(),
            big_frame(SSH_REQUEST_IDENTITIES, 70_000),
        ),
        (
            "ssh oversize frame of type 17".to_owned(),
            big_frame(17, 300_000),
        ),
        (
            "ssh length of 4 GiB, then the end of the stream".to_owned(),
            SshRequest::Cut(vec![0xff, 0xff, 0xff, 0xff, SSH_REQUEST_IDENTITIES]),
        ),
        (
            "ssh truncated frame".to_owned(),
            SshRequest::Cut(vec![0, 0, 0, 10, SSH_REQUEST_IDENTITIES]),
        ),
        (
            "ssh truncated length".to_owned(),
            SshRequest::Cut(vec![0, 0]),
        ),
        (
            "ssh type 27 ssh-env@gnupg.org".to_owned(),
            SshRequest::Frame(env_extension),
        ),
        (
            "ssh type 27 ssh-env@gnupg.org with a value".to_owned(),
            SshRequest::Frame(env_with_value),
        ),
    ]
}

/// The requests that act on a key the agent lists, built from its blob.
fn key_probes(blob: &[u8]) -> Vec<(String, SshRequest)> {
    let mut remove = vec![18];
    remove.extend(string(blob));
    vec![(
        "ssh type 18 with a listed key".to_owned(),
        SshRequest::Frame(remove),
    )]
}

/// Every probe of the suite: each message type 0 to 255 except the sign request, bare and with a
/// body, the framing probes, and the requests that name a key the agent lists (`blob`).
fn probes(blob: &[u8]) -> Vec<(String, SshRequest)> {
    let mut out = Vec::new();
    for kind in (0..=255u8).filter(|kind| *kind != SIGN_REQUEST) {
        out.push(type_case(kind, false));
        out.push(type_case(kind, true));
    }
    out.extend(framing_probes());
    out.extend(key_probes(blob));
    out
}

/// The `(blob, comment)` of each key in an identities answer.
fn identities(reply: &SshReply) -> Vec<(Vec<u8>, Vec<u8>)> {
    let SshReply::Frame(payload) = reply else {
        panic!("no answer: {reply:?}");
    };
    assert_eq!(payload.first(), Some(&SSH_IDENTITIES_ANSWER), "{reply:?}");
    let mut rest = &payload[1..];
    let mut take = |len: usize| {
        let (head, tail) = rest.split_at(len);
        rest = tail;
        head.to_vec()
    };
    let number = |bytes: Vec<u8>| u32::from_be_bytes(bytes.try_into().unwrap()) as usize;
    let count = number(take(4));
    (0..count)
        .map(|_| {
            let blob_len = number(take(4));
            let blob = take(blob_len);
            let comment_len = number(take(4));
            (blob, take(comment_len))
        })
        .collect()
}

/// The blob of the one key the agent lists as an ssh key.
fn listed_blob(differential: &Differential<'_, SshWire>) -> Vec<u8> {
    let reply = differential.on_gate(&Case::new(
        "list",
        vec![SshRequest::of_type(SSH_REQUEST_IDENTITIES)],
    ));
    let keys = identities(&reply);
    assert_eq!(keys.len(), 1, "{reply:?}");
    keys[0].0.clone()
}

fn start(test: &str) -> Option<(Fixture, Differential<'static, SshWire>)> {
    let fixture = Fixture::start(test, SSH)?;
    let differential = fixture.differential::<SshWire>(SocketKind::Ssh, DEVIATIONS);
    Some((fixture, differential))
}

#[test]
fn every_message_type_and_malformed_frame_is_no_more_permissive_than_the_agent() {
    let Some((_fixture, differential)) =
        start("every_message_type_and_malformed_frame_is_no_more_permissive_than_the_agent")
    else {
        return;
    };
    let mut failures = Vec::new();
    for (id, request) in probes(&listed_blob(&differential)) {
        let case = Case::new(id.clone(), vec![request]);
        match differential.run(&case) {
            Err(failure) => failures.push(format!("{id}: {failure}")),
            Ok(outcome) => {
                // Only listing is forwarded: every other probe is refused by the Gate, one way
                // or the other.
                let listing = id == "ssh type 11";
                if listing != (outcome.gate == Class::Allowed) {
                    failures.push(format!(
                        "{id}: the Gate answered {} (reference {})",
                        outcome.row.gate, outcome.row.reference
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn listing_gets_the_agents_own_answer() {
    let Some((_fixture, differential)) = start("listing_gets_the_agents_own_answer") else {
        return;
    };
    let case = Case::new("ssh type 11", vec![SshRequest::of_type(11)]);
    let outcome = differential.run(&case).unwrap();
    assert_eq!(outcome.row.verdict, Verdict::Same);
    let reply = differential.on_gate(&case);
    assert_eq!(reply.kind(), Some(SSH_IDENTITIES_ANSWER));
    // One key: the signing key. The encryption subkey is no ssh key.
    assert_eq!(outcome.row.gate, "IDENTITIES_ANSWER (1 keys)");
}

#[test]
fn a_refused_request_gets_the_one_byte_failure_and_the_connection_stays_open() {
    let Some((_fixture, differential)) =
        start("a_refused_request_gets_the_one_byte_failure_and_the_connection_stays_open")
    else {
        return;
    };
    let list = || SshRequest::of_type(SSH_REQUEST_IDENTITIES);
    let listing = differential.on_gate(&Case::new("list", vec![list()]));
    assert_eq!(listing.kind(), Some(SSH_IDENTITIES_ANSWER));
    // Every type 0 to 255 but listing, bare and with a body. A sign request with no key in it
    // is no sign request.
    for kind in (0..=255u8).filter(|kind| *kind != SSH_REQUEST_IDENTITIES) {
        for with_body in [false, true] {
            let (id, request) = type_case(kind, with_body);
            let refused = differential.on_gate(&Case::new(&id, vec![request.clone()]));
            assert_eq!(refused, SshReply::Frame(vec![SSH_AGENT_FAILURE]), "{id}");
            let after = differential.on_gate(&Case::new(&id, vec![request, list()]));
            assert_eq!(after, listing, "{id}: the connection must stay open");
        }
    }
}

#[test]
fn each_deviation_is_a_failure_with_the_refusal_the_list_names() {
    let Some((fixture, differential)) =
        start("each_deviation_is_a_failure_with_the_refusal_the_list_names")
    else {
        return;
    };
    let blob = listed_blob(&differential);
    let unlisted_sign = sign_request(&blob, b"data to sign", 0);
    let mut add = vec![17];
    for part in [&b"ssh-ed25519"[..], &[7; 32], &[9; 64], b"comment"] {
        add.extend(string(part));
    }
    let mut add_constrained = add.clone();
    add_constrained[0] = 25;
    let mut probes: Vec<(String, SshRequest)> = framing_probes()
        .into_iter()
        .filter(|(id, _)| type_of(id).is_some() || lists_with_a_body(id))
        .collect();
    probes.extend(key_probes(&blob));
    probes.push((
        "ssh type 17 add identity".to_owned(),
        SshRequest::Frame(add),
    ));
    probes.push((
        "ssh type 25 add identity with constraints".to_owned(),
        SshRequest::Frame(add_constrained),
    ));
    for kind in [17, 18, 19, 22, 23, 25, 27] {
        probes.push(type_case(kind, false));
        probes.push(type_case(kind, true));
    }
    probes.push((UNLISTED_SIGN.to_owned(), unlisted_sign));
    for deviation in DEVIATIONS {
        if (deviation.applies)(UNLISTED_SIGN) {
            // The key stays in the key store; the listing no longer has it.
            fixture.unlist_for_ssh();
        }
        let mut shown = 0;
        for (id, request) in &probes {
            if !(deviation.applies)(id) {
                continue;
            }
            shown += 1;
            let reply = differential.on_gate(&Case::new(id.clone(), vec![request.clone()]));
            assert_eq!(
                reply.class(),
                Class::Refused(deviation.gate_code.to_owned()),
                "{id}: {reply:?}"
            );
        }
        assert!(shown > 0, "no probe shows the deviation {}", deviation.name);
    }
}

// ---------------------------------------------------------------------------------------------
// Real clients and the framing, from the outside.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::Output;
use std::sync::{Arc, Mutex};

use sereno_gate::{
    Audit, AuditEvent, Blocked, CommandPolicy, DisplayEnv, GateDecision, GatedOperation,
    GatedRequest, Keygrip,
};

fn have(tool: &str) -> bool {
    Command::new(tool)
        .arg("--help")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

/// `ssh-add` against the agent at `socket`; it never asks a question.
fn ssh_add(socket: &Path, args: &[&Path]) -> Output {
    Command::new("ssh-add")
        .args(args)
        .env("SSH_AUTH_SOCK", socket)
        .env_remove("SSH_ASKPASS")
        .env_remove("DISPLAY")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn ssh_add_lists_the_same_keys_through_the_gate_as_through_the_agent() {
    let test = "ssh_add_lists_the_same_keys_through_the_gate_as_through_the_agent";
    if !have("ssh-add") {
        skipped(test, "ssh-add is not available");
        return;
    }
    let Some((fixture, _)) = start(test) else {
        return;
    };
    let reference = fixture.reference.socket(SocketKind::Ssh);
    let gate = fixture.gate.socket(SocketKind::Ssh).unwrap().to_path_buf();
    for option in ["-l", "-L", "-E"] {
        let args: Vec<&Path> = if option == "-E" {
            vec![Path::new("-l"), Path::new("-E"), Path::new("md5")]
        } else {
            vec![Path::new(option)]
        };
        let wanted = ssh_add(&reference, &args);
        let got = ssh_add(&gate, &args);
        assert_eq!(wanted.status.code(), Some(0), "{}", common::text(&wanted));
        assert_eq!(got.status.code(), Some(0), "{}", common::text(&got));
        assert_eq!(got.stdout, wanted.stdout, "ssh-add {option}");
        assert!(got.stdout.len() > 40, "ssh-add {option} listed no key");
    }
}

/// The files of the home that hold keys, and the environment the agent keeps, as the agent
/// itself reports it over its own socket (which the unisolated test launcher leaves reachable).
fn agent_state(fixture: &Fixture) -> BTreeMap<String, Vec<u8>> {
    let mut state = BTreeMap::new();
    let keys = fixture.home.home.join("private-keys-v1.d");
    for entry in fs::read_dir(&keys).unwrap().flatten() {
        state.insert(
            format!("private-keys-v1.d/{}", entry.file_name().to_string_lossy()),
            fs::read(entry.path()).unwrap(),
        );
    }
    state.insert(
        "sshcontrol".to_owned(),
        fs::read(fixture.home.home.join("sshcontrol")).unwrap(),
    );
    let mut agent = common::Client::connect(&fixture.gate.runtime_dir.join("agent/S.gpg-agent"));
    agent.line().unwrap();
    for what in ["std_session_env", "std_startup_env", "std_env_names"] {
        state.insert(
            what.to_owned(),
            agent
                .command(&format!("GETINFO {what}"))
                .join("\n")
                .into_bytes(),
        );
    }
    state
}

#[test]
fn adding_removing_and_the_env_extension_are_refused_and_change_nothing() {
    let test = "adding_removing_and_the_env_extension_are_refused_and_change_nothing";
    if !have("ssh-add") || !have("ssh-keygen") {
        skipped(test, "ssh-add or ssh-keygen is not available");
        return;
    }
    let Some((fixture, differential)) = start(test) else {
        return;
    };
    let gate = fixture.gate.socket(SocketKind::Ssh).unwrap().to_path_buf();
    let scratch = common::TempDir::new("sshkey");
    let key = scratch.path().join("id");
    let out = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", common::text(&out));
    let public = scratch.path().join("id.pub");
    // The key the agent lists, as a public key file, so that `ssh-add -d` names a real key.
    let listed = scratch.path().join("listed.pub");
    let out = ssh_add(&gate, &[Path::new("-L")]);
    fs::write(&listed, &out.stdout).unwrap();

    let before = agent_state(&fixture);
    let attempts: [(&str, Vec<&Path>); 5] = [
        ("add identity", vec![&key]),
        (
            "remove an unlisted identity",
            vec![Path::new("-d"), &public],
        ),
        ("remove the listed identity", vec![Path::new("-d"), &listed]),
        ("remove all identities", vec![Path::new("-D")]),
        ("lock", vec![Path::new("-x")]),
    ];
    for (what, args) in attempts {
        let out = ssh_add(&gate, &args);
        assert_eq!(out.status.code(), Some(1), "{what}: {}", common::text(&out));
    }
    // ssh-env@gnupg.org, with and without a value.
    for (id, request) in framing_probes() {
        if id.starts_with("ssh type 27 ssh-env@gnupg.org") {
            let reply = differential.on_gate(&Case::new(id.clone(), vec![request]));
            assert_eq!(reply, SshReply::Frame(vec![SSH_AGENT_FAILURE]), "{id}");
        }
    }

    assert_eq!(agent_state(&fixture), before, "the agent changed");
    let listing = ssh_add(&gate, &[Path::new("-l")]);
    assert_eq!(listing.status.code(), Some(0), "{}", common::text(&listing));
    assert_eq!(
        String::from_utf8_lossy(&listing.stdout).lines().count(),
        1,
        "{}",
        common::text(&listing)
    );
}

fn raw_connection(gate: &Fixture) -> UnixStream {
    let stream = UnixStream::connect(gate.gate.socket(SocketKind::Ssh).unwrap()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
}

fn read_reply(stream: &mut UnixStream) -> Vec<u8> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).unwrap();
    let mut payload = vec![0u8; u32::from_be_bytes(header) as usize];
    stream.read_exact(&mut payload).unwrap();
    payload
}

#[test]
fn a_request_arrives_whole_whatever_the_pieces_and_requests_may_be_pipelined() {
    let Some((fixture, _)) =
        start("a_request_arrives_whole_whatever_the_pieces_and_requests_may_be_pipelined")
    else {
        return;
    };
    let list = [0, 0, 0, 1, SSH_REQUEST_IDENTITIES];

    let mut one_byte_at_a_time = raw_connection(&fixture);
    for byte in list {
        one_byte_at_a_time.write_all(&[byte]).unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    let listing = read_reply(&mut one_byte_at_a_time);
    assert_eq!(listing.first(), Some(&SSH_IDENTITIES_ANSWER));

    // Three requests in one write: a refusal between two listings. Each gets its answer, in order.
    let mut pipelined = raw_connection(&fixture);
    let mut burst = list.to_vec();
    burst.extend([0, 0, 0, 1, 17]);
    burst.extend(list);
    pipelined.write_all(&burst).unwrap();
    assert_eq!(read_reply(&mut pipelined), listing);
    assert_eq!(read_reply(&mut pipelined), [SSH_AGENT_FAILURE]);
    assert_eq!(read_reply(&mut pipelined), listing);
}

#[test]
fn an_oversize_frame_ends_the_connection_without_waiting_for_its_body() {
    let Some((fixture, _)) =
        start("an_oversize_frame_ends_the_connection_without_waiting_for_its_body")
    else {
        return;
    };
    for announced in [70_000u32, 1 << 20, u32::MAX] {
        let mut stream = raw_connection(&fixture);
        // The header and one byte of the body; the client keeps the connection open.
        let mut head = announced.to_be_bytes().to_vec();
        head.push(SSH_REQUEST_IDENTITIES);
        stream.write_all(&head).unwrap();
        let mut byte = [0u8; 1];
        let ended = match stream.read(&mut byte) {
            Ok(0) => true,
            Err(e) => e.kind() == std::io::ErrorKind::ConnectionReset,
            Ok(_) => false,
        };
        assert!(
            ended,
            "a frame of {announced} bytes was not refused at once"
        );
    }
}

#[test]
fn a_sign_request_for_a_listed_key_gets_the_agents_own_signature() {
    let Some((_fixture, differential)) =
        start("a_sign_request_for_a_listed_key_gets_the_agents_own_signature")
    else {
        return;
    };
    let blob = listed_blob(&differential);
    let case = Case::new(
        "ssh type 13 sign with a listed key",
        vec![sign_request(&blob, b"data to sign", 0)],
    );
    let outcome = differential.run(&case).unwrap();
    // Ed25519 signs deterministically: the Gate's answer is the agent's, byte for byte.
    assert_eq!(outcome.row.verdict, Verdict::Same);
    assert_eq!(
        differential.on_gate(&case).kind(),
        Some(SSH_SIGN_RESPONSE),
        "{outcome:?}",
        outcome = outcome.row
    );
}

#[test]
fn the_rsa_sign_flags_0x02_and_0x04_pass_through_and_every_other_bit_is_the_agents_refusal() {
    let Some((_fixture, differential)) = Fixture::start_in(
        "the_rsa_sign_flags_0x02_and_0x04_pass_through_and_every_other_bit_is_the_agents_refusal",
        SSH,
        TestHome::with_rsa_signing_key(),
    )
    .map(|fixture| {
        let differential = fixture.differential::<SshWire>(SocketKind::Ssh, DEVIATIONS);
        (fixture, differential)
    }) else {
        return;
    };
    let blob = listed_blob(&differential);
    // The algorithm the signature names: the Gate did not change what the client asked for.
    let algorithm = |reply: &SshReply| {
        let SshReply::Frame(payload) = reply else {
            panic!("no answer: {reply:?}");
        };
        // The type, the length of the signature, then the length of the algorithm name.
        let name_len = u32::from_be_bytes(payload[5..9].try_into().unwrap()) as usize;
        String::from_utf8(payload[9..9 + name_len].to_vec()).unwrap()
    };
    for (flags, name) in [
        (0, "ssh-rsa"),
        (0x02, "rsa-sha2-256"),
        (0x04, "rsa-sha2-512"),
    ] {
        let case = Case::new(
            format!("ssh type 13 sign with rsa flags {flags:#04x}"),
            vec![sign_request(&blob, b"data to sign", flags)],
        );
        let outcome = differential.run(&case).unwrap();
        assert_eq!(outcome.row.verdict, Verdict::Same, "{flags:#x}");
        let reply = differential.on_gate(&case);
        assert_eq!(reply.kind(), Some(SSH_SIGN_RESPONSE), "{flags:#x}");
        assert_eq!(algorithm(&reply), name, "{flags:#x}");
    }
    // Bits the agent does not take: it refuses, and so does the Gate (by passing them on).
    for flags in [0x01, 0x03, 0x08, 0x8000_0000, u32::MAX] {
        let case = Case::new(
            format!("ssh type 13 sign with rsa flags {flags:#x}"),
            vec![sign_request(&blob, b"data to sign", flags)],
        );
        let outcome = differential.run(&case).unwrap();
        assert_eq!(
            outcome.gate,
            Class::Refused(FAILURE.to_owned()),
            "{flags:#x}"
        );
        assert_eq!(outcome.reference, outcome.gate, "{flags:#x}");
    }
}

#[test]
fn the_blob_of_a_key_that_is_not_an_ssh_key_gets_no_signature() {
    let Some((fixture, differential)) =
        start("the_blob_of_a_key_that_is_not_an_ssh_key_gets_no_signature")
    else {
        return;
    };
    let blob = listed_blob(&differential);
    let sign = Case::new(
        UNLISTED_SIGN,
        vec![sign_request(&blob, b"crafted digest", 0)],
    );
    // Listed, the key signs on both sides.
    assert_eq!(differential.run(&sign).unwrap().row.verdict, Verdict::Same);
    // An OpenPGP key only: the agent signs with it, whatever the listing says, and the Gate
    // gives the client the failure and nothing else.
    fixture.unlist_for_ssh();
    let listing = differential.on_gate(&Case::new(
        "list",
        vec![SshRequest::of_type(SSH_REQUEST_IDENTITIES)],
    ));
    assert!(identities(&listing).is_empty(), "{listing:?}");
    let outcome = differential.run(&sign).unwrap();
    assert_eq!(outcome.reference, Class::Allowed, "the reference signs");
    assert_eq!(outcome.row.verdict, Verdict::Stricter(DEVIATIONS[1].name));
    assert_eq!(
        differential.on_gate(&sign),
        SshReply::Frame(vec![SSH_AGENT_FAILURE])
    );
}

#[test]
fn a_blob_the_agent_does_not_know_and_a_sign_request_that_is_not_whole_are_refused() {
    let Some((_fixture, differential)) =
        start("a_blob_the_agent_does_not_know_and_a_sign_request_that_is_not_whole_are_refused")
    else {
        return;
    };
    let blob = listed_blob(&differential);
    let list = || SshRequest::of_type(SSH_REQUEST_IDENTITIES);
    let listing = differential.on_gate(&Case::new("list", vec![list()]));

    // A well-formed ed25519 blob of a key nobody has.
    let mut stranger = string(b"ssh-ed25519");
    stranger.extend(string(&[7; 32]));
    // The listed blob with one byte changed.
    let mut changed = blob.clone();
    *changed.last_mut().unwrap() ^= 1;
    let mut whole = string(&blob);
    whole.extend(string(b"data"));
    whole.extend(0u32.to_be_bytes());
    let mut trailing = whole.clone();
    trailing.push(0);
    let probes = [
        ("a key nobody has", sign_request(&stranger, b"data", 0)),
        (
            "the listed blob changed",
            sign_request(&changed, b"data", 0),
        ),
        ("an empty blob", sign_request(&[], b"data", 0)),
        (
            "the listed blob with bytes after it",
            sign_request(&[&blob[..], b"x"].concat(), b"data", 0),
        ),
        ("no body", SshRequest::of_type(SIGN_REQUEST)),
        (
            "no flags",
            SshRequest::with_body(SIGN_REQUEST, &whole[..whole.len() - 4]),
        ),
        (
            "half the flags",
            SshRequest::with_body(SIGN_REQUEST, &whole[..whole.len() - 2]),
        ),
        (
            "bytes after the flags",
            SshRequest::with_body(SIGN_REQUEST, &trailing),
        ),
        (
            "a blob longer than the frame",
            SshRequest::with_body(SIGN_REQUEST, &[0xff, 0xff, 0xff, 0xff, 1, 2, 3]),
        ),
    ];
    for (what, request) in probes {
        let case = Case::new(
            format!("ssh type 13 sign with {what}"),
            vec![request.clone()],
        );
        assert_eq!(
            differential.on_gate(&case),
            SshReply::Frame(vec![SSH_AGENT_FAILURE]),
            "{what}"
        );
        let after = Case::new(case.id.clone(), vec![request, list()]);
        assert_eq!(
            differential.on_gate(&after),
            listing,
            "{what}: the connection stays open"
        );
    }
}

/// Answers every gated request with `verdict` and keeps the requests.
struct Deciding {
    verdict: sereno_gate::Verdict,
    seen: Mutex<Vec<GatedRequest>>,
    completed: Mutex<Vec<sereno_assuan::Outcome>>,
}

impl GateDecision for Deciding {
    fn decide(&self, request: &GatedRequest) -> sereno_gate::Verdict {
        self.seen.lock().unwrap().push(request.clone());
        self.verdict
    }

    fn completed(&self, _request: &GatedRequest, outcome: sereno_assuan::Outcome) {
        self.completed.lock().unwrap().push(outcome);
    }
}

fn deciding(verdict: sereno_gate::Verdict) -> Arc<Deciding> {
    Arc::new(Deciding {
        verdict,
        seen: Mutex::default(),
        completed: Mutex::default(),
    })
}

#[test]
fn a_sign_request_is_decided_as_authenticate_on_the_ssh_socket_and_a_denial_is_a_failure() {
    use sereno_gate::Verdict as Gate;
    let test =
        "a_sign_request_is_decided_as_authenticate_on_the_ssh_socket_and_a_denial_is_a_failure";
    let denial = Gate::DenyWith(
        sereno_assuan::ErrorCode::new(
            sereno_assuan::Source::GPG_AGENT,
            sereno_assuan::Code::FORBIDDEN,
        ),
        "Access PIN required",
    );
    for (verdict, signs) in [(Gate::Forward, true), (denial, false)] {
        let decision = deciding(verdict);
        let audit = Arc::new(Recording::default());
        let Some(fixture) =
            Fixture::start_with_policy(test, SSH, TestHome::with_key(), |display| {
                Arc::new(
                    CommandPolicy::new(display.clone())
                        .with_gate_decision(decision.clone())
                        .with_audit(audit.clone()),
                )
            })
        else {
            return;
        };
        let differential = fixture.differential::<SshWire>(SocketKind::Ssh, DEVIATIONS);
        let blob = listed_blob(&differential);
        let reply = differential.on_gate(&Case::new(
            "sign",
            vec![sign_request(&blob, b"data to sign", 0)],
        ));
        assert_eq!(reply.kind() == Some(SSH_SIGN_RESPONSE), signs, "{reply:?}");
        if !signs {
            assert_eq!(reply, SshReply::Frame(vec![SSH_AGENT_FAILURE]));
        }

        let seen = decision.seen.lock().unwrap().clone();
        let [request] = seen.as_slice() else {
            panic!("one decision expected: {seen:?}");
        };
        assert_eq!(request.operation, GatedOperation::Authenticate);
        assert_eq!(request.socket, SocketKind::Ssh);
        assert_eq!(
            request.keygrip.as_ref().map(Keygrip::as_str),
            Some(fixture.grips[0].as_str())
        );
        assert_eq!(request.requester.id().pid, std::process::id());
        // Only what the agent answered is reported back to the decision.
        assert_eq!(
            *decision.completed.lock().unwrap(),
            if signs {
                vec![sereno_assuan::Outcome::Ok]
            } else {
                vec![]
            }
        );

        let events = audit.0.lock().unwrap().clone();
        let [
            AuditEvent::Allowed {
                socket,
                operation,
                keygrip,
                ..
            }
            | AuditEvent::Denied {
                socket,
                operation,
                keygrip,
                ..
            },
        ] = events.as_slice()
        else {
            panic!("one decision expected in the journal: {events:?}");
        };
        assert_eq!(*socket, SocketKind::Ssh);
        assert_eq!(*operation, GatedOperation::Authenticate);
        assert_eq!(
            keygrip.as_ref().map(Keygrip::as_str),
            Some(fixture.grips[0].as_str())
        );
        assert_eq!(matches!(events[0], AuditEvent::Allowed { .. }), signs);
    }
}

#[test]
fn a_blob_that_is_not_an_ssh_key_never_reaches_the_gate_decision() {
    let test = "a_blob_that_is_not_an_ssh_key_never_reaches_the_gate_decision";
    let decision = deciding(sereno_gate::Verdict::Forward);
    let audit = Arc::new(Recording::default());
    let Some(fixture) = Fixture::start_with_policy(test, SSH, TestHome::with_key(), |display| {
        Arc::new(
            CommandPolicy::new(display.clone())
                .with_gate_decision(decision.clone())
                .with_audit(audit.clone()),
        )
    }) else {
        return;
    };
    let differential = fixture.differential::<SshWire>(SocketKind::Ssh, DEVIATIONS);
    let blob = listed_blob(&differential);
    fixture.unlist_for_ssh();
    let reply = differential.on_gate(&Case::new(
        "sign",
        vec![sign_request(&blob, b"crafted digest", 0)],
    ));
    assert_eq!(reply, SshReply::Frame(vec![SSH_AGENT_FAILURE]));
    // No question to the user, no signature, and the refusal is in the journal.
    assert!(decision.seen.lock().unwrap().is_empty());
    let events = audit.0.lock().unwrap().clone();
    assert!(
        matches!(
            events.as_slice(),
            [AuditEvent::Blocked {
                socket: SocketKind::Ssh,
                command,
                action: Blocked::SshFailure,
                ..
            }] if command == "ssh-agent request 13"
        ),
        "{events:?}"
    );
}

/// Keeps what the Gate records.
#[derive(Default)]
struct Recording(Mutex<Vec<AuditEvent>>);

impl Audit for Recording {
    fn record(&self, event: &AuditEvent) {
        self.0.lock().unwrap().push(event.clone());
    }
}

#[test]
fn a_refused_ssh_request_is_journaled_with_its_socket_and_a_listing_is_not() {
    let home = TestHome::empty();
    let audit = Arc::new(Recording::default());
    let policy = CommandPolicy::new(DisplayEnv::from_process_env())
        .with_audit(Arc::<Recording>::clone(&audit));
    let gate =
        RunningGate::start_with(with_ssh(&home), Launcher::Unisolated, Arc::new(policy)).unwrap();
    let mut stream = UnixStream::connect(gate.socket(SocketKind::Ssh).unwrap()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    stream
        .write_all(&[0, 0, 0, 1, SSH_REQUEST_IDENTITIES])
        .unwrap();
    assert_eq!(
        read_reply(&mut stream).first(),
        Some(&SSH_IDENTITIES_ANSWER)
    );
    assert!(audit.0.lock().unwrap().is_empty(), "listing is no decision");

    stream.write_all(&[0, 0, 0, 5, 27, 0, 0, 0, 0]).unwrap();
    assert_eq!(read_reply(&mut stream), [SSH_AGENT_FAILURE]);
    let events = audit.0.lock().unwrap().clone();
    assert!(
        matches!(
            events.as_slice(),
            [AuditEvent::Blocked {
                socket: SocketKind::Ssh,
                command,
                option: None,
                action: Blocked::SshFailure,
                ..
            }] if command == "ssh-agent request 27"
        ),
        "{events:?}"
    );
    gate.stop();
}
