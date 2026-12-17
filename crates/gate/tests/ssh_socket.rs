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

use common::clients::{self, Bounded};
use common::{Launcher, RunningGate, TestHome, skipped, sockets_below};
use sereno_gate::{Error, SocketKind};

fn ssh_path(home: &TestHome) -> PathBuf {
    home.socket_path(SocketKind::Ssh)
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
    common::isolation::the_program_offers_the_socket_only_with_its_flag(
        env!("CARGO_BIN_EXE_sereno-gate"),
        SocketKind::Ssh,
    );
}

#[test]
fn real_namespace_the_agents_ssh_socket_is_reachable_only_through_the_gate() {
    common::isolation::the_agent_gets_no_socket_of_its_own(SocketKind::Ssh);
}

// ---------------------------------------------------------------------------------------------
// The differential suite: the same scripted sessions on a stock agent's ssh socket and on the
// Gate's, with the rules of `common::differential`. The sessions are in `common::ssh`: the
// published results matrix runs them too.

use common::differential::{
    Case, Class, Fixture, Reply, SSH_AGENT_FAILURE, SSH_IDENTITIES_ANSWER, SSH_REQUEST_IDENTITIES,
    SshReply, SshRequest, SshWire,
};
use common::ssh::{
    DEVIATIONS, SIGN_REQUEST, SSH, SSH_SIGN_RESPONSE, UNLISTED_SIGN, framing_probes, key_probes,
    listed_blob, lists_with_a_body, sign_request, start, string, type_case, type_of,
};

#[test]
fn every_message_type_and_malformed_frame_is_no_more_permissive_than_the_agent() {
    common::ssh::every_message_type_and_malformed_frame(
        "every_message_type_and_malformed_frame_is_no_more_permissive_than_the_agent",
    );
}

#[test]
fn listing_gets_the_agents_own_answer() {
    common::ssh::listing_gets_the_agents_own_answer("listing_gets_the_agents_own_answer");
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

/// `ssh-add` against the agent at `socket`, with `answers` on its standard input for what it
/// asks (a lock password). It has no terminal to ask on, and without answers a question fails.
fn ssh_add_answering(socket: &Path, args: &[&Path], answers: &[u8]) -> Output {
    clients::command("ssh-add")
        .args(args)
        .env("SSH_AUTH_SOCK", socket)
        .env_remove("DISPLAY")
        .bounded_output_fed(answers)
        .unwrap()
}

/// `ssh-add` against the agent at `socket`; it never asks a question.
fn ssh_add(socket: &Path, args: &[&Path]) -> Output {
    ssh_add_answering(socket, args, b"")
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
    let out = clients::command("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .bounded_output()
        .unwrap();
    assert!(out.status.success(), "{}", common::text(&out));
    let public = scratch.path().join("id.pub");
    // The key the agent lists, as a public key file, so that `ssh-add -d` names a real key.
    let listed = scratch.path().join("listed.pub");
    let out = ssh_add(&gate, &[Path::new("-L")]);
    fs::write(&listed, &out.stdout).unwrap();

    let before = agent_state(&fixture);
    // `ssh-add -x` and `-X` ask for a password, twice for `-x`: they get one, so the request
    // reaches the Gate and the Gate's refusal is what fails them.
    let attempts: [(&str, Vec<&Path>, &[u8]); 6] = [
        ("add identity", vec![&key], b""),
        (
            "remove an unlisted identity",
            vec![Path::new("-d"), &public],
            b"",
        ),
        (
            "remove the listed identity",
            vec![Path::new("-d"), &listed],
            b"",
        ),
        ("remove all identities", vec![Path::new("-D")], b""),
        ("lock", vec![Path::new("-x")], b"secret\nsecret\n"),
        ("unlock", vec![Path::new("-X")], b"secret\n"),
    ];
    for (what, args, answers) in attempts {
        let out = ssh_add_answering(&gate, &args, answers);
        assert_eq!(out.status.code(), Some(1), "{what}: {}", common::text(&out));
        if !answers.is_empty() {
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("agent refused operation"),
                "{what}: the agent did not refuse: {}",
                common::text(&out)
            );
        }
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
    common::ssh::a_listed_key_gets_the_agents_own_signature(
        "a_sign_request_for_a_listed_key_gets_the_agents_own_signature",
    );
}

#[test]
fn the_rsa_sign_flags_0x02_and_0x04_pass_through_and_every_other_bit_is_the_agents_refusal() {
    common::ssh::the_rsa_sign_flags(
        "the_rsa_sign_flags_0x02_and_0x04_pass_through_and_every_other_bit_is_the_agents_refusal",
    );
}

#[test]
fn the_blob_of_a_key_that_is_not_an_ssh_key_gets_no_signature() {
    common::ssh::the_blob_of_a_key_that_is_not_an_ssh_key(
        "the_blob_of_a_key_that_is_not_an_ssh_key_gets_no_signature",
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

/// Connects to a Gate on the ssh Socket whose policy journals into `audit`.
fn gate_with_audit(home: &TestHome, audit: &Arc<Recording>) -> (RunningGate, UnixStream) {
    let policy = CommandPolicy::new(DisplayEnv::from_process_env())
        .with_audit(Arc::<Recording>::clone(audit));
    let gate =
        RunningGate::start_with(with_ssh(home), Launcher::Unisolated, Arc::new(policy)).unwrap();
    let stream = UnixStream::connect(gate.socket(SocketKind::Ssh).unwrap()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    (gate, stream)
}

/// The command and action of the journaled refusals, once there are `count` of them.
fn refusals(audit: &Recording, count: usize) -> Vec<(String, Blocked)> {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let found: Vec<_> = audit
            .0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|event| match event {
                AuditEvent::Blocked {
                    socket: SocketKind::Ssh,
                    command,
                    action,
                    ..
                } => Some((command.clone(), *action)),
                _ => None,
            })
            .collect();
        if found.len() >= count || std::time::Instant::now() > deadline {
            return found;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn an_empty_ssh_frame_is_answered_with_the_failure_and_journaled() {
    let home = TestHome::empty();
    let audit = Arc::new(Recording::default());
    let (gate, mut stream) = gate_with_audit(&home, &audit);
    stream.write_all(&[0, 0, 0, 0]).unwrap();
    assert_eq!(read_reply(&mut stream), [SSH_AGENT_FAILURE]);
    assert_eq!(
        refusals(&audit, 1),
        [("ssh-agent empty frame".to_owned(), Blocked::SshFailure)]
    );
    // The connection is still usable.
    stream
        .write_all(&[0, 0, 0, 1, SSH_REQUEST_IDENTITIES])
        .unwrap();
    assert_eq!(
        read_reply(&mut stream).first(),
        Some(&SSH_IDENTITIES_ANSWER)
    );
    gate.stop();
}

#[test]
fn an_oversize_or_truncated_ssh_frame_is_journaled_as_blocked_and_closes_the_connection() {
    let home = TestHome::empty();
    let audit = Arc::new(Recording::default());
    let (gate, mut oversize) = gate_with_audit(&home, &audit);
    oversize.write_all(&[0x7f, 0xff, 0xff, 0xff]).unwrap();
    let mut rest = Vec::new();
    oversize.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty(), "no reply to an oversize frame");
    assert_eq!(
        refusals(&audit, 1),
        [("ssh-agent oversize frame".to_owned(), Blocked::Closed)]
    );

    // The announced length is 10, only 3 bytes follow.
    let mut truncated = UnixStream::connect(gate.socket(SocketKind::Ssh).unwrap()).unwrap();
    truncated.write_all(&[0, 0, 0, 10, 11, 0, 0]).unwrap();
    truncated.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(
        refusals(&audit, 2).get(1),
        Some(&("ssh-agent truncated frame".to_owned(), Blocked::Closed))
    );
    gate.stop();
}
