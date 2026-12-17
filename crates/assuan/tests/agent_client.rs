//! The proxy-side client, against a scripted fake agent and against the real `gpg-agent`.

// Tests may panic: a failed expectation is the failure report.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic
)]

#[path = "../../gate/tests/common/clients.rs"]
mod clients;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;

use clients::Bounded;
use sereno_assuan::{
    AgentClient, Code, Error, ErrorCode, Line, LineReader, LineWriter, Outcome, Source,
};

/// A fake agent: sends `agent_script` after reading `expect_lines` lines, then
/// returns everything it received.
fn fake_agent(
    greeting: &'static [u8],
    steps: Vec<(usize, &'static [u8])>,
) -> (
    AgentClient<BufReader<UnixStream>, UnixStream>,
    thread::JoinHandle<Vec<u8>>,
) {
    let (ours, theirs) = UnixStream::pair().expect("socketpair");
    let handle = thread::spawn(move || {
        let mut writer = theirs.try_clone().expect("clone");
        let mut reader = BufReader::new(theirs);
        let mut received = Vec::new();
        writer.write_all(greeting).expect("greeting");
        for (count, reply) in steps {
            for _ in 0..count {
                reader.read_until(b'\n', &mut received).expect("read");
            }
            writer.write_all(reply).expect("reply");
        }
        // Close our side so the client sees end of stream, then drain what it still sends.
        writer
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown");
        let mut rest = Vec::new();
        let _ = reader.read_to_end(&mut rest);
        received.extend(rest);
        received
    });
    let reader = BufReader::new(ours.try_clone().expect("clone"));
    (AgentClient::new(reader, ours), handle)
}

fn unique_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "sereno-assuan-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[test]
fn connect_unix_reads_the_greeting_and_collects_a_reply() {
    let dir = unique_dir("connect");
    let path = dir.join("S.agent");
    let listener = UnixListener::bind(&path).expect("bind");
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut writer = stream.try_clone().expect("clone");
        let mut reader = BufReader::new(stream);
        writer
            .write_all(b"OK Pleased to meet you\n")
            .expect("greet");
        let mut line = String::new();
        reader.read_line(&mut line).expect("read");
        assert_eq!(line, "GETINFO version\n");
        writer
            .write_all(b"S NOTE a b\nD 2.4.9%0A\nD more\nOK\n")
            .expect("reply");
    });
    let mut client = AgentClient::connect_unix(&path).expect("connect");
    let response = client.request("GETINFO", b"version").expect("reply");
    assert_eq!(response.data, b"2.4.9\nmore");
    assert_eq!(response.status, [("NOTE".to_owned(), b"a b".to_vec())]);
    assert_eq!(response.outcome, Outcome::Ok);
    server.join().expect("server thread");
    std::fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn an_err_greeting_is_a_refusal() {
    let (mut client, handle) = fake_agent(b"ERR 67109139 No such thing <GPG Agent>\n", vec![]);
    let err = client.read_greeting().expect_err("refused");
    assert!(matches!(
        err,
        Error::Refused(code) if code == ErrorCode::new(Source::GPG_AGENT, Code::from_raw(275))
    ));
    drop(client);
    handle.join().expect("agent thread");
}

#[test]
fn transact_relays_every_line_in_order_and_reports_err_outcome() {
    let (mut client, handle) = fake_agent(
        b"OK hi\n",
        vec![(
            1,
            b"# note\nS PROGRESS x\nD abc\nERR 67109139 Bad thing <GPG Agent>\n",
        )],
    );
    client.read_greeting().expect("greeting");
    let mut relayed = Vec::new();
    let outcome = client
        .transact(
            &Line::Command {
                name: "PKSIGN",
                params: b"--hash=sha256",
            },
            |line| {
                let mut out = Vec::new();
                line.encode_into(&mut out)?;
                relayed.push(String::from_utf8(out).expect("ASCII"));
                Ok(())
            },
            |_| Err(Error::UnexpectedLine),
        )
        .expect("transaction");
    assert_eq!(
        relayed,
        [
            "# note",
            "S PROGRESS x",
            "D abc",
            "ERR 67109139 Bad thing <GPG Agent>"
        ]
    );
    assert_eq!(outcome, Outcome::Err(ErrorCode::from_raw(67_109_139)));
    drop(client);
    assert_eq!(
        handle.join().expect("agent thread"),
        b"PKSIGN --hash=sha256\n"
    );
}

#[test]
fn an_inquire_is_answered_with_the_peers_data_and_end() {
    let (mut client, handle) = fake_agent(
        b"OK hi\n",
        vec![(1, b"INQUIRE CIPHERTEXT\n"), (3, b"D (enc-val)\nOK\n")],
    );
    client.read_greeting().expect("greeting");
    let peer_input = b"D (7:enc-val%25)\n# x\nEND\n";
    let mut peer = LineReader::new(&peer_input[..]);
    let mut seen = Vec::new();
    let outcome = client
        .transact(
            &Line::Command {
                name: "PKDECRYPT",
                params: b"",
            },
            |line| {
                seen.push(matches!(
                    line,
                    Line::Inquire {
                        keyword: "CIPHERTEXT",
                        ..
                    }
                ));
                Ok(())
            },
            |answer| loop {
                let line = peer.read_line()?.ok_or(Error::UnexpectedEof)?;
                answer.forward(&line)?;
                if matches!(line, Line::End | Line::Cancel) {
                    return Ok(());
                }
            },
        )
        .expect("transaction");
    assert_eq!(outcome, Outcome::Ok);
    assert_eq!(seen, [true, false, false]);
    drop(client);
    assert_eq!(
        handle.join().expect("agent thread"),
        b"PKDECRYPT\nD (7:enc-val%25)\n# x\nEND\n"
    );
}

#[test]
fn a_command_cannot_be_smuggled_into_an_inquiry() {
    let (mut client, handle) = fake_agent(b"OK hi\n", vec![(1, b"INQUIRE CIPHERTEXT\n")]);
    client.read_greeting().expect("greeting");
    let result = client.transact(
        &Line::Command {
            name: "PKDECRYPT",
            params: b"",
        },
        |_| Ok(()),
        |answer| {
            answer.forward(&Line::Command {
                name: "KILLAGENT",
                params: b"",
            })
        },
    );
    assert!(matches!(result, Err(Error::UnexpectedLine)));
    drop(client);
    assert_eq!(handle.join().expect("agent thread"), b"PKDECRYPT\n");
}

#[test]
fn an_unfinished_inquiry_answer_is_an_error() {
    let (mut client, handle) = fake_agent(b"OK hi\n", vec![(1, b"INQUIRE X\n")]);
    client.read_greeting().expect("greeting");
    let result = client.transact(
        &Line::Command {
            name: "PKDECRYPT",
            params: b"",
        },
        |_| Ok(()),
        |_| Ok(()),
    );
    assert!(matches!(result, Err(Error::UnexpectedLine)));
    drop(client);
    handle.join().expect("agent thread");
}

#[test]
fn request_cancels_an_inquiry_instead_of_hanging() {
    let (mut client, handle) = fake_agent(
        b"OK hi\n",
        vec![(1, b"INQUIRE PASSPHRASE\n"), (1, b"ERR 275 cancelled\n")],
    );
    client.read_greeting().expect("greeting");
    let response = client.request("GET_PASSPHRASE", b"x").expect("reply");
    assert_eq!(response.outcome, Outcome::Err(ErrorCode::from_raw(275)));
    drop(client);
    assert_eq!(
        handle.join().expect("agent thread"),
        b"GET_PASSPHRASE x\nCAN\n"
    );
}

#[test]
fn a_dropped_connection_mid_reply_is_unexpected_eof() {
    let (mut client, handle) = fake_agent(b"OK hi\n", vec![(1, b"D partial\n")]);
    client.read_greeting().expect("greeting");
    let result = client.request("GETINFO", b"version");
    assert!(matches!(result, Err(Error::UnexpectedEof)));
    drop(client);
    handle.join().expect("agent thread");
}

#[test]
fn hostile_agent_output_is_an_error_not_a_panic() {
    for reply in [
        &b"D bad%zz\n"[..],
        b"OK no newline",
        b"END\n",
        b"GETPIN\n",
        b"D a\rb\n",
    ] {
        let (mut client, handle) = fake_agent(b"OK hi\n", vec![(1, reply)]);
        client.read_greeting().expect("greeting");
        assert!(client.request("GETINFO", b"x").is_err());
        drop(client);
        handle.join().expect("agent thread");
    }
}

#[test]
fn only_commands_can_be_transacted() {
    let (mut client, handle) = fake_agent(b"OK hi\n", vec![]);
    client.read_greeting().expect("greeting");
    let result = client.transact(&Line::Data(b"x"), |_| Ok(()), |_| Ok(()));
    assert!(matches!(result, Err(Error::UnexpectedLine)));
    drop(client);
    handle.join().expect("agent thread");
}

// ---- real gpg-agent 2.4.x over its stdio server mode -------------------------------------

fn have(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

struct RealAgent {
    dir: PathBuf,
    child: Child,
    client: AgentClient<BufReader<std::process::ChildStdout>, std::process::ChildStdin>,
}

impl Drop for RealAgent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // `gpg --quick-gen-key` leaves a daemon agent behind in the home.
        let _ = clients::command("gpgconf")
            .args(["--homedir"])
            .arg(&self.dir)
            .args(["--kill", "gpg-agent"])
            .bounded_status();
        clients::discard_socket_dir(&self.dir);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start_real_agent(with_key: bool) -> Option<(RealAgent, Option<String>)> {
    if !have("gpg-agent") || (with_key && !have("gpg")) {
        println!("SKIPPED: gpg or gpg-agent is not installed; real-agent test not run");
        return None;
    }
    let dir = unique_dir("real");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    let mut keygrip = None;
    if with_key {
        let status = clients::command("gpg")
            .arg("--homedir")
            .arg(&dir)
            .args([
                "--batch",
                "--passphrase",
                "",
                "--quick-gen-key",
                "sp@example.org",
                "rsa2048",
                "sign",
                "never",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .bounded_status()
            .expect("run gpg");
        assert!(status.success(), "gpg could not create a test key");
        let listing = clients::command("gpg")
            .arg("--homedir")
            .arg(&dir)
            .args([
                "--batch",
                "--with-keygrip",
                "--list-secret-keys",
                "--with-colons",
            ])
            .bounded_output()
            .expect("list keys");
        keygrip = String::from_utf8_lossy(&listing.stdout)
            .lines()
            .find_map(|l| {
                l.strip_prefix("grp:::::::::")
                    .map(|g| g.trim_end_matches(':').to_owned())
            });
        assert!(keygrip.is_some(), "no keygrip found");
    }
    let mut child = clients::command("gpg-agent")
        .arg("--homedir")
        .arg(&dir)
        .arg("--server")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn gpg-agent");
    let stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut client = AgentClient::new(BufReader::new(stdout), stdin);
    client.read_greeting().expect("agent greeting");
    Some((RealAgent { dir, child, client }, keygrip))
}

#[test]
fn real_agent_answers_getinfo_and_rejects_an_unknown_command() {
    let Some((mut agent, _)) = start_real_agent(false) else {
        return;
    };
    let version = agent.client.request("GETINFO", b"version").expect("reply");
    assert_eq!(version.outcome, Outcome::Ok);
    assert!(
        version.data.starts_with(b"2.") || version.data.starts_with(b"3."),
        "{}",
        String::from_utf8_lossy(&version.data)
    );
    let unknown = agent.client.request("NOSUCHCOMMAND", b"").expect("reply");
    assert_eq!(
        unknown.outcome,
        Outcome::Err(ErrorCode::new(Source::GPG_AGENT, Code::ASS_UNKNOWN_CMD))
    );
    let bye = agent.client.request("BYE", b"").expect("reply");
    assert_eq!(bye.outcome, Outcome::Ok);
}

#[test]
fn real_agent_signature_data_lines_may_hold_raw_nul_and_still_relay() {
    let Some((mut agent, Some(grip))) = start_real_agent(true) else {
        return;
    };
    let key = agent
        .client
        .request("SIGKEY", grip.as_bytes())
        .expect("SIGKEY");
    assert_eq!(key.outcome, Outcome::Ok);
    let mut saw_raw_nul = false;
    for round in 0_u8..64 {
        let hash = format!("--hash=sha256 {}", format!("{round:02x}").repeat(32));
        let set = agent
            .client
            .request("SETHASH", hash.as_bytes())
            .expect("SETHASH");
        assert_eq!(set.outcome, Outcome::Ok);
        let mut relayed = Vec::new();
        let outcome = agent
            .client
            .transact(
                &Line::Command {
                    name: "PKSIGN",
                    params: b"",
                },
                |line| {
                    let mut out = Vec::new();
                    line.encode_into(&mut out)?;
                    if matches!(line, Line::Data(_)) && out.contains(&0) {
                        saw_raw_nul = true;
                    }
                    relayed.extend(out);
                    relayed.push(b'\n');
                    Ok(())
                },
                |_| Err(Error::UnexpectedLine),
            )
            .expect("PKSIGN");
        assert_eq!(outcome, Outcome::Ok);
        let mut parsed = LineReader::new(&relayed[..]);
        let mut sink = Vec::new();
        let mut writer = LineWriter::new(&mut sink);
        while let Some(line) = parsed.read_line().expect("relayed lines re-parse") {
            writer.write_line(&line).expect("relayed lines re-encode");
        }
        if saw_raw_nul {
            break;
        }
    }
    assert!(
        saw_raw_nul,
        "never saw a raw NUL in a signature; test did not cover it"
    );
}
