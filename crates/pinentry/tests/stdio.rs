//! Seam 2: the pinentry binary over stdio Assuan, with a scripted prompt provider instead of a
//! window (and, for the display tests, the real provider with no usable display).
#![allow(
    clippy::assert_is_empty,
    clippy::doc_markdown,
    clippy::duration_suboptimal_units,
    clippy::ignored_unit_patterns,
    clippy::unused_self,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_sereno-pinentry");
const CANCELED: &str = "ERR 83886179 Operation cancelled <Pinentry>";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "sereno-pin-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Run {
    stdout: String,
    stderr: String,
    code: Option<i32>,
    log: String,
}

impl Run {
    fn lines(&self) -> Vec<&str> {
        self.stdout.lines().collect()
    }
}

/// Runs the binary with an empty environment plus `env`, feeds it `input` and waits for it.
fn run_with(args: &[&str], env: &[(&str, &str)], script: Option<&str>, input: &[u8]) -> Run {
    let dir = TempDir::new();
    let log = dir.path().join("log");
    let mut command = Command::new(BIN);
    command.args(args).env_clear().envs(env.iter().copied());
    if let Some(script) = script {
        let path = dir.path().join("script");
        std::fs::write(&path, script).unwrap();
        command
            .env("SERENO_PINENTRY_TEST_SCRIPT", &path)
            .env("SERENO_PINENTRY_TEST_LOG", &log);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    // Feed from a thread: a hostile test input can be larger than the pipe buffer.
    let feeder = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let output = child.wait_with_output().unwrap();
    feeder.join().unwrap();
    Run {
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        code: output.status.code(),
        log: std::fs::read_to_string(&log).unwrap_or_default(),
    }
}

fn scripted(script: &str, input: &str) -> Run {
    run_with(&[], &[], Some(script), input.as_bytes())
}

#[test]
fn a_getpin_exchange_returns_the_passphrase_in_a_data_line() {
    let run = scripted("secret correct horse\n", "GETPIN\nBYE\n");
    assert_eq!(
        run.lines(),
        [
            "OK Pleased to meet you",
            "D correct horse",
            "OK",
            "OK closing connection"
        ]
    );
    assert_eq!(run.code, Some(0));
}

#[test]
fn a_passphrase_with_special_bytes_is_escaped_on_the_wire() {
    let run = scripted("secret 100% sure\\n\n", "GETPIN\nBYE\n");
    // Only `%`, CR and LF are escaped in data lines; a literal backslash stays.
    assert_eq!(run.lines()[1], "D 100%25 sure\\n");
}

#[test]
fn the_agents_usual_sequence_reaches_the_dialog_as_a_form() {
    let input = "\
OPTION no-grab
OPTION ttyname=/dev/pts/3
OPTION ttytype=xterm
OPTION lc-ctype=en_US.UTF-8
OPTION allow-external-password-cache
OPTION default-ok=_OK
OPTION touch-file=/run/user/1000/gnupg/S.gpg-agent
OPTION owner=1234/1000 host
GETINFO flavor
GETINFO version
GETINFO ttyinfo
GETINFO pid
SETKEYINFO n/D1B10964EEF440C171B08245F67E9240C4DDD145
SETDESC Please enter the passphrase%0Afor \"Alice\" 100%25
SETPROMPT Passphrase:
SETERROR Bad Passphrase (try 2 of 3)
GETPIN
BYE
";
    let run = scripted("secret pw\n", input);
    let lines = run.lines();
    assert_eq!(lines[0], "OK Pleased to meet you");
    assert!(lines[1..9].iter().all(|l| *l == "OK"), "{lines:?}");
    assert_eq!(lines[9], "D sereno");
    assert_eq!(lines[10], "OK");
    assert!(lines[11].starts_with("D 0."), "{}", lines[11]);
    assert_eq!(lines[13], "D - - -");
    assert!(lines[15].starts_with("D "));
    assert!(lines[15][2..].parse::<u32>().is_ok());
    assert_eq!(
        &lines[17..],
        &[
            "OK",
            "OK",
            "OK",
            "OK",
            "D pw",
            "OK",
            "OK closing connection"
        ]
    );

    // The dialog got the text as untrusted text, the key by grip, the prompt as the field label
    // and the error above the field. Nothing from OPTION lines reached it.
    let form = &run.log;
    assert!(form.contains("UntrustedText"), "{form}");
    assert!(form.contains("Please enter the passphrasefor"), "{form}");
    assert!(form.contains("100%"), "{form}");
    assert!(
        form.contains("keygrip D1B10964EEF440C171B08245F67E9240C4DDD145"),
        "{form}"
    );
    assert!(form.contains("label: \"Passphrase:\""), "{form}");
    assert!(form.contains("Bad Passphrase (try 2 of 3)"), "{form}");
    assert!(!form.contains("pts/3"), "{form}");
}

#[test]
fn cancel_and_timeout_are_a_clean_cancel_and_the_session_goes_on() {
    let run = scripted(
        "cancel\ntimeout\nsecret ok\n",
        "GETPIN\nGETPIN\nGETPIN\nBYE\n",
    );
    assert_eq!(
        run.lines(),
        [
            "OK Pleased to meet you",
            CANCELED,
            CANCELED,
            "D ok",
            "OK",
            "OK closing connection"
        ]
    );
}

#[test]
fn confirm_and_message_report_the_users_choice() {
    let run = scripted(
        "confirm\ndecline\ncancel\nconfirm\nconfirm\n",
        "SETDESC Delete the key?\nCONFIRM\nCONFIRM\nCONFIRM\nCONFIRM --one-button\nMESSAGE\nBYE\n",
    );
    assert_eq!(
        run.lines(),
        [
            "OK Pleased to meet you",
            "OK",
            "OK",
            "ERR 83886194 Not confirmed <Pinentry>",
            CANCELED,
            "OK",
            "OK",
            "OK closing connection"
        ]
    );
    let forms: Vec<&str> = run.log.lines().collect();
    assert!(forms[0].contains("mode: Confirm"), "{forms:?}");
    assert!(forms[3].contains("mode: Message"), "{forms:?}");
    assert!(forms[4].contains("mode: Message"), "{forms:?}");
}

#[test]
fn clearpassphrase_is_acknowledged_without_a_dialog() {
    let run = scripted(
        "",
        "CLEARPASSPHRASE n/D1B10964EEF440C171B08245F67E9240C4DDD145\nBYE\n",
    );
    assert_eq!(
        run.lines(),
        ["OK Pleased to meet you", "OK", "OK closing connection"]
    );
    assert_eq!(run.log, "");
}

#[test]
fn a_request_to_set_a_new_passphrase_is_refused() {
    let run = scripted("secret x\n", "SETREPEAT Repeat:\nGETPIN\nBYE\n");
    assert_eq!(run.lines()[2], "ERR 83886140 Not supported <Pinentry>");
    assert!(run.log.is_empty(), "no dialog may open for it");
}

#[test]
fn a_provider_error_becomes_an_assuan_error_not_a_crash() {
    let run = scripted("grab-failed\n", "GETPIN\nGETPIN\nBYE\n");
    assert_eq!(run.lines()[1], "ERR 83886166 Pinentry error <Pinentry>");
    // The script ran out: still an error line, still a live session.
    assert_eq!(run.lines()[2], "ERR 83886166 Pinentry error <Pinentry>");
    assert_eq!(run.code, Some(0));
}

#[test]
fn unknown_commands_and_hostile_lines_get_errors_and_the_session_survives() {
    let mut input = Vec::new();
    input.extend_from_slice(b"GET_PASSPHRASE x\n");
    input.extend_from_slice(b"getpin\n"); // lower case is a syntax error
    input.extend_from_slice(b"SETDESC bad%zzescape\n");
    input.extend_from_slice(b"SETDESC nul%00byte\n");
    input.extend_from_slice(b"SETDESC \xff\xfe\n");
    input.extend_from_slice(b"SETTIMEOUT notanumber\n");
    input.extend_from_slice(b"D 41\nEND\nCAN\nOK\nERR 1\n");
    input.extend_from_slice(format!("SETDESC {}\n", "A".repeat(5000)).as_bytes());
    for i in 0..100 {
        input.extend_from_slice(format!("OPTION name{i}=v\n").as_bytes());
    }
    input.extend_from_slice(b"GETPIN\nBYE\n");
    let run = run_with(&[], &[], Some("secret still works\n"), &input);
    let lines = run.lines();
    let errors = lines.iter().filter(|l| l.starts_with("ERR ")).count();
    // 1 unknown + 1 lower case + 3 bad descriptions + 1 timeout + 5 reply-shaped lines
    // + 1 over-long line + 36 options past the limit of 64.
    assert_eq!(errors, 1 + 1 + 3 + 1 + 5 + 1 + 36, "{lines:?}");
    let tail = &lines[lines.len() - 3..];
    assert_eq!(tail, ["D still works", "OK", "OK closing connection"]);
    assert_eq!(run.stderr, "");
    assert_eq!(run.code, Some(0));
}

#[test]
fn a_flood_of_bytes_without_a_newline_ends_in_a_clean_failure() {
    let run = run_with(&[], &[], Some("secret x\n"), &vec![b'A'; 200_000]);
    assert_eq!(run.lines(), ["OK Pleased to meet you"]);
    // Exit 1 with a message, not a panic (101) and not a signal (None).
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert!(run.stderr.contains("sereno-pinentry"));
}

#[test]
fn end_of_input_ends_the_session() {
    let run = scripted("", "SETDESC x\n");
    assert_eq!(run.lines(), ["OK Pleased to meet you", "OK"]);
    assert_eq!(run.code, Some(0));
}

#[test]
fn only_the_display_argument_of_the_agent_is_accepted() {
    for args in [&["--display", ":9"][..], &["--display=:9"][..]] {
        let run = run_with(args, &[], Some(""), b"BYE\n");
        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
    }
    for args in [&["--bogus"][..], &["--display"][..], &["extra"][..]] {
        let run = run_with(args, &[], Some(""), b"BYE\n");
        assert_eq!(run.code, Some(1), "{args:?}");
        assert_eq!(run.stdout, "", "no greeting for a rejected start");
    }
}

// The display tests run the real provider: the environment has no scripted answers.

const NO_DISPLAY: &str = "ERR 83886165 No pinentry <Pinentry>";
const WAYLAND_ONLY: &str = "ERR 83886140 Not supported <Pinentry>";
const UNREACHABLE: &str = "ERR 83886166 Pinentry error <Pinentry>";

#[test]
fn no_display_fails_closed_with_an_assuan_error() {
    let run = run_with(
        &[],
        &[("HOME", "/nonexistent")],
        None,
        b"SETDESC x\nGETPIN\nCONFIRM\nBYE\n",
    );
    assert_eq!(
        run.lines(),
        [
            "OK Pleased to meet you",
            "OK",
            NO_DISPLAY,
            NO_DISPLAY,
            "OK closing connection"
        ]
    );
}

#[test]
fn a_wayland_only_session_fails_closed() {
    let env = [
        ("WAYLAND_DISPLAY", "wayland-0"),
        ("XDG_SESSION_TYPE", "wayland"),
    ];
    let run = run_with(&[], &env, None, b"GETPIN\nBYE\n");
    assert_eq!(run.lines()[1], WAYLAND_ONLY);
}

#[test]
fn an_unreachable_display_fails_closed() {
    let run = run_with(&[], &[("DISPLAY", ":2147")], None, b"GETPIN\nBYE\n");
    assert_eq!(run.lines()[1], UNREACHABLE);
}

#[test]
fn the_display_comes_from_the_environment_only() {
    // The agent can tell the pinentry another display with `--display` and `OPTION display`.
    // Neither is used: with no `DISPLAY` of its own the dialog still fails closed.
    let run = run_with(
        &["--display", ":0"],
        &[],
        None,
        b"OPTION display=:0\nOPTION xauthority=/tmp/x\nOPTION putenv=DISPLAY=:0\nGETPIN\nBYE\n",
    );
    assert_eq!(run.lines()[4], NO_DISPLAY, "{:?}", run.lines());
}

// The Access PIN: behind the Gate the first dialog has two fields and the PIN goes to the Gate's
// control socket before the passphrase goes back to the agent.

const GRIP: &str = "D1B10964EEF440C171B08245F67E9240C4DDD145";

/// A stand-in for the Gate's control socket. It answers one frame and hands the frame back.
struct FakeGate {
    dir: TempDir,
    thread: std::thread::JoinHandle<Option<sereno_control::PendingPin>>,
    /// The keygrips of the paste notices that arrived, before the PIN.
    pastes: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl FakeGate {
    fn start(reply: sereno_control::Reply) -> Self {
        let dir = TempDir::new();
        let listener = std::os::unix::net::UnixListener::bind(dir.path().join("control")).unwrap();
        let pastes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_pastes = std::sync::Arc::clone(&pastes);
        let thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().ok()?;
            let mut query = [0; 41];
            std::io::Read::read_exact(&mut stream, &mut query).ok()?;
            assert_eq!(query[0], sereno_control::CONTEXT_REQUEST);
            assert_eq!(&query[1..], GRIP.as_bytes());
            sereno_control::DialogContext {
                requester: "git ← bash ← kitty".into(),
                weak: true,
                operation: "sign".into(),
                socket: sereno_control::SocketKind::Ssh,
                uid: "Alice <alice@example.org>".into(),
                fingerprint: "ABCDEF0123456789".into(),
                cache: "42 s left".into(),
                description: String::new(),
            }
            .write_to(&mut stream)
            .ok()?;
            drop(stream);
            let (mut stream, _) = listener.accept().ok()?;
            let mut request = [0];
            std::io::Read::read_exact(&mut stream, &mut request).ok()?;
            if request != [sereno_control::PHRASE_REQUEST] {
                return None;
            }
            sereno_control::write_phrase(&mut stream, None).ok()?;
            drop(stream);
            loop {
                let (mut stream, _) = listener.accept().ok()?;
                let mut kind = [0];
                std::io::Read::read_exact(&mut stream, &mut kind).ok()?;
                let mut frame = std::io::Read::chain(&kind[..], &mut stream);
                if kind[0] == sereno_control::PASTE_NOTICE {
                    let keygrip = sereno_control::read_paste_notice(&mut frame).ok()?;
                    seen_pastes.lock().unwrap().push(keygrip.to_string());
                    sereno_control::write_reply(&mut stream, sereno_control::Reply::Accepted)
                        .ok()?;
                    continue;
                }
                let pending = sereno_control::read_pending_pin(&mut frame).ok()?;
                sereno_control::write_reply(&mut stream, reply).ok()?;
                return Some(pending);
            }
        });
        Self {
            dir,
            thread,
            pastes,
        }
    }

    fn socket(&self) -> String {
        self.dir.path().join("control").display().to_string()
    }
}

fn with_control(socket: &str, script: &str, input: &str) -> Run {
    run_with(
        &[],
        &[(sereno_control::ENV_SOCKET, socket)],
        Some(script),
        input.as_bytes(),
    )
}

#[test]
fn the_dialog_has_two_fields_and_the_pin_reaches_the_control_socket() {
    let gate = FakeGate::start(sereno_control::Reply::Accepted);
    let input = format!(
        "SETKEYINFO n/{}\nSETDESC hello\nGETPIN\nBYE\n",
        GRIP.to_lowercase()
    );
    let run = with_control(&gate.socket(), "secrets my-passphrase 0427\n", &input);

    // The agent gets the passphrase and nothing else.
    assert_eq!(
        run.lines(),
        [
            "OK Pleased to meet you",
            "OK",
            "OK",
            "D my-passphrase",
            "OK",
            "OK closing connection"
        ]
    );
    assert_eq!(
        run.stdout.matches("0427").count(),
        0,
        "the PIN is not for the agent"
    );
    let pending = gate.thread.join().unwrap().expect("the Gate got a frame");
    assert_eq!(
        pending.keygrip.as_str(),
        GRIP,
        "tied to the agent's keygrip"
    );
    assert_eq!(pending.pin.as_bytes(), b"0427");
    // The form: the passphrase field, then the PIN field, and a notice that says why.
    assert!(run.log.contains("kind: Passphrase"), "{}", run.log);
    assert!(run.log.contains("kind: AccessPin"), "{}", run.log);
    for text in [
        "git ← bash ← kitty",
        "weak identity",
        "User ID: Alice",
        "Fingerprint: ABCDEF0123456789",
        "42 s left",
        "Socket: ssh socket (an ssh client or a forwarded agent)",
        "Operation: sign",
    ] {
        assert!(run.log.contains(text), "missing {text}: {}", run.log);
    }
    assert!(run.log.find("Passphrase").unwrap() < run.log.find("AccessPin").unwrap());
    assert!(run.log.contains("Notice"), "{}", run.log);
    assert!(!run.stderr.contains("0427") && !run.stderr.contains("my-passphrase"));
}

#[test]
fn an_ssh_unlock_ties_the_pin_to_the_keygrip_the_agent_names_with_s() {
    // The agent starts the pinentry for an ssh signature with `SETKEYINFO s/<keygrip>`, where it
    // writes `n/<keygrip>` for the OpenPGP socket.
    let gate = FakeGate::start(sereno_control::Reply::Accepted);
    let input = format!("SETKEYINFO s/{GRIP}\nSETDESC Please enter the passphrase\nGETPIN\nBYE\n");
    let run = with_control(&gate.socket(), "secrets my-passphrase 0427\n", &input);

    assert_eq!(run.lines()[3], "D my-passphrase", "{}", run.stdout);
    assert_eq!(
        run.stdout.matches("0427").count(),
        0,
        "the PIN is not for the agent"
    );
    let pending = gate.thread.join().unwrap().expect("the Gate got a frame");
    assert_eq!(
        pending.keygrip.as_str(),
        GRIP,
        "tied to the agent's keygrip"
    );
    assert_eq!(pending.pin.as_bytes(), b"0427");
    // The same dialog as for `n/`: the passphrase and the PIN together.
    assert!(run.log.contains("kind: Passphrase"), "{}", run.log);
    assert!(run.log.contains("kind: AccessPin"), "{}", run.log);
    assert!(run.log.contains(&format!("keygrip {GRIP}")), "{}", run.log);
}

#[test]
fn a_pasted_passphrase_is_reported_to_the_gate_as_a_fact_without_the_text() {
    let gate = FakeGate::start(sereno_control::Reply::Accepted);
    let input = format!("SETKEYINFO n/{GRIP}\nGETPIN\nBYE\n");
    let run = with_control(
        &gate.socket(),
        "pasted-secrets my-passphrase 0427\n",
        &input,
    );
    assert_eq!(run.lines()[2], "D my-passphrase");
    assert!(gate.thread.join().unwrap().is_some());
    assert_eq!(*gate.pastes.lock().unwrap(), [GRIP]);
    assert!(!run.stderr.contains("my-passphrase"));
}

#[test]
fn typing_the_passphrase_sends_no_paste_notice() {
    let gate = FakeGate::start(sereno_control::Reply::Accepted);
    let input = format!("SETKEYINFO n/{GRIP}\nGETPIN\nBYE\n");
    let run = with_control(&gate.socket(), "secrets my-passphrase 0427\n", &input);
    assert_eq!(run.lines()[2], "D my-passphrase");
    assert!(gate.thread.join().unwrap().is_some());
    assert!(gate.pastes.lock().unwrap().is_empty());
}

#[test]
fn a_gate_that_refuses_the_pin_means_the_agent_gets_an_error_and_no_passphrase() {
    let gate = FakeGate::start(sereno_control::Reply::Rejected);
    let input = format!("SETKEYINFO n/{GRIP}\nGETPIN\nBYE\n");
    let run = with_control(&gate.socket(), "secrets my-passphrase 0427\n", &input);
    assert_eq!(run.lines()[2], "ERR 83886166 Pinentry error <Pinentry>");
    assert!(!run.stdout.contains("my-passphrase"), "{}", run.stdout);
    drop(gate);
}

#[test]
fn an_unreachable_gate_means_an_error_and_no_passphrase() {
    let run = with_control(
        "/nonexistent/control",
        "secrets my-passphrase 0427\n",
        &format!("SETKEYINFO n/{GRIP}\nGETPIN\nBYE\n"),
    );
    assert_eq!(run.lines()[2], "ERR 83886166 Pinentry error <Pinentry>");
    assert!(!run.stdout.contains("my-passphrase"));
}

#[test]
fn an_unlock_without_a_key_cannot_get_a_pin_and_is_refused_behind_the_gate() {
    let gate = FakeGate::start(sereno_control::Reply::Accepted);
    let run = with_control(
        &gate.socket(),
        "secrets pw 1234\n",
        "GETPIN\nSETKEYINFO --clear\nGETPIN\nBYE\n",
    );
    assert_eq!(run.lines()[1], "ERR 83886140 Not supported <Pinentry>");
    assert_eq!(run.lines()[3], "ERR 83886140 Not supported <Pinentry>");
    assert!(run.log.is_empty(), "no dialog opened: {}", run.log);
    drop(gate);
}

#[test]
fn a_cancelled_dialog_sends_no_pending_pin_to_the_gate() {
    let gate = FakeGate::start(sereno_control::Reply::Accepted);
    let socket = gate.socket();
    let run = with_control(
        &socket,
        "cancel\n",
        &format!("SETKEYINFO n/{GRIP}\nGETPIN\nBYE\n"),
    );
    assert_eq!(run.lines()[2], CANCELED);
    // Only the phrase was requested: unblock the pending-PIN accept without sending a frame.
    drop(std::os::unix::net::UnixStream::connect(&socket));
    assert!(gate.thread.join().unwrap().is_none());
}

#[test]
fn without_a_gate_the_dialog_asks_for_the_passphrase_only() {
    let run = scripted(
        "secret pw\n",
        &format!("SETKEYINFO n/{GRIP}\nGETPIN\nBYE\n"),
    );
    assert_eq!(run.lines()[2], "D pw");
    assert!(!run.log.contains("AccessPin"), "{}", run.log);
}
