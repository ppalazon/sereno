//! The PIN prompt helper program: what the Gate starts to ask a second program for the Access
//! PIN. Scripted for the exit statuses, the output and the verdict protocol, real X11 for the
//! dialog. The tests play the Gate: they answer each PIN with a verdict line on the helper's stdin.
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

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use sereno_dialog::testing::Xvfb;

const BIN: &str = env!("CARGO_BIN_EXE_sereno-pin-prompt");
const GRIP: &str = "D1B10964EEF440C171B08245F67E9240C4DDD145";
const WAIT: Duration = Duration::from_secs(30);

fn arguments() -> Vec<&'static str> {
    vec![
        "--operation",
        "sign",
        "--socket",
        "openpgp",
        "--requester",
        "git \u{2190} bash \u{2190} kitty",
        "--keygrip",
        GRIP,
    ]
}

/// Runs the helper with the scripted dialog. `verdicts` is what the Gate would send on the pipe,
/// all at once: the helper reads one line per PIN.
fn scripted(script: &str, verdicts: &str, args: &[&str]) -> (Output, String) {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "sereno-prompt-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    let script_path: PathBuf = dir.join("script");
    let log = dir.join("log");
    fs::write(&script_path, script).unwrap();
    let mut child = Command::new(BIN)
        .args(args)
        .env_clear()
        .env("SERENO_PIN_PROMPT_TEST_SCRIPT", &script_path)
        .env("SERENO_PINENTRY_TEST_LOG", &log)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // A helper that fails at once (bad arguments) may be gone before the write: its closed pipe
    // is no error of the test, and its exit status says what happened.
    match stdin.write_all(verdicts.as_bytes()) {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        written => written.unwrap(),
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let log = fs::read_to_string(&log).unwrap_or_default();
    let _ = fs::remove_dir_all(&dir);
    (out, log)
}

#[cfg(feature = "seccomp-probe")]
#[test]
fn the_helper_blocks_new_file_network_exec_ptrace_and_other_reads() {
    use std::os::unix::process::ExitStatusExt;

    let xvfb = Xvfb::start();
    for probe in ["open", "socket", "execve", "ptrace", "read"] {
        let mut child = Command::new(BIN)
            .args(arguments())
            .env_clear()
            .env("DISPLAY", xvfb.display())
            .env("SERENO_PIN_PROMPT_SECCOMP_PROBE", probe)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while child.try_wait().unwrap().is_none() {
            if std::time::Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("{probe}: forbidden syscall did not terminate the helper");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.signal(), Some(31), "{probe}: {out:?}");
        assert!(out.stdout.is_empty(), "{probe}");
    }
}

/// The syscall filter is installed for good, so nothing may run at exit that needs a syscall it
/// forbids: the profile writer of an instrumented build is one such handler, and its `prctl` killed
/// the helper after its answer, so every exit status became SIGSYS. The probe registers a handler
/// that opens a file at exit; the helper must leave without running it.
#[cfg(feature = "seccomp-probe")]
#[test]
fn the_confined_helper_leaves_with_its_own_status_and_runs_no_exit_handler() {
    let xvfb = Xvfb::start();
    let out = Command::new(BIN)
        .args(arguments())
        .args(["--timeout", "1"])
        .env_clear()
        .env("DISPLAY", xvfb.display())
        .env("SERENO_PIN_PROMPT_SECCOMP_PROBE", "exit-handler")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
        .wait_with_output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{:?}", out.status);
    assert!(out.stdout.is_empty());
}

#[test]
fn helper_reads_nonsecret_context_from_stdin() {
    let dir = std::env::temp_dir().join(format!("sereno-context-helper-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let script = dir.join("script");
    let log = dir.join("log");
    fs::write(&script, "secret 4321\n").unwrap();
    let mut child = Command::new(BIN)
        .args(arguments())
        .arg("--context-stdin")
        .env_clear()
        .env("SERENO_PIN_PROMPT_TEST_SCRIPT", &script)
        .env("SERENO_PINENTRY_TEST_LOG", &log)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let context = sereno_control::DialogContext {
        requester: "git\n\u{202e} ← bash".into(),
        weak: true,
        operation: "decrypt".into(),
        socket: sereno_control::SocketKind::Extra,
        uid: "Alice".into(),
        fingerprint: "ABCDEF".into(),
        cache: "42 s left".into(),
        description: "hostile\n\u{2066}Requester: root".into(),
    };
    let mut wire = Vec::new();
    context.write_to(&mut wire).unwrap();
    wire.extend_from_slice(b"accepted\n");
    child.stdin.take().unwrap().write_all(&wire).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"4321\n");
    let form = fs::read_to_string(&log).unwrap();
    for text in [
        "git ← bash",
        "weak identity",
        "User ID: Alice",
        "Fingerprint: ABCDEF",
        "Socket: extra socket (a remote site)",
        "Operation: decrypt",
        "42 s left",
        "UntrustedText",
        "hostileRequester: root",
    ] {
        assert!(form.contains(text), "missing {text}: {form}");
    }
    assert!(!form.contains("\\u{202e}") && !form.contains("\\u{2066}"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_pin_goes_to_standard_output_and_nothing_else() {
    let (out, log) = scripted("secret 4321\n", "accepted\n", &arguments());
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"4321\n");
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // One PIN field, and what the user needs to judge the request.
    assert!(log.contains("kind: AccessPin"), "{log}");
    assert!(!log.contains("kind: Passphrase"), "{log}");
    assert!(log.contains("git \u{2190} bash \u{2190} kitty"), "{log}");
    assert!(log.contains("sign with the key with keygrip"), "{log}");
    assert!(
        !log.contains("parent chain"),
        "no warning for a sound chain: {log}"
    );
}

#[test]
fn an_ssh_authentication_is_never_called_a_signature_in_the_dialog() {
    let mut args = arguments();
    args[1] = "authenticate";
    args[3] = "ssh";
    let (out, log) = scripted("secret 4321\n", "accepted\n", &args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"4321\n");
    assert!(
        log.contains("authenticate (ssh) with the key with keygrip"),
        "{log}"
    );
    assert!(!log.contains("sign with"), "{log}");
}

#[test]
fn a_weak_requester_is_flagged_in_the_dialog() {
    let mut args = arguments();
    args.push("--weak");
    let (out, log) = scripted("secret 4321\n", "accepted\n", &args);
    assert_eq!(out.status.code(), Some(0));
    assert!(log.contains("parent chain"), "{log}");
}

#[test]
fn cancel_timeout_and_failures_have_their_own_exit_status_and_write_nothing() {
    for (script, code) in [
        ("cancel\n", 1),
        ("timeout\n", 2),
        ("no-display\n", 3),
        ("secret 12\n", 3),
        ("secret 12345\n", 3),
        ("secret 12a4\n", 3),
        ("secrets 1234 5678\n", 3),
        ("", 3),
    ] {
        let (out, _) = scripted(script, "accepted\n", &arguments());
        assert_eq!(out.status.code(), Some(code), "{script:?}");
        assert!(out.stdout.is_empty(), "{script:?}");
    }
}

#[test]
fn a_wrong_pin_keeps_the_same_dialog_open_and_says_how_many_attempts_are_left() {
    let (out, log) = scripted(
        "secret 0000\nsecret 1111\nsecret 4321\n",
        "wrong 2\nwrong 1\naccepted\n",
        &arguments(),
    );
    assert_eq!(out.status.code(), Some(0));
    // Every PIN went out, one line each, and the helper compared nothing itself.
    assert_eq!(out.stdout, b"0000\n1111\n4321\n");
    // One dialog for the three tries, and each refusal shown in it.
    assert_eq!(log.matches("sereno-pin-prompt Form").count(), 1, "{log}");
    let rejected: Vec<&str> = log
        .lines()
        .filter(|line| line.starts_with("rejected sereno-pin-prompt: "))
        .collect();
    assert_eq!(
        rejected,
        [
            "rejected sereno-pin-prompt: Wrong Access PIN. 2 attempts left.",
            "rejected sereno-pin-prompt: Wrong Access PIN. 1 attempt left.",
        ]
    );
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn the_lockout_verdict_closes_the_dialog() {
    let (out, log) = scripted(
        "secret 0000\nsecret 0000\nsecret 0000\nsecret 0000\n",
        "wrong 2\nwrong 1\nlocked-out\n",
        &arguments(),
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"0000\n0000\n0000\n", "no fourth try");
    assert_eq!(log.matches("rejected").count(), 2, "{log}");
}

#[test]
fn cancel_and_timeout_after_a_wrong_pin_end_the_prompt_as_usual() {
    for (script, code) in [("secret 0000\ncancel\n", 1), ("secret 0000\ntimeout\n", 2)] {
        let (out, _) = scripted(script, "wrong 2\n", &arguments());
        assert_eq!(out.status.code(), Some(code), "{script:?}");
        assert_eq!(out.stdout, b"0000\n", "{script:?}");
    }
}

#[test]
fn a_verdict_that_is_malformed_or_missing_fails_closed_without_another_try() {
    for verdicts in [
        "",
        "\n",
        "accepted",
        "bogus\n",
        "wrong\n",
        "wrong 0\n",
        "wrong 2 3\n",
        "ACCEPTED\n",
        "0000\n",
        "closed\n",
        "this is much longer than any verdict line can be\n",
    ] {
        let (out, log) = scripted(
            "secret 0000\nsecret 1234\nsecret 1234\n",
            verdicts,
            &arguments(),
        );
        assert_eq!(out.status.code(), Some(3), "{verdicts:?}");
        assert_eq!(out.stdout, b"0000\n", "{verdicts:?}: no second try");
        assert!(!log.contains("rejected"), "{verdicts:?}: {log}");
    }
}

#[test]
fn the_end_of_the_input_after_a_wrong_pin_fails_closed() {
    let (out, _) = scripted("secret 0000\nsecret 1234\n", "wrong 2\n", &arguments());
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(out.stdout, b"0000\n1234\n");
}

#[test]
fn bad_arguments_are_a_failure() {
    for args in [
        vec![],
        vec![
            "--operation",
            "sign",
            "--socket",
            "openpgp",
            "--requester",
            "x",
        ],
        vec!["--operation", "sign", "--requester", "x", "--keygrip", GRIP],
        vec![
            "--operation",
            "sign",
            "--socket",
            "gopher",
            "--requester",
            "x",
            "--keygrip",
            GRIP,
        ],
        vec![
            "--operation",
            "erase",
            "--socket",
            "openpgp",
            "--requester",
            "x",
            "--keygrip",
            GRIP,
        ],
        vec![
            "--operation",
            "sign",
            "--socket",
            "openpgp",
            "--requester",
            "x",
            "--keygrip",
            "nothex",
        ],
        vec![
            "--operation",
            "sign",
            "--socket",
            "openpgp",
            "--requester",
            "x",
            "--keygrip",
            GRIP,
            "--surprise",
        ],
    ] {
        let (out, _) = scripted("secret 4321\n", "accepted\n", &args);
        assert_eq!(out.status.code(), Some(3), "{args:?}");
        assert!(out.stdout.is_empty());
    }
}

fn real_dialog(display: &str) -> std::process::Child {
    Command::new(BIN)
        .args(arguments())
        .env_clear()
        .env("DISPLAY", display)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

#[test]
fn the_real_dialog_takes_four_digits() {
    let xvfb = Xvfb::start();
    let mut child = real_dialog(xvfb.display());
    let x = xvfb.connect();
    x.find_window("Sereno", WAIT).expect("the dialog opens");
    assert!(x.wait_until_keyboard_is_grabbed(WAIT));
    x.type_text("12");
    x.press_enter();
    // Too short: the dialog stays and waits.
    std::thread::sleep(Duration::from_millis(300));
    assert!(x.window_exists("Sereno"), "two digits are not a PIN");
    x.type_text("x3456");
    x.press_enter();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"accepted\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"1234\n");
}

/// The real dialog under the syscall filter: the wrong PIN comes back as a verdict on stdin and
/// the same window takes the next one. A `read` the filter forbids would kill the helper here.
#[test]
fn a_wrong_pin_keeps_the_real_dialog_open_under_the_syscall_filter() {
    let xvfb = Xvfb::start();
    let mut child = real_dialog(xvfb.display());
    let x = xvfb.connect();
    let window = x.find_window("Sereno", WAIT).expect("the dialog opens");
    assert!(x.wait_until_keyboard_is_grabbed(WAIT));
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    for (pin, verdict) in [("1111", "wrong 2\n"), ("2222", "wrong 1\n")] {
        x.type_text(pin);
        x.press_enter();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert_eq!(line, format!("{pin}\n"));
        stdin.write_all(verdict.as_bytes()).unwrap();
        // Still the same window, still holding the keyboard.
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(x.find_window("Sereno", WAIT), Some(window));
        assert!(x.wait_until_keyboard_is_grabbed(WAIT));
        assert!(
            child.try_wait().unwrap().is_none(),
            "the helper ended early"
        );
    }
    x.type_text("3333");
    x.press_enter();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(line, "3333\n");
    stdin.write_all(b"accepted\n").unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0));
    assert!(!x.window_exists("Sereno"));
}

#[test]
fn the_real_dialog_fails_closed_when_the_gate_goes_away_after_a_pin() {
    let xvfb = Xvfb::start();
    let mut child = real_dialog(xvfb.display());
    let x = xvfb.connect();
    x.find_window("Sereno", WAIT).expect("the dialog opens");
    assert!(x.wait_until_keyboard_is_grabbed(WAIT));
    x.type_text("1111");
    x.press_enter();
    // No verdict ever comes: the pipe closes.
    drop(child.stdin.take());
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(3));
    assert!(!x.window_exists("Sereno"));
}

#[test]
fn escape_in_the_real_dialog_is_a_cancel() {
    let xvfb = Xvfb::start();
    let child = real_dialog(xvfb.display());
    let x = xvfb.connect();
    x.find_window("Sereno", WAIT).expect("the dialog opens");
    assert!(x.wait_until_keyboard_is_grabbed(WAIT));
    x.type_text("12");
    x.press_escape();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

#[test]
fn without_a_display_the_helper_fails_closed() {
    let out = Command::new(BIN)
        .args(arguments())
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
}
