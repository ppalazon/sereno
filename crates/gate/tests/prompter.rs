//! The PIN prompt helper as the Gate runs it: a separate process, a clean environment, a pipe.
//! The helper here is a shell script that stands in for `sereno-pin-prompt`.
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

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::{TempDir, process_alive, wait_for};
use sereno_gate::{
    DisplayEnv, GatedOperation, HelperPrompter, Keygrip, PinPromptError, PinPrompter, PinRequest,
    PinVerdict, ProcFs, SocketKind,
};

const GRIP: &str = "D1B10964EEF440C171B08245F67E9240C4DDD145";

fn helper(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join("helper.sh");
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

/// Runs the helper and plays the Gate: `verdicts` answer the PINs in order. Returns how the
/// prompt ended and the PINs the helper sent.
fn ask_with(
    prompter: &HelperPrompter,
    verdicts: &[PinVerdict],
) -> (Result<(), PinPromptError>, Vec<Vec<u8>>) {
    let requester = ProcFs::default().resolve(std::process::id());
    let keygrip = Keygrip::parse(GRIP.as_bytes()).unwrap();
    let mut pins = Vec::new();
    let mut verdicts = verdicts.iter().copied();
    let result = prompter.ask(
        &PinRequest {
            context: None,
            requester: &requester,
            operation: GatedOperation::Decrypt,
            socket: SocketKind::Browser,
            keygrip: &keygrip,
        },
        &mut |pin| {
            pins.push(pin.as_bytes().to_vec());
            verdicts.next().expect("a verdict for every PIN")
        },
    );
    (result, pins)
}

/// The PIN the helper sent when the Gate accepts the first one.
fn ask(prompter: &HelperPrompter) -> Result<Vec<u8>, PinPromptError> {
    let (result, mut pins) = ask_with(prompter, &[PinVerdict::Accepted]);
    result.map(|()| pins.remove(0))
}

fn display() -> DisplayEnv {
    DisplayEnv::x11(":77", Some("/tmp/xauth".into()))
}

#[test]
fn the_pin_comes_back_from_the_pipe() {
    let dir = TempDir::new("prompter");
    let verdict_file = dir.path().join("verdict");
    let program = helper(
        dir.path(),
        &format!(
            "printf '1234\\n'\nread verdict\necho \"$verdict\" > '{}'",
            verdict_file.display()
        ),
    );
    assert_eq!(
        ask(&HelperPrompter::new(program, display())).unwrap(),
        b"1234"
    );
    // The verdict went back to the helper on its stdin, as a line.
    assert_eq!(fs::read_to_string(&verdict_file).unwrap(), "accepted\n");
}

#[test]
fn the_helper_gets_a_clean_environment_and_only_what_to_show() {
    let dir = TempDir::new("prompter");
    let env_file = dir.path().join("env");
    let args_file = dir.path().join("args");
    let program = helper(
        dir.path(),
        &format!(
            "/usr/bin/env > '{}'\nprintf '%s\\n' \"$@\" > '{}'\nprintf '1234\\n'\nread verdict",
            env_file.display(),
            args_file.display()
        ),
    );
    // Whatever the Gate's own environment holds, the helper sees none of it.
    let prompter =
        HelperPrompter::new(program, display()).with_dialog_timeout(Duration::from_secs(7));
    ask(&prompter).unwrap();

    let mut env: Vec<String> = fs::read_to_string(&env_file)
        .unwrap()
        .lines()
        // What the shell adds itself.
        .filter(|line| {
            !["PWD=", "SHLVL=", "_=", "OLDPWD="]
                .iter()
                .any(|p| line.starts_with(p))
        })
        .map(str::to_owned)
        .collect();
    env.sort();
    assert_eq!(env, ["DISPLAY=:77", "XAUTHORITY=/tmp/xauth"]);
    let args = fs::read_to_string(&args_file).unwrap();
    let args: Vec<&str> = args.lines().collect();
    assert_eq!(&args[..2], ["--operation", "decrypt"]);
    assert_eq!(&args[2..4], ["--socket", "browser"]);
    assert_eq!(args[4], "--requester");
    assert!(!args.contains(&"--weak"));
    assert!(args.windows(2).any(|pair| pair == ["--keygrip", GRIP]));
    assert!(args.windows(2).any(|pair| pair == ["--timeout", "7"]));
}

#[test]
fn exit_statuses_map_to_cancel_timeout_and_failure() {
    let dir = TempDir::new("prompter");
    for (body, expected) in [
        ("exit 1", "cancel"),
        ("exit 2", "timeout"),
        ("exit 3", "failed"),
        // A PIN was sent and judged, then the user cancelled.
        ("printf '1234\\n'; read v; exit 1", "cancel"),
        ("printf '1234\\n'; read v; exit 2", "timeout"),
        ("kill -9 $$", "failed"),
        // Exit 0 says the Gate ended the prompt, which it did not.
        ("exit 0", "failed"),
    ] {
        let program = helper(dir.path(), body);
        let (result, _) = ask_with(
            &HelperPrompter::new(program, display()),
            &[PinVerdict::Wrong { attempts_left: 2 }],
        );
        let got = match result {
            Err(PinPromptError::Cancelled) => "cancel",
            Err(PinPromptError::TimedOut) => "timeout",
            Err(PinPromptError::Failed(_)) => "failed",
            Ok(()) => "ok",
        };
        assert_eq!(got, expected, "{body}");
    }
    let missing = HelperPrompter::new(dir.path().join("nothing"), display());
    assert!(matches!(ask(&missing), Err(PinPromptError::Failed(_))));
}

#[test]
fn a_wrong_pin_keeps_the_same_helper_running_for_the_next_one() {
    let dir = TempDir::new("prompter");
    let starts = dir.path().join("starts");
    let seen = dir.path().join("seen");
    let program = helper(
        dir.path(),
        &format!(
            "echo started >> '{starts}'\n\
             for pin in 0000 1111 2222; do\n\
             printf '%s\\n' $pin\n\
             read verdict\n\
             echo \"$verdict\" >> '{seen}'\n\
             case \"$verdict\" in wrong*) ;; *) exit 0;; esac\n\
             done",
            starts = starts.display(),
            seen = seen.display()
        ),
    );
    let (result, pins) = ask_with(
        &HelperPrompter::new(program, display()),
        &[
            PinVerdict::Wrong { attempts_left: 2 },
            PinVerdict::Wrong { attempts_left: 1 },
            PinVerdict::LockedOut,
        ],
    );
    result.unwrap();
    assert_eq!(pins, [b"0000".to_vec(), b"1111".to_vec(), b"2222".to_vec()]);
    assert_eq!(
        fs::read_to_string(&seen).unwrap(),
        "wrong 2\nwrong 1\nlocked-out\n"
    );
    assert_eq!(
        fs::read_to_string(&starts).unwrap(),
        "started\n",
        "one helper"
    );
}

#[test]
fn a_pin_sent_after_the_last_verdict_is_ignored() {
    // After the last verdict a second PIN is ignored: the Gate has its answer.
    let dir = TempDir::new("prompter");
    let program = helper(
        dir.path(),
        "printf '1234\\n'\nread verdict\nprintf '5678\\n'\nexit 0",
    );
    let (result, pins) = ask_with(
        &HelperPrompter::new(program, display()),
        &[PinVerdict::Accepted],
    );
    result.unwrap();
    assert_eq!(pins, [b"1234".to_vec()]);
}

#[test]
fn what_is_not_a_pin_line_fails_the_prompt_before_any_verdict() {
    let dir = TempDir::new("prompter");
    for body in [
        // More than a PIN, and then some.
        "printf '%s' 0123456789012345678901234567890123456789",
        "printf '0123456789012345678901234567890123456789\\n'",
        // A line that is no PIN.
        "printf '12\\n'",
        "printf '12345\\n'",
        "printf '\\n'",
        // A PIN without its newline, then the end.
        "printf 1234",
        // Two PINs at once: the second one is a try the Gate never judged.
        "printf '1234\\n5678\\n'",
    ] {
        let program = helper(dir.path(), body);
        let (result, pins) = ask_with(&HelperPrompter::new(program, display()), &[]);
        assert!(matches!(result, Err(PinPromptError::Failed(_))), "{body}");
        assert!(pins.is_empty(), "{body}: nothing is judged");
    }
}

#[test]
fn a_helper_that_never_answers_is_killed_at_the_deadline() {
    let dir = TempDir::new("prompter");
    let pid_file = dir.path().join("pid");
    let program = helper(
        dir.path(),
        &format!("echo $$ > '{}'\nexec sleep 60", pid_file.display()),
    );
    let prompter = HelperPrompter::new(program, display()).with_timeout(Duration::from_millis(300));
    let started = Instant::now();
    assert!(matches!(ask(&prompter), Err(PinPromptError::TimedOut)));
    assert!(started.elapsed() < Duration::from_secs(10));
    let pid: u32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        wait_for(Duration::from_secs(5), || !process_alive(pid)),
        "the helper must be gone"
    );
}

#[test]
fn the_wait_starts_again_after_each_wrong_pin() {
    let dir = TempDir::new("prompter");
    // Each PIN comes within the wait, the whole takes longer than one wait.
    let program = helper(
        dir.path(),
        "for pin in 0000 1111 2222; do\nsleep 0.25\nprintf '%s\\n' $pin\nread verdict\ndone",
    );
    let prompter = HelperPrompter::new(program, display()).with_timeout(Duration::from_millis(500));
    let started = Instant::now();
    let (result, pins) = ask_with(
        &prompter,
        &[
            PinVerdict::Wrong { attempts_left: 2 },
            PinVerdict::Wrong { attempts_left: 1 },
            PinVerdict::LockedOut,
        ],
    );
    result.unwrap();
    assert_eq!(pins.len(), 3);
    assert!(started.elapsed() >= Duration::from_millis(750));
}

#[test]
fn a_helper_that_goes_silent_after_a_wrong_pin_is_killed_at_the_deadline() {
    let dir = TempDir::new("prompter");
    let pid_file = dir.path().join("pid");
    let program = helper(
        dir.path(),
        &format!(
            "printf '0000\\n'\nread verdict\necho $$ > '{}'\nexec sleep 60",
            pid_file.display()
        ),
    );
    let prompter = HelperPrompter::new(program, display()).with_timeout(Duration::from_millis(300));
    let started = Instant::now();
    let (result, pins) = ask_with(&prompter, &[PinVerdict::Wrong { attempts_left: 2 }]);
    assert!(
        matches!(result, Err(PinPromptError::TimedOut)),
        "{result:?}"
    );
    assert_eq!(pins.len(), 1);
    assert!(started.elapsed() < Duration::from_secs(10));
    let pid: u32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        wait_for(Duration::from_secs(5), || !process_alive(pid)),
        "the helper must be gone"
    );
}

#[test]
fn a_helper_that_lingers_after_the_last_verdict_is_killed_and_the_verdict_stands() {
    let dir = TempDir::new("prompter");
    let pid_file = dir.path().join("pid");
    let program = helper(
        dir.path(),
        &format!(
            "printf '1234\\n'\nread verdict\necho $$ > '{}'\nexec sleep 60",
            pid_file.display()
        ),
    );
    let (result, pins) = ask_with(
        &HelperPrompter::new(program, display()),
        &[PinVerdict::Accepted],
    );
    result.unwrap();
    assert_eq!(pins, [b"1234".to_vec()]);
    let pid: u32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        wait_for(Duration::from_secs(5), || !process_alive(pid)),
        "the helper must be gone"
    );
}
