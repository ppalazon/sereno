//! `notify-send` is run directly with an argument list: nothing in the text reaches a shell, and
//! nothing but the text and a fixed set of options reaches the program.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

// Shared with the Gate's other tests: how a program is written so that it can be run at once.
#[path = "common/executable.rs"]
mod executable;

use executable::write_executable;
use sereno_gate::{Notification, Notifier, NotifySend, escape_markup};

/// A stand-in for `notify-send` that writes one argument per line, then the environment.
fn fake_notify_send(dir: &Path) -> std::path::PathBuf {
    let program = dir.join("notify-send");
    write_executable(
        &program,
        &format!(
            "#!/bin/sh\n{{ for a in \"$@\"; do printf 'ARG:%s\\n' \"$a\"; done; env; }} > '{}.tmp'\nmv '{0}.tmp' '{0}'\n",
            dir.join("argv").display()
        ),
        0o700,
    );
    program
}

fn wait_for_file(path: &Path) -> String {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(text) = fs::read_to_string(path) {
            return text;
        }
        assert!(Instant::now() < deadline, "the program never ran");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_text_is_one_argument_each_and_no_shell_sees_it() {
    let dir = std::env::temp_dir().join(format!("sereno-notify-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("injected");
    let summary = format!("Lockout; touch {}", marker.display());
    let body = format!(
        "$(touch {0}) `touch {0}` && touch {0} -- --urgency=low",
        marker.display()
    );

    NotifySend::new(fake_notify_send(&dir)).notify(&Notification {
        summary: summary.clone(),
        body: body.clone(),
    });

    let seen = wait_for_file(&dir.join("argv"));
    let args: Vec<&str> = seen
        .lines()
        .filter_map(|line| line.strip_prefix("ARG:"))
        .collect();
    // Options, then `--` so the text can never be taken for an option, then the two texts whole.
    assert_eq!(args.len(), 6, "{args:?}");
    assert_eq!(args[3], "--");
    assert_eq!(args[4], summary);
    assert_eq!(args[5], body);
    assert!(!marker.exists(), "something interpreted the text");
    // Only what the program needs to reach the desktop is passed on.
    let leaked: Vec<&str> = seen
        .lines()
        .filter(|line| line.starts_with("SERENO_") || line.starts_with("GNUPGHOME"))
        .collect();
    assert!(leaked.is_empty(), "{leaked:?}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_missing_program_does_not_stop_the_caller() {
    NotifySend::new("/nonexistent/notify-send").notify(&Notification {
        summary: "x".into(),
        body: "y".into(),
    });
}

#[test]
fn markup_and_control_characters_in_a_process_name_are_neutralised() {
    assert_eq!(
        escape_markup("<b>git</b> & \u{1b}[31mred\n"),
        "&lt;b&gt;git&lt;/b&gt; &amp; [31mred"
    );
}
