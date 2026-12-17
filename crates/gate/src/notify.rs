//! Desktop notifications: how the Gate tells the user that something happened that they did not
//! ask for, such as a Lockout.
//!
//! The Gate never talks to a notification daemon itself. [`NotifySend`] runs the `notify-send`
//! program: directly, with an argument list and no shell, so nothing in the text is ever parsed as
//! a command. A notification carries no secret: the code that builds one passes it only facts the
//! user could read off the screen anyway.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long a `notify-send` that hangs lives before it is killed.
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(10);
/// Variables the notification program needs to find the user's session bus and display.
const PASSED_ENV: &[&str] = &[
    "PATH",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "DISPLAY",
    "XAUTHORITY",
    "LANG",
    "LC_ALL",
    "LC_MESSAGES",
];

/// A message for the user's desktop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    /// The headline.
    pub summary: String,
    /// The text below it. Plain text; see [`escape_markup`].
    pub body: String,
}

/// Shows a [`Notification`] on the user's desktop.
///
/// Sending is best effort and must not block the Gate: an implementation that has to wait does it
/// in the background. A notification that cannot be shown is lost; the decision it reports has
/// already taken effect.
pub trait Notifier: Send + Sync {
    /// Sends `notification`.
    fn notify(&self, notification: &Notification);
}

/// A notifier that shows nothing. What an [`AccessControl`](crate::AccessControl) starts with.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoNotifier;

impl Notifier for NoNotifier {
    fn notify(&self, _notification: &Notification) {}
}

/// Runs `notify-send`: `notify-send --app-name=sereno-gate --urgency=critical -- SUMMARY BODY`.
#[derive(Debug, Clone)]
pub struct NotifySend {
    program: PathBuf,
}

impl Default for NotifySend {
    fn default() -> Self {
        Self::new("notify-send")
    }
}

impl NotifySend {
    /// A notifier that runs `program`, found through `PATH` if it has no directory part.
    #[must_use]
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }

    fn command(&self, notification: &Notification) -> Command {
        let mut command = Command::new(&self.program);
        command
            .env_clear()
            .args([
                "--app-name=sereno-gate",
                "--urgency=critical",
                "--icon=dialog-warning",
                "--",
            ])
            .arg(&notification.summary)
            .arg(&notification.body)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for name in PASSED_ENV {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        command
    }
}

impl Notifier for NotifySend {
    fn notify(&self, notification: &Notification) {
        let mut command = self.command(notification);
        // Spawn and reap in the same thread so failure to create the thread cannot leak a child.
        let _ = std::thread::Builder::new()
            .name("notify-send".into())
            .spawn(move || {
                let Ok(mut child) = command.spawn() else {
                    return;
                };
                let deadline = Instant::now() + NOTIFY_TIMEOUT;
                loop {
                    match child.try_wait() {
                        Ok(None) if Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        Ok(None) => {
                            let _ = child.kill();
                            let _ = child.wait();
                            return;
                        }
                        Ok(Some(_)) | Err(_) => return,
                    }
                }
            });
    }
}

/// Makes `text` safe in a notification body, which servers may render as markup: control
/// characters are dropped and `&`, `<` and `>` are escaped. Process names are the input that
/// matters here: any process can choose its own.
#[must_use]
pub fn escape_markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}
