//! The Gate program.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use sereno_gate::{
    AccessConfig, AccessControl, CommandPolicy, Gate, GateConfig, HelperPrompter, JOURNAL_SOCKET,
    Journal, NamespaceLauncher, NotifySend, SystemClock, parse_span,
};

const USAGE: &str = "usage: sereno-gate [OPTIONS]\n\
\n\
The GnuPG home comes from GNUPGHOME. The agent socket is the standard one for that home.\n\
The agent asks for passphrases through sereno-pinentry, and a program that wants a Cached Key\n\
is asked for the Access PIN through sereno-pin-prompt. Both are found next to sereno-gate unless the\n\
options below name others.\n\
\n\
Programs:\n\
  --pinentry-program PATH     the pinentry the agent starts (default: sereno-pinentry)\n\
  --pin-prompt-program PATH   the Access PIN prompt (default: sereno-pin-prompt)\n\
\n\
Sockets. The OpenPGP socket (gpgconf agent-socket) is always offered. The others are off by default,\n\
and each is created at the path gpgconf reports for the GnuPG home. The Gate refuses to start when\n\
another process listens on an enabled path, and removes a stale socket file.\n\
  --enable-extra-socket       offer the extra socket (agent-extra-socket) for a remote gpg, with the\n\
                              restrictions of the agent's restricted mode\n\
  --enable-browser-socket     offer the browser socket (agent-browser-socket) for a tool that opens it\n\
                              directly, with the same restrictions as the extra socket\n\
  --enable-ssh-socket         offer the ssh socket (agent-ssh-socket), the path SSH_AUTH_SOCK points\n\
                              at. It lists keys and signs, through the Access PIN, only with keys the\n\
                              agent lists as ssh keys; every other ssh-agent request is refused.\n\
                              The agent's own ssh socket exists only inside its namespace\n\
\n\
Audit: every decision (key use allowed or denied, blocked command, Lockout, paste into the\n\
passphrase dialog) is written to the systemd journal of the user, without secrets.\n\
  --journal-socket PATH       the journal's native protocol socket (default: /run/systemd/journal/socket)\n\
\n\
Timings. A DURATION is whole seconds, or a number with the unit s, m, h or d (90, 5m, 8h).\n\
It must be positive and at most 2147483647 seconds. Each option also takes --option=DURATION.\n\
  --cache-ttl DURATION            how long the agent keeps a Cached Key: its\n\
                                  default-cache-ttl and max-cache-ttl (also the -ssh\n\
                                  ones), and the life of the Access PIN (default: 8h)\n\
  --session-idle-timeout DURATION an Access Session ends after this long without use\n\
                                  (default: 5m)\n\
  --session-hard-cap DURATION     an Access Session ends this long after it began, however\n\
                                  busy it was; not shorter than the idle timeout (default: 30m)\n\
  --dialog-timeout DURATION       a dialog nobody answers for this long counts as cancelled;\n\
                                  applies to the agent's pinentry and to the PIN prompt\n\
                                  (default: 60s)\n\
\n\
  --verification-phrase=COMMAND runs argv directly. ASCII whitespace separates arguments.\n\
    Single/double quotes group arguments. Backslash escapes outside single quotes.\n\
    No shell, expansion or redirection is used. Use a command that generates the phrase,\n\
    never literal phrase arguments. Only stdout is read (8 KiB maximum, 2 second timeout).\n\
    ANSI/control/non-ASCII bytes are removed. Whitespace is collapsed. Output is capped at\n\
    200 printable ASCII characters. Empty output, overflow, failure or timeout refuses startup.\n\
  --verification-phrase-fd N instead reads an inherited fd >= 3, then closes it.\n\
    Both options are mutually exclusive. Phrase bytes use locked memory and private dialog pipes.\n\
    X11 screen capture can copy a displayed phrase.\n\
  -h, --help                      print this text";

/// A program that must sit next to `sereno-gate` unless a path was given. `GnuPG`'s own pinentry
/// (`/usr/bin/pinentry`, or whatever the home configures) would show an ordinary dialog outside the
/// Gate's control, so the Gate refuses to start without one it can name.
fn sibling(name: &str, option: &str) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find my own path: {e}"))?;
    let path = exe.with_file_name(name);
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!(
            "no {name} next to {}; build it or pass {option}",
            exe.display()
        ))
    }
}

/// The settings that are the program's own, next to the library's [`GateConfig`].
struct Options {
    config: GateConfig,
    pin_prompt_program: Option<PathBuf>,
    journal_socket: PathBuf,
    phrase_command: Option<String>,
    phrase_fd: Option<i32>,
}

/// Splits `--name=value` into the name and the value it carries.
fn split_option(arg: &str) -> (&str, Option<&str>) {
    match arg.split_once('=') {
        Some((name, value)) if name.starts_with("--") => (name, Some(value)),
        _ => (arg, None),
    }
}

/// `Ok(None)` means help was printed.
fn parse_args(args: impl Iterator<Item = OsString>) -> Result<Option<Options>, String> {
    let mut config = GateConfig::default();
    let mut pin_prompt_program = None;
    let mut journal_socket = PathBuf::from(JOURNAL_SOCKET);
    let mut phrase_command = None;
    let mut phrase_fd = None;
    let mut args = args;
    while let Some(arg) = args.next() {
        let text = arg.to_str().unwrap_or_default();
        let (name, inline) = split_option(text);
        if matches!(name, "-h" | "--help") && inline.is_none() {
            return Ok(None);
        }
        if name == "--enable-extra-socket" && inline.is_none() {
            config.extra_socket = true;
            continue;
        }
        if name == "--enable-browser-socket" && inline.is_none() {
            config.browser_socket = true;
            continue;
        }
        if name == "--enable-ssh-socket" && inline.is_none() {
            config.ssh_socket = true;
            continue;
        }
        if !matches!(
            name,
            "--pinentry-program"
                | "--pin-prompt-program"
                | "--journal-socket"
                | "--cache-ttl"
                | "--session-idle-timeout"
                | "--session-hard-cap"
                | "--dialog-timeout"
                | "--verification-phrase"
                | "--verification-phrase-fd"
        ) {
            return Err(format!("unexpected argument {}", arg.to_string_lossy()));
        }
        let value = match inline {
            Some(value) => OsString::from(value),
            None => args.next().ok_or(format!("{name} needs a value"))?,
        };
        let span = |value: &OsString| {
            value
                .to_str()
                .ok_or_else(|| format!("{name}: not a duration"))
                .and_then(|text| parse_span(text).map_err(|e| format!("{name}: {e}")))
        };
        match name {
            "--pinentry-program" => config.pinentry_program = Some(PathBuf::from(value)),
            "--pin-prompt-program" => pin_prompt_program = Some(PathBuf::from(value)),
            "--journal-socket" => journal_socket = PathBuf::from(value),
            "--cache-ttl" => config.cache_ttl = span(&value)?,
            "--session-idle-timeout" => config.session_timings.idle = span(&value)?,
            "--session-hard-cap" => config.session_timings.hard = span(&value)?,
            "--dialog-timeout" => config.dialog_timeout = span(&value)?,
            "--verification-phrase" => {
                if inline.is_none() || phrase_command.is_some() {
                    return Err(
                        "Verification Phrase command requires one --verification-phrase=COMMAND"
                            .to_owned(),
                    );
                }
                phrase_command = Some(
                    value
                        .into_string()
                        .map_err(|_| "Verification Phrase command is not UTF-8")?,
                );
            }
            "--verification-phrase-fd" => {
                if phrase_fd.is_some() {
                    return Err("duplicate Verification Phrase option".to_owned());
                }
                phrase_fd = Some(
                    value
                        .to_str()
                        .and_then(|s| s.parse::<i32>().ok())
                        .filter(|fd| *fd >= 3)
                        .ok_or("Verification Phrase fd must be at least 3")?,
                );
            }
            _ => {}
        }
    }
    config.validate().map_err(|e| e.to_string())?;
    if phrase_command.is_some() && phrase_fd.is_some() {
        return Err("Verification Phrase command and fd are mutually exclusive".to_owned());
    }
    Ok(Some(Options {
        config,
        pin_prompt_program,
        journal_socket,
        phrase_command,
        phrase_fd,
    }))
}

fn main() -> ExitCode {
    // Before any secret exists, and before the agent inherits anything.
    if let Err(e) = sereno_secmem::harden_process() {
        eprintln!("sereno-gate: cannot harden the process: {e}");
        return ExitCode::FAILURE;
    }
    let Options {
        mut config,
        pin_prompt_program,
        journal_socket,
        phrase_command,
        phrase_fd,
    } = match parse_args(std::env::args_os().skip(1)) {
        Ok(Some(options)) => options,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("sereno-gate: {e}\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    let timeout = std::time::Duration::from_secs(2);
    let phrase = match (phrase_command, phrase_fd) {
        (Some(command), None) => {
            sereno_gate::verification_phrase::from_command(&command, timeout).map(Some)
        }
        (None, Some(fd)) => sereno_gate::verification_phrase::from_fd(fd, timeout).map(Some),
        _ => Ok(None),
    };
    let Ok(phrase) = phrase else {
        eprintln!("sereno-gate: Verification Phrase unavailable; refusing startup");
        return ExitCode::FAILURE;
    };
    let phrase = phrase.map(Arc::new);
    if config.pinentry_program.is_none() {
        match sibling("sereno-pinentry", "--pinentry-program") {
            Ok(path) => config.pinentry_program = Some(path),
            Err(e) => {
                eprintln!("sereno-gate: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    let pin_prompt_program = match pin_prompt_program
        .map_or_else(|| sibling("sereno-pin-prompt", "--pin-prompt-program"), Ok)
    {
        Ok(path) => path,
        Err(e) => {
            eprintln!("sereno-gate: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = sereno_gate::install_termination_handlers() {
        eprintln!("sereno-gate: cannot install signal handlers: {e}");
        return ExitCode::FAILURE;
    }

    let audit = match Journal::at(journal_socket) {
        Ok(journal) => Arc::new(journal),
        Err(e) => {
            eprintln!("sereno-gate: cannot open the audit journal: {e}");
            return ExitCode::FAILURE;
        }
    };
    let access = AccessControl::new(
        AccessConfig {
            timings: config.session_timings,
            ..AccessConfig::new(config.cache_ttl)
        },
        Arc::new(
            HelperPrompter::new(pin_prompt_program, config.display.clone())
                .with_dialog_timeout(config.dialog_timeout)
                .with_verification_phrase(phrase.clone()),
        ),
        Arc::new(SystemClock),
    )
    .with_verification_phrase(phrase)
    .with_notifier(Arc::new(NotifySend::default()))
    .with_audit(audit.clone());
    let policy = Arc::new(
        CommandPolicy::new(config.display.clone())
            .with_gate_decision(Arc::new(access))
            .with_audit(audit),
    );
    let gate = match Gate::start(&config, &NamespaceLauncher, policy) {
        Ok(gate) => gate,
        Err(e) => {
            eprintln!("sereno-gate: {e}");
            return ExitCode::FAILURE;
        }
    };
    match gate.serve(&AtomicBool::new(false)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sereno-gate: {e}");
            ExitCode::FAILURE
        }
    }
}
