//! The pinentry program `gpg-agent` starts.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io;
use std::process::ExitCode;

use sereno_dialog::{DialogConfig, PromptProvider, X11Provider};
use sereno_pinentry::{ControlSocket, Prompter, Stdout};

const USAGE: &str = "usage: sereno-pinentry [--display DISPLAY]\n\
    Started by gpg-agent. The display comes from the environment (DISPLAY), never from the\n\
    command line or from the agent. Behind the Gate, SERENO_GATE_DIALOG_TIMEOUT (whole seconds)\n\
    sets how long a dialog waits for the user; without it the timeout is 60 seconds.";

/// Accepts what `gpg-agent` passes (`--display X`, which is ignored) and nothing else.
fn check_args(args: impl Iterator<Item = OsString>) -> Result<bool, String> {
    let mut args = args;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--display") => {
                args.next().ok_or("--display needs a value")?;
            }
            Some(a) if a.starts_with("--display=") => {}
            Some("-h" | "--help") => return Ok(false),
            _ => return Err(format!("unexpected argument {}", arg.to_string_lossy())),
        }
    }
    Ok(true)
}

/// Serves the agent. Behind the Gate the environment names its control socket, and the dialog then
/// also takes the Access PIN.
fn run(input: impl io::BufRead, provider: impl PromptProvider) -> Result<(), sereno_assuan::Error> {
    let mut prompter = Prompter::new(provider);
    if let Some(socket) = std::env::var_os(sereno_control::ENV_SOCKET) {
        prompter = prompter.with_control(ControlSocket(socket.into()));
    }
    sereno_pinentry::serve_with(input, Stdout, prompter)
}

/// The dialog timeout the Gate configured (`SERENO_GATE_DIALOG_TIMEOUT`), else the default. A value
/// that is not a valid timeout is an error: a pinentry that guessed could wait for ever.
fn dialog_config() -> Result<DialogConfig, String> {
    let mut config = DialogConfig {
        inactivity_timeout: sereno_control::DEFAULT_DIALOG_TIMEOUT,
        ..DialogConfig::default()
    };
    if let Some(value) = std::env::var_os(sereno_control::ENV_DIALOG_TIMEOUT) {
        config.inactivity_timeout = value
            .to_str()
            .and_then(sereno_control::parse_dialog_timeout)
            .ok_or_else(|| {
                format!(
                    "{} must be a number of seconds, at least 1",
                    sereno_control::ENV_DIALOG_TIMEOUT
                )
            })?;
    }
    Ok(config)
}

fn main() -> ExitCode {
    // Before any secret exists: no core dumps, not readable through /proc/<pid>/mem.
    if let Err(e) = sereno_secmem::harden_process() {
        eprintln!("sereno-pinentry: cannot harden the process: {e}");
        return ExitCode::FAILURE;
    }
    match check_args(std::env::args_os().skip(1)) {
        Ok(true) => {}
        Ok(false) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("sereno-pinentry: {e}\n{USAGE}");
            return ExitCode::FAILURE;
        }
    }
    let dialog = match dialog_config() {
        Ok(config) => config,
        Err(e) => {
            eprintln!("sereno-pinentry: {e}");
            return ExitCode::FAILURE;
        }
    };
    let stdin = io::stdin();
    let result = {
        #[cfg(feature = "scripted-provider")]
        if let Some(provider) = sereno_pinentry::scripted::from_env("SERENO_PINENTRY_TEST_SCRIPT") {
            run(stdin.lock(), provider)
        } else {
            run(stdin.lock(), X11Provider::new(dialog))
        }
        #[cfg(not(feature = "scripted-provider"))]
        run(stdin.lock(), X11Provider::new(dialog))
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        // The agent closes the pipe once it has what it wanted; that is how a session ends.
        Err(sereno_assuan::Error::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe => {
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("sereno-pinentry: {e}");
            ExitCode::FAILURE
        }
    }
}
