//! The PIN prompt helper program. The Gate starts it; see `sereno_pinentry::pin_prompt`.
//!
//! Process hardening precedes setup. The provider then confines the process after X11 and font
//! setup, before processing input; only existing descriptors remain available: the Gate's pipes and
//! the X11 socket.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use sereno_dialog::{DialogConfig, X11Provider};
use sereno_pinentry::Stdout;
use sereno_pinentry::pin_prompt::{Exit, parse_arguments, run_with_context};

fn main() -> ExitCode {
    // Before any secret exists: no core dumps, not readable through /proc/<pid>/mem.
    if sereno_secmem::harden_process().is_err() {
        return ExitCode::from(Exit::Failed as u8);
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    let context_stdin = args.iter().any(|arg| arg == "--context-stdin");
    let context = if context_stdin {
        match sereno_control::DialogContext::read_from(&mut std::io::stdin().lock()) {
            Ok(context) => Some(context),
            Err(_) => return ExitCode::from(Exit::Failed as u8),
        }
    } else {
        None
    };
    let mut arguments =
        match parse_arguments(args.into_iter().filter(|arg| arg != "--context-stdin")) {
            Ok(arguments) => arguments,
            Err(e) => {
                eprintln!("sereno-pin-prompt: {e}");
                return ExitCode::from(Exit::Failed as u8);
            }
        };
    if arguments.verification_phrase_stdin {
        arguments.verification_phrase = match sereno_control::read_phrase(&mut std::io::stdin()) {
            Ok(Some(phrase)) => Some(std::sync::Arc::new(phrase)),
            _ => return ExitCode::from(Exit::Failed as u8),
        };
    }
    let mut x11 = X11Provider::confined(DialogConfig {
        inactivity_timeout: arguments
            .timeout
            .unwrap_or(DialogConfig::default().inactivity_timeout),
        ..DialogConfig::default()
    });
    // The Gate's verdicts follow the context and the phrase on the same pipe.
    let mut verdicts = std::io::stdin().lock();
    let exit = {
        #[cfg(feature = "scripted-provider")]
        if let Some(mut provider) =
            sereno_pinentry::scripted::from_env("SERENO_PIN_PROMPT_TEST_SCRIPT")
        {
            run_with_context(
                &arguments,
                context.as_ref(),
                &mut provider,
                &mut Stdout,
                &mut verdicts,
            )
        } else {
            run_with_context(
                &arguments,
                context.as_ref(),
                &mut x11,
                &mut Stdout,
                &mut verdicts,
            )
        }
        #[cfg(not(feature = "scripted-provider"))]
        run_with_context(
            &arguments,
            context.as_ref(),
            &mut x11,
            &mut Stdout,
            &mut verdicts,
        )
    };
    ExitCode::from(exit as u8)
}
