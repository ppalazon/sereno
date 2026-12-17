//! Gate: authorizes use of cached keys in front of the real gpg-agent.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    // Fail closed until this component is implemented.
    eprintln!("sp-gate: not implemented");
    ExitCode::FAILURE
}
