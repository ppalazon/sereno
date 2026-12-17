//! Pinentry for gpg-agent: passphrase and Access PIN dialog over Assuan.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    // Fail closed until this component is implemented.
    eprintln!("sp-pinentry: not implemented");
    ExitCode::FAILURE
}
