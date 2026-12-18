//! Locked, zero-on-drop secret buffers and process hardening.
//!
//! This crate and the syscall wrappers are the only places in the workspace allowed to use
//! `unsafe`. Each module that needs it opts in with a module-level
//! `#![allow(unsafe_code)]`, and every `unsafe` block carries a `SAFETY` comment.
//!
//! - [`SecretBuf`]: fixed-capacity buffer in its own locked, non-dumpable mapping, wiped on drop.
//! - [`harden_process`]: disables core dumps and marks the process non-dumpable.
//! - [`wipe`]: volatile zeroing of arbitrary bytes the caller owns.

mod error;
mod harden;
mod pin_filter;
mod secret_buf;
mod wipe;

pub use error::{Error, ErrorKind};
pub use harden::harden_process;
pub use pin_filter::{confine_pin_prompt, exit_without_handlers};
pub use secret_buf::{CapacityError, SecretBuf};
pub use wipe::wipe;
