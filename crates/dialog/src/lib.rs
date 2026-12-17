//! X11 dialog: grabs, rendering, input, paste policy.
//!
//! A program describes a question as a [`Form`] and hands it to a [`PromptProvider`]. The real
//! provider is [`X11Provider`]: one window per question, with the keyboard and pointer grabbed
//! for as long as it is open, masked input in locked memory and a timeout that counts as a
//! cancel. A test implements [`PromptProvider`] to script the user.
//!
//! Limits of the grab (documented, not hidden): other X11 clients can still see keystrokes through
//! `XRecord`, `XInput2` raw events and `XQueryKeymap`. The grab only stops normal event delivery.

#![forbid(unsafe_code)]

mod display;
mod form;
mod input;
mod keymap;
mod paste;
mod placement;
mod render;
#[cfg(feature = "test-support")]
pub mod testing;
mod x11;

pub use display::display_from_env;
pub use form::{
    Answer, DEFAULT_MAX_CHARS, Field, FieldKind, Form, InfoKind, InfoLine, Mode, PromptError,
    PromptProvider, Review,
};
pub use x11::{DialogConfig, X11Provider};
