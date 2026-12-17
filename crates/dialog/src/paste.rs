//! Paste from the clipboard, under a strict policy.
//!
//! Only an explicit Ctrl+V or Shift+Insert starts a paste (see the key map), and only into a
//! field that [`pasteable`] allows. The text comes from the `CLIPBOARD` selection only, as
//! `UTF8_STRING` or `STRING` only, in one transfer of at most [`MAX_BYTES`] bytes. Incremental
//! (`INCR`) transfers are refused. The owner gets [`OWNER_WAIT`] to answer. The transfer property
//! on our window is deleted as soon as it is read, and on every error path. The text goes
//! straight from the reply buffer into locked memory; the reply buffer is wiped. Control
//! characters (line feeds and NUL included) refuse the whole paste: nothing is truncated or
//! cleaned up.
//!
//! The dialog never shows pasted text, only [`pasted_notice`] and the short refusal notices.

use std::borrow::Cow;
use std::time::{Duration, Instant};

use sereno_secmem::{SecretBuf, wipe};
use x11rb::NONE;
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{
    Atom, AtomEnum, ConnectionExt, Property, PropertyNotifyEvent, SelectionNotifyEvent, Window,
};
use x11rb::rust_connection::RustConnection;

use crate::form::{FieldKind, PromptError};

/// The most bytes a paste may carry. More is refused, not cut.
pub(crate) const MAX_BYTES: usize = 256;

/// How long the owner of the clipboard has to answer.
pub(crate) const OWNER_WAIT: Duration = Duration::from_secs(1);

/// Why a paste did not happen. The notice never contains clipboard content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The focused field takes no pasted text.
    WrongField,
    /// Nobody owns the clipboard, or the owner has no text for us.
    NoText,
    /// The text is empty.
    Empty,
    /// The owner did not answer in time.
    TimedOut,
    /// The owner wants an incremental transfer.
    Incremental,
    /// The data is not UTF-8 or Latin-1 text in a single 8-bit property.
    NotText,
    /// More than [`MAX_BYTES`] bytes.
    TooLarge,
    /// A control character is in the text.
    Control,
    /// The text does not fit into what is left of the field.
    FieldFull,
    /// No locked memory for the text.
    NoMemory,
}

impl Refusal {
    /// A short text for the dialog.
    pub(crate) fn notice(self) -> Cow<'static, str> {
        match self {
            Self::WrongField => Cow::Borrowed("Paste works only in the passphrase field"),
            Self::NoText => Cow::Borrowed("Nothing to paste: the clipboard has no text"),
            Self::Empty => Cow::Borrowed("Nothing to paste: the clipboard text is empty"),
            Self::TimedOut => Cow::Borrowed("Paste refused: the clipboard owner did not answer"),
            Self::Incremental => Cow::Borrowed("Paste refused: the clipboard data is too large"),
            Self::NotText => Cow::Borrowed("Paste refused: the clipboard data is not plain text"),
            Self::TooLarge => Cow::Owned(format!("Paste refused: more than {MAX_BYTES} bytes")),
            Self::Control => Cow::Borrowed("Paste refused: the text has control characters"),
            Self::FieldFull => Cow::Borrowed("Paste refused: it does not fit in the field"),
            Self::NoMemory => Cow::Borrowed("Paste failed: no locked memory"),
        }
    }
}

/// The feedback after a successful paste.
pub(crate) fn pasted_notice(chars: usize) -> String {
    if chars == 1 {
        "Pasted 1 character".to_owned()
    } else {
        format!("Pasted {chars} characters")
    }
}

/// Whether a field of this kind takes pasted text. Every kind decides explicitly: a new kind
/// does not compile until someone says whether it may be pasted into.
pub(crate) const fn pasteable(kind: FieldKind) -> bool {
    match kind {
        FieldKind::Passphrase => true,
        FieldKind::AccessPin => false,
    }
}

/// Text that passed the policy, as UTF-8 in locked memory.
pub(crate) struct Pasted {
    pub(crate) text: SecretBuf,
    /// Characters, not bytes.
    pub(crate) chars: usize,
}

/// Checks `bytes` against the policy and moves them into locked memory. With `latin1` the bytes
/// are ISO 8859-1 (the X11 `STRING` type); otherwise UTF-8.
pub(crate) fn accept(bytes: &[u8], latin1: bool) -> Result<Pasted, Refusal> {
    if bytes.len() > MAX_BYTES {
        return Err(Refusal::TooLarge);
    }
    if bytes.is_empty() {
        return Err(Refusal::Empty);
    }
    if latin1 {
        if bytes.iter().any(|&b| is_refused(char::from(b))) {
            return Err(Refusal::Control);
        }
        // One byte is at most two bytes of UTF-8.
        let mut text =
            SecretBuf::new(bytes.len().saturating_mul(2)).map_err(|_| Refusal::NoMemory)?;
        for &byte in bytes {
            let mut utf8 = [0u8; 4];
            let encoded = char::from(byte).encode_utf8(&mut utf8);
            let pushed = text.append(encoded.as_bytes()).is_ok();
            wipe(&mut utf8);
            if !pushed {
                return Err(Refusal::NoMemory);
            }
        }
        Ok(Pasted {
            text,
            chars: bytes.len(),
        })
    } else {
        let view = std::str::from_utf8(bytes).map_err(|_| Refusal::NotText)?;
        if view.chars().any(is_refused) {
            return Err(Refusal::Control);
        }
        let chars = view.chars().count();
        let text = SecretBuf::from_slice(bytes).map_err(|_| Refusal::NoMemory)?;
        Ok(Pasted { text, chars })
    }
}

/// Control characters, and the two Unicode line and paragraph separators.
fn is_refused(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

struct Atoms {
    clipboard: Atom,
    utf8_string: Atom,
    string: Atom,
    incr: Atom,
    /// The property on our window that the owner writes into.
    property: Atom,
}

/// A request that waits for the owner.
struct Pending {
    /// The type asked for now.
    target: Atom,
    /// Whether the `STRING` fallback was already requested.
    fallback_sent: bool,
    /// The time of the key press that started the paste.
    time: u32,
    deadline: Instant,
}

/// The clipboard side of the dialog: one request at a time, and the cleanup of our property.
pub(crate) struct Clipboard {
    atoms: Atoms,
    pending: Option<Pending>,
}

/// What came of an event or a timer.
pub(crate) type Verdict = Option<Result<Pasted, Refusal>>;

impl Clipboard {
    pub(crate) fn new(conn: &RustConnection) -> Result<Self, PromptError> {
        let intern = |name: &'static [u8]| {
            conn.intern_atom(false, name)
                .map_err(fail)?
                .reply()
                .map(|reply| reply.atom)
                .map_err(fail)
        };
        Ok(Self {
            atoms: Atoms {
                clipboard: intern(b"CLIPBOARD")?,
                utf8_string: intern(b"UTF8_STRING")?,
                string: AtomEnum::STRING.into(),
                incr: intern(b"INCR")?,
                property: intern(b"_SP_PINENTRY_PASTE")?,
            },
            pending: None,
        })
    }

    pub(crate) const fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// When the owner's time is up, if a request is open.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.pending.as_ref().map(|p| p.deadline)
    }

    /// Asks the owner of `CLIPBOARD` for text. `time` is the time of the key press.
    pub(crate) fn request(
        &mut self,
        conn: &RustConnection,
        window: Window,
        time: u32,
    ) -> Result<(), PromptError> {
        // Start from nothing: no old value may be mistaken for the answer.
        let _ = conn.delete_property(window, self.atoms.property);
        let target = self.atoms.utf8_string;
        self.send(conn, window, target, time)?;
        self.pending = Some(Pending {
            target,
            fallback_sent: false,
            time,
            deadline: Instant::now() + OWNER_WAIT,
        });
        Ok(())
    }

    fn send(
        &self,
        conn: &RustConnection,
        window: Window,
        target: Atom,
        time: u32,
    ) -> Result<(), PromptError> {
        conn.convert_selection(
            window,
            self.atoms.clipboard,
            target,
            self.atoms.property,
            time,
        )
        .map_err(fail)?;
        conn.flush().map_err(fail)
    }

    /// Gives up when the owner took too long. Whatever the owner writes later is deleted
    /// unread (see [`sweep`](Self::sweep)).
    pub(crate) fn expire(
        &mut self,
        conn: &RustConnection,
        window: Window,
        now: Instant,
    ) -> Verdict {
        let late = self.pending.as_ref().is_some_and(|p| now >= p.deadline);
        if !late {
            return None;
        }
        self.pending = None;
        self.delete(conn, window);
        Some(Err(Refusal::TimedOut))
    }

    /// The owner answered (or the server did, because there is no owner). An answer that we did
    /// not ask for is ignored.
    pub(crate) fn selection_notify(
        &mut self,
        conn: &RustConnection,
        window: Window,
        event: &SelectionNotifyEvent,
    ) -> Result<Verdict, PromptError> {
        let Some(pending) = self.pending.as_mut() else {
            return Ok(None);
        };
        if event.requestor != window
            || event.selection != self.atoms.clipboard
            || event.target != pending.target
        {
            return Ok(None);
        }
        if event.property == NONE {
            // The owner refuses this type. Plain `STRING` is the one other type we take.
            if pending.target == self.atoms.utf8_string && !pending.fallback_sent {
                pending.fallback_sent = true;
                pending.target = self.atoms.string;
                let (target, time) = (pending.target, pending.time);
                self.send(conn, window, target, time)?;
                return Ok(None);
            }
            self.pending = None;
            return Ok(Some(Err(Refusal::NoText)));
        }
        let target = pending.target;
        self.pending = None;
        if event.property != self.atoms.property {
            // Not the property we named. Leave it alone and take nothing from it.
            self.delete(conn, window);
            return Ok(Some(Err(Refusal::NotText)));
        }
        let verdict = self.read(conn, window, target);
        Ok(Some(verdict))
    }

    /// Reads the property with one request that also deletes it, then deletes it again for the
    /// cases where the server keeps it (a value longer than we read).
    fn read(&self, conn: &RustConnection, window: Window, target: Atom) -> Result<Pasted, Refusal> {
        // One word more than the cap: enough to tell "exactly the cap" from "more".
        let words = u32::try_from(MAX_BYTES / 4 + 1).unwrap_or(u32::MAX);
        let raw = conn
            .get_property(true, window, self.atoms.property, AtomEnum::ANY, 0, words)
            .map_err(|_| Refusal::NotText)
            .and_then(|cookie| cookie.raw_reply().map_err(|_| Refusal::NotText));
        self.delete(conn, window);
        let mut raw = raw?;
        let verdict = self.judge(&raw, target);
        // The reply buffer held the clipboard text.
        wipe(&mut raw);
        verdict
    }

    fn judge(&self, raw: &[u8], target: Atom) -> Result<Pasted, Refusal> {
        let header = ReplyHeader::parse(raw).ok_or(Refusal::NotText)?;
        if header.type_ == self.atoms.incr {
            return Err(Refusal::Incremental);
        }
        if header.type_ == NONE {
            return Err(Refusal::NoText);
        }
        if header.type_ != target || header.format != 8 {
            return Err(Refusal::NotText);
        }
        if header.bytes_after > 0 || header.items as usize > MAX_BYTES {
            return Err(Refusal::TooLarge);
        }
        let end = REPLY_HEADER
            .checked_add(header.items as usize)
            .ok_or(Refusal::NotText)?;
        let value = raw.get(REPLY_HEADER..end).ok_or(Refusal::NotText)?;
        accept(value, target == self.atoms.string)
    }

    fn delete(&self, conn: &RustConnection, window: Window) {
        let _ = conn.delete_property(window, self.atoms.property);
        let _ = conn.flush();
    }

    /// Something wrote our transfer property. Unless we are waiting for exactly that, it is
    /// deleted unread: a late answer from a slow owner, the chunks of a refused incremental
    /// transfer, or a stranger's write. Deleting also tells an incremental sender to go on, and
    /// it stops after its last (empty) chunk.
    pub(crate) fn sweep(&self, conn: &RustConnection, window: Window, event: &PropertyNotifyEvent) {
        if self.pending.is_none()
            && event.window == window
            && event.atom == self.atoms.property
            && event.state == Property::NEW_VALUE
        {
            self.delete(conn, window);
        }
    }
}

/// Where the value starts in a `GetProperty` reply.
const REPLY_HEADER: usize = 32;

/// The fields of a `GetProperty` reply that the policy looks at. The connection is native-endian.
/// The value is read from the raw reply on purpose: the parsed reply would copy the text into a
/// vector that nothing wipes.
struct ReplyHeader {
    format: u8,
    type_: Atom,
    bytes_after: u32,
    items: u32,
}

impl ReplyHeader {
    fn parse(raw: &[u8]) -> Option<Self> {
        let word = |at: usize| -> Option<u32> {
            let bytes: [u8; 4] = raw.get(at..at.checked_add(4)?)?.try_into().ok()?;
            Some(u32::from_ne_bytes(bytes))
        };
        Some(Self {
            format: *raw.get(1)?,
            type_: word(8)?,
            bytes_after: word(12)?,
            items: word(16)?,
        })
    }
}

fn fail(error: impl std::fmt::Display) -> PromptError {
    PromptError::Failed(error.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    fn text(p: &Pasted) -> &str {
        std::str::from_utf8(p.text.as_bytes()).unwrap()
    }

    #[test]
    fn utf8_text_is_counted_in_characters() {
        let pasted = accept("aé€😀".as_bytes(), false).unwrap();
        assert_eq!((text(&pasted), pasted.chars), ("aé€😀", 4));
        assert_eq!(pasted_notice(4), "Pasted 4 characters");
        assert_eq!(pasted_notice(1), "Pasted 1 character");
    }

    #[test]
    fn latin1_is_converted_to_utf8() {
        let pasted = accept(&[b'a', 0xe9, 0xff], true).unwrap();
        assert_eq!((text(&pasted), pasted.chars), ("aéÿ", 3));
    }

    #[test]
    fn the_cap_is_in_bytes_and_refuses_instead_of_cutting() {
        let at_cap = "a".repeat(MAX_BYTES);
        assert!(accept(at_cap.as_bytes(), false).is_ok());
        let over = "a".repeat(MAX_BYTES + 1);
        assert_eq!(
            accept(over.as_bytes(), false).err(),
            Some(Refusal::TooLarge)
        );
        // 129 two-byte characters are 258 bytes: few characters, still over the cap.
        let wide = "é".repeat(129);
        assert_eq!(
            accept(wide.as_bytes(), false).err(),
            Some(Refusal::TooLarge)
        );
    }

    #[test]
    fn controls_refuse_the_whole_text() {
        for bad in [
            "a\nb",
            "a\r",
            "a\0b",
            "tab\t",
            "\u{7f}",
            "\u{85}",
            "a\u{2028}b",
            "\u{1b}[2J",
        ] {
            assert_eq!(
                accept(bad.as_bytes(), false).err(),
                Some(Refusal::Control),
                "{bad:?}"
            );
        }
        assert_eq!(accept(b"a\x9fb", true).err(), Some(Refusal::Control));
        assert_eq!(accept(b"a\nb", true).err(), Some(Refusal::Control));
    }

    #[test]
    fn empty_and_invalid_utf8_are_refused() {
        assert_eq!(accept(b"", false).err(), Some(Refusal::Empty));
        assert_eq!(accept(&[0xff, 0xfe], false).err(), Some(Refusal::NotText));
    }

    #[test]
    fn only_the_passphrase_field_takes_a_paste() {
        assert!(pasteable(FieldKind::Passphrase));
        assert!(!pasteable(FieldKind::AccessPin));
    }

    #[test]
    fn a_short_or_odd_reply_is_not_text() {
        assert!(ReplyHeader::parse(&[1, 8, 0]).is_none());
        let mut raw = vec![0u8; 40];
        raw[1] = 8;
        raw[8..12].copy_from_slice(&7u32.to_ne_bytes());
        raw[16..20].copy_from_slice(&3u32.to_ne_bytes());
        let header = ReplyHeader::parse(&raw).unwrap();
        assert_eq!((header.format, header.type_, header.items), (8, 7, 3));
    }
}
