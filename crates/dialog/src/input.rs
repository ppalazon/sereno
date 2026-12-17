//! Keys and the state of the input fields.
//!
//! This is the only place that sees typed secrets. A field keeps its text in a locked buffer; the
//! renderer gets only the number of characters.

use sereno_secmem::SecretBuf;

use crate::form::{Field, Form, Mode, PromptError};
use crate::paste::{Pasted, Refusal, pasteable};

/// A key press, decoded from the keyboard mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Key {
    /// A printable character.
    Char(char),
    Backspace,
    Enter,
    Escape,
    Tab,
    BackTab,
    /// Ctrl+U: empty the focused field.
    ClearField,
    /// The user asks to release the grabs for a while.
    YieldGrabs,
    /// Ctrl+V or Shift+Insert: paste from the clipboard.
    Paste,
    /// A key with no meaning here (modifiers, arrows, Ctrl combinations).
    Ignored,
}

/// What the event loop does after a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// Nothing changed.
    Idle,
    /// The picture changed.
    Redraw,
    /// The user accepted.
    Submit,
    /// The user cancelled.
    Cancel,
    /// Release the grabs for a while, or take them back.
    ToggleYield,
    /// Fetch the clipboard text for the focused field.
    Paste,
    /// A paste key press that the focused field does not allow.
    PasteRefused(Refusal),
}

struct FieldState {
    spec: Field,
    value: SecretBuf,
    chars: usize,
}

/// The fields of a form and the focus between them.
pub(crate) struct Entry {
    mode: Mode,
    fields: Vec<FieldState>,
    /// The specs of the fields whose buffers [`take_secrets`](Self::take_secrets) moved out, kept
    /// so that [`restore`](Self::restore) can refit the same buffers without allocating.
    parked: Vec<Field>,
    focus: usize,
    /// Whether a paste was accepted into a field.
    pasted: bool,
}

impl Entry {
    /// Allocates locked memory for every field.
    pub(crate) fn new(form: &Form) -> Result<Self, PromptError> {
        let fields = form
            .fields
            .iter()
            .map(|spec| {
                // A character takes at most four bytes in UTF-8.
                let value = SecretBuf::new(spec.max_chars.saturating_mul(4).max(1))
                    .map_err(|e| PromptError::Failed(format!("cannot lock memory: {e}")))?;
                Ok(FieldState {
                    spec: spec.clone(),
                    value,
                    chars: 0,
                })
            })
            .collect::<Result<Vec<_>, PromptError>>()?;
        Ok(Self {
            mode: form.mode,
            fields,
            parked: Vec::new(),
            focus: 0,
            pasted: false,
        })
    }

    /// Whether text was pasted into a field since the dialog opened.
    pub(crate) const fn pasted(&self) -> bool {
        self.pasted
    }

    pub(crate) const fn focus(&self) -> usize {
        self.focus
    }

    /// The number of characters in each field.
    pub(crate) fn lengths(&self) -> Vec<usize> {
        self.fields.iter().map(|f| f.chars).collect()
    }

    /// Moves the secrets out, one per field.
    pub(crate) fn take_secrets(&mut self) -> Vec<SecretBuf> {
        self.parked = Vec::with_capacity(self.fields.len());
        self.fields
            .drain(..)
            .map(|field| {
                self.parked.push(field.spec);
                field.value
            })
            .collect()
    }

    /// Puts the buffers that [`take_secrets`](Self::take_secrets) returned back as empty fields,
    /// for another try in the same dialog. The old text is wiped, no new locked memory is needed,
    /// and the focus goes back to the first field.
    pub(crate) fn restore(&mut self, secrets: Vec<SecretBuf>) {
        self.fields = std::mem::take(&mut self.parked)
            .into_iter()
            .zip(secrets)
            .map(|(spec, mut value)| {
                value.clear();
                FieldState {
                    spec,
                    value,
                    chars: 0,
                }
            })
            .collect();
        self.focus = 0;
        self.pasted = false;
    }

    pub(crate) fn key(&mut self, key: Key) -> Step {
        match key {
            Key::Ignored => Step::Idle,
            Key::YieldGrabs => Step::ToggleYield,
            Key::Paste => match self.fields.get(self.focus) {
                None => Step::Idle,
                Some(field) if pasteable(field.spec.kind) => Step::Paste,
                Some(_) => Step::PasteRefused(Refusal::WrongField),
            },
            Key::Escape => Step::Cancel,
            Key::Enter => {
                if self.mode != Mode::Secrets {
                    return Step::Submit;
                }
                if self.focus + 1 < self.fields.len() {
                    self.focus += 1;
                    return Step::Redraw;
                }
                // The last field: submit, unless a field is still too short.
                match self.fields.iter().position(|f| f.chars < f.spec.min_chars) {
                    Some(short) => {
                        self.focus = short;
                        Step::Redraw
                    }
                    None => Step::Submit,
                }
            }
            Key::Tab => self.move_focus(true),
            Key::BackTab => self.move_focus(false),
            Key::Char(c) => self.insert(c),
            Key::Backspace => self.backspace(),
            Key::ClearField => self.clear(),
        }
    }

    /// Appends pasted text to the focused field. The field is checked again here, because focus
    /// could have moved since the request.
    pub(crate) fn paste(&mut self, pasted: &Pasted) -> Result<usize, Refusal> {
        let field = self.fields.get_mut(self.focus).ok_or(Refusal::WrongField)?;
        if !pasteable(field.spec.kind) {
            return Err(Refusal::WrongField);
        }
        if field.chars.saturating_add(pasted.chars) > field.spec.max_chars {
            return Err(Refusal::FieldFull);
        }
        field
            .value
            .append(pasted.text.as_bytes())
            .map_err(|_| Refusal::FieldFull)?;
        field.chars += pasted.chars;
        self.pasted = true;
        Ok(pasted.chars)
    }

    fn move_focus(&mut self, forward: bool) -> Step {
        let count = self.fields.len();
        if count < 2 {
            return Step::Idle;
        }
        self.focus = if forward {
            (self.focus + 1) % count
        } else {
            (self.focus + count - 1) % count
        };
        Step::Redraw
    }

    fn insert(&mut self, c: char) -> Step {
        let Some(field) = self.fields.get_mut(self.focus) else {
            return Step::Idle;
        };
        if !field.spec.accepts(c) || field.chars >= field.spec.max_chars {
            return Step::Idle;
        }
        let mut utf8 = [0u8; 4];
        let encoded = c.encode_utf8(&mut utf8);
        let pushed = field.value.append(encoded.as_bytes()).is_ok();
        // The temporary copy of the character is a secret too.
        sereno_secmem::wipe(&mut utf8);
        if pushed {
            field.chars += 1;
            Step::Redraw
        } else {
            Step::Idle
        }
    }

    fn backspace(&mut self) -> Step {
        let Some(field) = self.fields.get_mut(self.focus) else {
            return Step::Idle;
        };
        if field.chars == 0 {
            return Step::Idle;
        }
        // Drop the continuation bytes and then the lead byte of the last character.
        while let Some(byte) = field.value.pop() {
            if byte & 0xc0 != 0x80 {
                break;
            }
        }
        field.chars -= 1;
        Step::Redraw
    }

    fn clear(&mut self) -> Step {
        let Some(field) = self.fields.get_mut(self.focus) else {
            return Step::Idle;
        };
        if field.chars == 0 {
            return Step::Idle;
        }
        field.value.clear();
        field.chars = 0;
        Step::Redraw
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;
    use crate::form::{Field, Form};

    fn type_str(entry: &mut Entry, text: &str) {
        for c in text.chars() {
            entry.key(Key::Char(c));
        }
    }

    fn secrets(mut entry: Entry) -> Vec<Vec<u8>> {
        entry
            .take_secrets()
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect()
    }

    #[test]
    fn backspace_removes_whole_characters() {
        let form = Form::secrets(vec![Field::passphrase("p")]);
        let mut entry = Entry::new(&form).unwrap();
        type_str(&mut entry, "aé€😀");
        assert_eq!(entry.lengths(), [4]);
        entry.key(Key::Backspace);
        entry.key(Key::Backspace);
        assert_eq!(entry.lengths(), [2]);
        assert_eq!(secrets(entry), ["aé".as_bytes()]);
    }

    #[test]
    fn a_rejected_submission_leaves_empty_fields_with_the_same_limits() {
        let form = Form::secrets(vec![Field::passphrase("p"), Field::access_pin("pin")]);
        let mut entry = Entry::new(&form).unwrap();
        type_str(&mut entry, "pw");
        entry.key(Key::Enter);
        type_str(&mut entry, "9999");
        assert_eq!(entry.key(Key::Enter), Step::Submit);
        let wrong = entry.take_secrets();
        assert_eq!(wrong[1].as_bytes(), b"9999");

        entry.restore(wrong);
        assert_eq!(entry.lengths(), [0, 0]);
        assert_eq!(entry.focus(), 0);
        assert!(!entry.pasted());
        // The PIN field still takes four digits only, and Enter still needs all of them.
        type_str(&mut entry, "pw");
        entry.key(Key::Enter);
        type_str(&mut entry, "12a345");
        assert_eq!(entry.lengths(), [2, 4]);
        assert_eq!(entry.key(Key::Enter), Step::Submit);
        assert_eq!(secrets(entry), [b"pw".to_vec(), b"1234".to_vec()]);
    }

    #[test]
    fn two_fields_take_focus_in_turn_and_enter_submits_on_the_last() {
        let form = Form::secrets(vec![Field::passphrase("p"), Field::access_pin("pin")]);
        let mut entry = Entry::new(&form).unwrap();
        type_str(&mut entry, "pw");
        assert_eq!(entry.key(Key::Enter), Step::Redraw);
        assert_eq!(entry.focus(), 1);
        type_str(&mut entry, "12a3456");
        assert_eq!(entry.lengths(), [2, 4]);
        assert_eq!(entry.key(Key::BackTab), Step::Redraw);
        assert_eq!(entry.focus(), 0);
        assert_eq!(entry.key(Key::Tab), Step::Redraw);
        assert_eq!(entry.key(Key::Enter), Step::Submit);
        assert_eq!(secrets(entry), [b"pw".to_vec(), b"1234".to_vec()]);
    }

    #[test]
    fn enter_does_not_submit_while_a_field_is_too_short() {
        let form = Form::secrets(vec![Field::passphrase("p"), Field::access_pin("pin")]);
        let mut entry = Entry::new(&form).unwrap();
        type_str(&mut entry, "pw");
        entry.key(Key::Enter);
        type_str(&mut entry, "123");
        assert_eq!(
            entry.key(Key::Enter),
            Step::Redraw,
            "three digits are not a PIN"
        );
        assert_eq!(entry.focus(), 1);
        type_str(&mut entry, "4");
        assert_eq!(entry.key(Key::Enter), Step::Submit);

        // An empty required field sends the focus back to it.
        let mut entry = Entry::new(&form).unwrap();
        entry.key(Key::Enter);
        type_str(&mut entry, "1234");
        assert_eq!(
            entry.key(Key::Enter),
            Step::Submit,
            "the passphrase has no minimum"
        );
        let form = Form::secrets(vec![Field::access_pin("pin"), Field::passphrase("p")]);
        let mut entry = Entry::new(&form).unwrap();
        entry.key(Key::Enter);
        type_str(&mut entry, "pw");
        assert_eq!(entry.key(Key::Enter), Step::Redraw);
        assert_eq!(entry.focus(), 0);
    }

    #[test]
    fn the_field_limit_and_controls_are_enforced() {
        let mut field = Field::passphrase("p");
        field.max_chars = 3;
        let mut entry = Entry::new(&Form::secrets(vec![field])).unwrap();
        type_str(&mut entry, "ab\n\tcd");
        assert_eq!(secrets(entry), [b"abc".to_vec()]);
    }

    #[test]
    fn clear_field_empties_only_the_focused_field() {
        let form = Form::secrets(vec![Field::passphrase("p"), Field::access_pin("pin")]);
        let mut entry = Entry::new(&form).unwrap();
        type_str(&mut entry, "pw");
        entry.key(Key::Tab);
        type_str(&mut entry, "12");
        assert_eq!(entry.key(Key::ClearField), Step::Redraw);
        assert_eq!(entry.lengths(), [2, 0]);
    }

    #[test]
    fn paste_goes_only_into_the_passphrase_field() {
        let form = Form::secrets(vec![Field::passphrase("p"), Field::access_pin("pin")]);
        let mut entry = Entry::new(&form).unwrap();
        type_str(&mut entry, "ab");
        assert_eq!(entry.key(Key::Paste), Step::Paste);
        let pasted = crate::paste::accept("long phrase é".as_bytes(), false).unwrap();
        assert_eq!(entry.paste(&pasted), Ok(13));
        assert_eq!(entry.lengths(), [15, 0]);
        entry.key(Key::Tab);
        assert_eq!(
            entry.key(Key::Paste),
            Step::PasteRefused(Refusal::WrongField)
        );
        // Even a text that arrives late cannot land in the PIN field.
        assert_eq!(entry.paste(&pasted), Err(Refusal::WrongField));
        assert_eq!(entry.lengths(), [15, 0]);
        assert_eq!(
            secrets(entry),
            ["ablong phrase é".as_bytes().to_vec(), Vec::new()]
        );
    }

    #[test]
    fn a_paste_that_does_not_fit_changes_nothing() {
        let mut field = Field::passphrase("p");
        field.max_chars = 5;
        let mut entry = Entry::new(&Form::secrets(vec![field])).unwrap();
        type_str(&mut entry, "abc");
        let pasted = crate::paste::accept(b"def", false).unwrap();
        assert_eq!(entry.paste(&pasted), Err(Refusal::FieldFull));
        assert_eq!(secrets(entry), [b"abc".to_vec()]);
    }

    #[test]
    fn confirm_mode_has_no_fields() {
        let mut entry = Entry::new(&Form::confirm()).unwrap();
        assert_eq!(entry.key(Key::Char('x')), Step::Idle);
        assert_eq!(entry.key(Key::Paste), Step::Idle);
        assert_eq!(entry.key(Key::Enter), Step::Submit);
        assert_eq!(entry.key(Key::Escape), Step::Cancel);
    }
}
