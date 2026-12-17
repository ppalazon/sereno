//! Turning key events into [`Key`]s with the server's keyboard mapping.

use xkeysym::{Keysym, key};

use crate::input::Key;

// Modifier bits of a core key event's `state`.
const SHIFT: u16 = 1 << 0;
const LOCK: u16 = 1 << 1;
const CONTROL: u16 = 1 << 2;
const MOD1: u16 = 1 << 3; // Alt
const MOD2: u16 = 1 << 4; // Num Lock
const MOD4: u16 = 1 << 6; // Super
const MOD5: u16 = 1 << 7; // usually ISO_Level3_Shift (AltGr)
const GROUP_SHIFT: u16 = 13;

/// The server's keyboard mapping (`GetKeyboardMapping`).
pub(crate) struct Keymap {
    min_keycode: u8,
    per_keycode: usize,
    keysyms: Vec<u32>,
}

impl Keymap {
    pub(crate) fn new(min_keycode: u8, per_keycode: u8, keysyms: Vec<u32>) -> Self {
        Self {
            min_keycode,
            per_keycode: usize::from(per_keycode),
            keysyms,
        }
    }

    fn column(&self, keycode: u8, column: usize) -> u32 {
        let Some(row) = keycode.checked_sub(self.min_keycode) else {
            return 0;
        };
        if column >= self.per_keycode {
            return 0;
        }
        self.keysyms
            .get(usize::from(row) * self.per_keycode + column)
            .copied()
            .unwrap_or(0)
    }

    /// The key for a press of `keycode` with modifiers `state`.
    ///
    /// Handles Shift, Caps Lock, Num Lock, `AltGr` (`MOD5`) and the first two groups. Anything
    /// with Alt, Super or Ctrl (other than Ctrl+U and Ctrl+V) is ignored, so a shortcut never
    /// types text. Paste is exactly Ctrl+V (without Shift) and Shift+Insert (without Ctrl).
    pub(crate) fn decode(&self, keycode: u8, state: u16) -> Key {
        let group = usize::from((state >> GROUP_SHIFT) & 1);
        let level3 = state & MOD5 != 0;
        let base = if level3 && self.per_keycode > 4 {
            4
        } else {
            group * 2
        };
        let plain = self.column(keycode, base);
        let shifted = self.column(keycode, base + 1);
        let plain = if plain == 0 {
            self.column(keycode, 0)
        } else {
            plain
        };
        let shifted = if shifted == 0 { plain } else { shifted };

        let sym = Keysym::new(pick(plain, shifted, state));
        if state & CONTROL != 0 {
            if state & (MOD1 | MOD4) != 0 {
                return Key::Ignored;
            }
            return match lowercase(sym) {
                Some('u') => Key::ClearField,
                Some('v') if state & SHIFT == 0 => Key::Paste,
                _ => Key::Ignored,
            };
        }
        if state & (MOD1 | MOD4) != 0 {
            return Key::Ignored;
        }
        if state & SHIFT != 0 && sym.raw() == key::Insert {
            return Key::Paste;
        }
        classify(sym)
    }
}

fn pick(plain: u32, shifted: u32, state: u16) -> u32 {
    let sym = Keysym::new(plain);
    if is_keypad_digit(sym) || sym.is_keypad_key() {
        // Num Lock turns the keypad into digits: the shifted column carries them.
        let numlock = state & MOD2 != 0;
        return if numlock ^ (state & SHIFT != 0) {
            shifted
        } else {
            plain
        };
    }
    let letter = plain != shifted && lowercase(sym).is_some_and(char::is_alphabetic);
    // Caps Lock acts as Shift on letters only, and Shift cancels it.
    let upper = if letter {
        (state & SHIFT != 0) != (state & LOCK != 0)
    } else {
        state & SHIFT != 0
    };
    if upper { shifted } else { plain }
}

fn lowercase(sym: Keysym) -> Option<char> {
    sym.key_char().map(|c| c.to_lowercase().next().unwrap_or(c))
}

fn is_keypad_digit(sym: Keysym) -> bool {
    (key::KP_0..=key::KP_9).contains(&sym.raw())
}

fn classify(sym: Keysym) -> Key {
    match sym.raw() {
        key::Return | key::KP_Enter | key::ISO_Enter => Key::Enter,
        key::Escape => Key::Escape,
        key::BackSpace => Key::Backspace,
        key::Tab => Key::Tab,
        key::ISO_Left_Tab => Key::BackTab,
        key::F2 => Key::YieldGrabs,
        _ => match sym.key_char() {
            Some(c) if !c.is_control() => Key::Char(c),
            _ => Key::Ignored,
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    // keycode 10: a / A, keycode 11: 1 / !, keycode 12: Return, keycode 13: KP_End / KP_1,
    // keycode 14: ß / ? / (AltGr) ł, keycode 15: F2.
    fn map() -> Keymap {
        let n = 0;
        #[rustfmt::skip]
        let syms = vec![
            0x61, 0x41, n, n, n, n,
            0x31, 0x21, n, n, n, n,
            key::Return, n, n, n, n, n,
            key::KP_End, key::KP_1, n, n, n, n,
            0xdf, 0x3f, n, n, 0x1b3, 0x1a3,
            key::F2, n, n, n, n, n,
        ];
        Keymap::new(10, 6, syms)
    }

    #[test]
    fn shift_and_caps_lock_choose_the_case_of_letters_only() {
        let map = map();
        assert_eq!(map.decode(10, 0), Key::Char('a'));
        assert_eq!(map.decode(10, SHIFT), Key::Char('A'));
        assert_eq!(map.decode(10, LOCK), Key::Char('A'));
        assert_eq!(map.decode(10, LOCK | SHIFT), Key::Char('a'));
        assert_eq!(map.decode(11, LOCK), Key::Char('1'));
        assert_eq!(map.decode(11, SHIFT), Key::Char('!'));
    }

    #[test]
    fn altgr_reaches_the_third_level() {
        assert_eq!(map().decode(14, MOD5), Key::Char('ł'));
        assert_eq!(map().decode(14, MOD5 | SHIFT), Key::Char('Ł'));
    }

    #[test]
    fn the_keypad_types_digits_only_with_num_lock() {
        let map = map();
        assert_eq!(map.decode(13, MOD2), Key::Char('1'));
        assert_eq!(map.decode(13, 0), Key::Ignored);
    }

    #[test]
    fn shortcuts_never_type_text() {
        let map = map();
        assert_eq!(map.decode(10, CONTROL), Key::Ignored);
        assert_eq!(map.decode(10, MOD1), Key::Ignored);
        assert_eq!(map.decode(10, MOD4 | SHIFT), Key::Ignored);
    }

    #[test]
    fn paste_is_ctrl_v_or_shift_insert_and_nothing_else() {
        // keycode 10: v / V, keycode 11: Insert, keycode 12: KP_Insert / KP_0.
        let n = 0;
        let map = Keymap::new(
            10,
            2,
            vec![0x76, 0x56, key::Insert, n, key::KP_Insert, key::KP_0],
        );
        assert_eq!(map.decode(10, CONTROL), Key::Paste);
        assert_eq!(map.decode(10, CONTROL | LOCK), Key::Paste);
        assert_eq!(map.decode(10, CONTROL | MOD2), Key::Paste);
        assert_eq!(map.decode(11, SHIFT), Key::Paste);
        assert_eq!(map.decode(11, SHIFT | LOCK | MOD2), Key::Paste);
        // Plain keys, other chords and the keypad Insert do not paste.
        assert_eq!(map.decode(10, 0), Key::Char('v'));
        assert_eq!(map.decode(10, CONTROL | SHIFT), Key::Ignored);
        assert_eq!(map.decode(10, CONTROL | MOD1), Key::Ignored);
        assert_eq!(map.decode(10, CONTROL | MOD4), Key::Ignored);
        assert_eq!(map.decode(11, 0), Key::Ignored);
        assert_eq!(map.decode(11, CONTROL), Key::Ignored);
        assert_eq!(map.decode(11, SHIFT | CONTROL), Key::Ignored);
        assert_eq!(map.decode(11, SHIFT | MOD1), Key::Ignored);
        assert_eq!(map.decode(12, 0), Key::Ignored);
        assert_eq!(map.decode(12, SHIFT | MOD2), Key::Ignored);
    }

    #[test]
    fn control_u_clears_and_special_keys_map() {
        let map = Keymap::new(
            10,
            2,
            vec![
                0x75,
                0x55,
                key::Return,
                0,
                key::F2,
                0,
                key::Escape,
                0,
                key::BackSpace,
                0,
            ],
        );
        assert_eq!(map.decode(10, CONTROL), Key::ClearField);
        assert_eq!(map.decode(11, 0), Key::Enter);
        assert_eq!(map.decode(12, 0), Key::YieldGrabs);
        assert_eq!(map.decode(13, 0), Key::Escape);
        assert_eq!(map.decode(14, 0), Key::Backspace);
        assert_eq!(map.decode(200, 0), Key::Ignored);
    }
}
