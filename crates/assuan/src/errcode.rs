//! gpg-error style error codes as they appear on `ERR` lines.

use std::fmt;

/// The component that produced an error (the high bits of a gpg-error value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Source(u8);

impl Source {
    /// `GPG_ERR_SOURCE_UNKNOWN`.
    pub const UNKNOWN: Self = Self(0);
    /// `GPG_ERR_SOURCE_GPG`.
    pub const GPG: Self = Self(2);
    /// `GPG_ERR_SOURCE_GPGAGENT`.
    pub const GPG_AGENT: Self = Self(4);
    /// `GPG_ERR_SOURCE_PINENTRY`.
    pub const PINENTRY: Self = Self(5);
    /// `GPG_ERR_SOURCE_ASSUAN`.
    pub const ASSUAN: Self = Self(15);

    /// Builds a source from its numeric value; only the low 7 bits are kept.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        Self(raw & 0x7f)
    }

    /// The numeric value.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// The name libgpg-error prints for this source, for the known ones.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            2 => Some("GnuPG"),
            4 => Some("GPG Agent"),
            5 => Some("Pinentry"),
            15 => Some("Assuan"),
            _ => None,
        }
    }
}

/// The reason of an error (the low 16 bits of a gpg-error value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Code(u16);

impl Code {
    /// `GPG_ERR_GENERAL`.
    pub const GENERAL: Self = Self(1);
    /// `GPG_ERR_INV_VALUE`.
    pub const INV_VALUE: Self = Self(55);
    /// `GPG_ERR_NOT_SUPPORTED`.
    pub const NOT_SUPPORTED: Self = Self(60);
    /// `GPG_ERR_TIMEOUT`.
    pub const TIMEOUT: Self = Self(62);
    /// `GPG_ERR_NOT_IMPLEMENTED`.
    pub const NOT_IMPLEMENTED: Self = Self(69);
    /// `GPG_ERR_NO_PIN_ENTRY`.
    pub const NO_PIN_ENTRY: Self = Self(85);
    /// `GPG_ERR_PIN_ENTRY`.
    pub const PIN_ENTRY: Self = Self(86);
    /// `GPG_ERR_BAD_PIN`.
    pub const BAD_PIN: Self = Self(87);
    /// `GPG_ERR_CANCELED`.
    pub const CANCELED: Self = Self(99);
    /// `GPG_ERR_NOT_CONFIRMED`.
    pub const NOT_CONFIRMED: Self = Self(114);
    /// `GPG_ERR_UNKNOWN_OPTION`.
    pub const UNKNOWN_OPTION: Self = Self(174);
    /// `GPG_ERR_FULLY_CANCELED`.
    pub const FULLY_CANCELED: Self = Self(198);
    /// `GPG_ERR_FORBIDDEN`.
    pub const FORBIDDEN: Self = Self(251);
    /// `GPG_ERR_ASS_GENERAL`.
    pub const ASS_GENERAL: Self = Self(257);
    /// `GPG_ERR_ASS_INV_RESPONSE`.
    pub const ASS_INV_RESPONSE: Self = Self(260);
    /// `GPG_ERR_ASS_INV_VALUE`.
    pub const ASS_INV_VALUE: Self = Self(261);
    /// `GPG_ERR_ASS_INCOMPLETE_LINE`.
    pub const ASS_INCOMPLETE_LINE: Self = Self(262);
    /// `GPG_ERR_ASS_LINE_TOO_LONG`.
    pub const ASS_LINE_TOO_LONG: Self = Self(263);
    /// `GPG_ERR_ASS_TOO_MUCH_DATA`.
    pub const ASS_TOO_MUCH_DATA: Self = Self(273);
    /// `GPG_ERR_ASS_UNEXPECTED_CMD`.
    pub const ASS_UNEXPECTED_CMD: Self = Self(274);
    /// `GPG_ERR_ASS_UNKNOWN_CMD`.
    pub const ASS_UNKNOWN_CMD: Self = Self(275);
    /// `GPG_ERR_ASS_SYNTAX`.
    pub const ASS_SYNTAX: Self = Self(276);
    /// `GPG_ERR_ASS_CANCELED`.
    pub const ASS_CANCELED: Self = Self(277);
    /// `GPG_ERR_ASS_PARAMETER`.
    pub const ASS_PARAMETER: Self = Self(280);
    /// `GPG_ERR_ASS_UNKNOWN_INQUIRE`.
    pub const ASS_UNKNOWN_INQUIRE: Self = Self(281);

    /// Builds a code from its numeric value.
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        Self(raw)
    }

    /// The numeric value.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// The text libgpg-error prints for this code, for the known ones.
    #[must_use]
    pub const fn message(self) -> Option<&'static str> {
        Some(match self.0 {
            1 => "General error",
            55 => "Invalid value",
            60 => "Not supported",
            62 => "Timeout",
            69 => "Not implemented",
            85 => "No pinentry",
            86 => "Pinentry error",
            87 => "Bad PIN",
            99 => "Operation cancelled",
            114 => "Not confirmed",
            174 => "Unknown option",
            198 => "Operation fully cancelled",
            251 => "Forbidden",
            257 => "General IPC error",
            260 => "Invalid IPC response",
            261 => "Invalid value passed to IPC",
            262 => "Incomplete line passed to IPC",
            263 => "Line passed to IPC too long",
            273 => "Too much data for IPC layer",
            274 => "Unexpected IPC command",
            275 => "Unknown IPC command",
            276 => "IPC syntax error",
            277 => "IPC call has been cancelled",
            280 => "IPC parameter error",
            281 => "Unknown IPC inquire",
            _ => return None,
        })
    }
}

/// A gpg-error value: `source << 24 | code`.
///
/// This is the number after `ERR` on the wire, for example `83886179` for
/// "Operation cancelled" from pinentry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ErrorCode(u32);

const SOURCE_SHIFT: u32 = 24;
const SOURCE_MASK: u32 = 0x7f;
const CODE_MASK: u32 = 0xffff;

impl ErrorCode {
    /// Operation cancelled, as reported by pinentry (`83886179`).
    pub const PINENTRY_CANCELED: Self = Self::new(Source::PINENTRY, Code::CANCELED);
    /// Not confirmed, as reported by pinentry.
    pub const PINENTRY_NOT_CONFIRMED: Self = Self::new(Source::PINENTRY, Code::NOT_CONFIRMED);
    /// Timeout, as reported by pinentry.
    pub const PINENTRY_TIMEOUT: Self = Self::new(Source::PINENTRY, Code::TIMEOUT);

    /// Combines `source` and `code`.
    #[must_use]
    pub const fn new(source: Source, code: Code) -> Self {
        // Lossless widening; `u32::from` is not usable in a `const fn`.
        #[allow(clippy::cast_lossless)]
        let raw = ((source.0 as u32) << SOURCE_SHIFT) | code.0 as u32;
        Self(raw)
    }

    /// Wraps a number received on the wire.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// The number sent on the wire.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// The component that produced the error.
    #[must_use]
    pub const fn source(self) -> Source {
        // Masked to 7 bits, so the narrowing cannot lose information.
        #[allow(clippy::cast_possible_truncation)]
        let raw = ((self.0 >> SOURCE_SHIFT) & SOURCE_MASK) as u8;
        Source(raw)
    }

    /// The reason of the error.
    #[must_use]
    pub const fn code(self) -> Code {
        // Masked to 16 bits, so the narrowing cannot lose information.
        #[allow(clippy::cast_possible_truncation)]
        let raw = (self.0 & CODE_MASK) as u16;
        Code(raw)
    }

    /// The same reason attributed to another component.
    #[must_use]
    pub const fn with_source(self, source: Source) -> Self {
        Self::new(source, self.code())
    }

    /// The description libassuan puts after the number, for example
    /// `Operation cancelled <Pinentry>`.
    #[must_use]
    pub fn description(self) -> String {
        let message = self.code().message().unwrap_or("Unknown error");
        match self.source().name() {
            Some(name) => format!("{message} <{name}>"),
            None => message.to_owned(),
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.description(), self.0)
    }
}
