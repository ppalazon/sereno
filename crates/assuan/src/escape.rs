//! Assuan percent-escaping.
//!
//! Only `%XX` (two hexadecimal digits, either case) is an escape. Everything
//! else is literal. The encoders escape the smallest set libassuan does, plus
//! NUL where a NUL could not be sent raw.

use crate::ParseError;

const HEX: &[u8; 16] = b"0123456789ABCDEF";

const fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

fn hex_digit(nibble: u8) -> u8 {
    HEX.get(usize::from(nibble & 0x0f)).copied().unwrap_or(b'0')
}

fn push_escaped(out: &mut Vec<u8>, byte: u8) {
    out.push(b'%');
    out.push(hex_digit(byte >> 4));
    out.push(hex_digit(byte & 0x0f));
}

/// Checks that every `%` in `escaped` starts a valid `%XX` escape.
///
/// A decoded NUL (`%00`) is an error unless `allow_nul` is set.
pub(crate) fn validate(escaped: &[u8], allow_nul: bool) -> Result<(), ParseError> {
    let mut bytes = escaped.iter().copied();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            continue;
        }
        let high = bytes.next().and_then(hex_value);
        let low = bytes.next().and_then(hex_value);
        match (high, low) {
            (Some(0), Some(0)) if !allow_nul => return Err(ParseError::EmbeddedNul),
            (Some(_), Some(_)) => {}
            _ => return Err(ParseError::InvalidEscape),
        }
    }
    Ok(())
}

/// Appends the decoded form of `escaped` to `out`. NUL bytes (`%00`) are kept.
///
/// On error `out` is left unchanged.
pub fn unescape_into(escaped: &[u8], out: &mut Vec<u8>) -> Result<(), ParseError> {
    let start = out.len();
    let mut bytes = escaped.iter().copied();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let high = bytes.next().and_then(hex_value);
        let low = bytes.next().and_then(hex_value);
        if let (Some(high), Some(low)) = (high, low) {
            out.push(high << 4 | low);
        } else {
            out.truncate(start);
            return Err(ParseError::InvalidEscape);
        }
    }
    Ok(())
}

/// Decodes `escaped`. NUL bytes (`%00`) are kept.
pub fn unescape(escaped: &[u8]) -> Result<Vec<u8>, ParseError> {
    let mut out = Vec::with_capacity(escaped.len());
    unescape_into(escaped, &mut out)?;
    Ok(out)
}

/// Decodes `escaped` text; a NUL (raw or `%00`) is an error.
pub fn unescape_text(escaped: &[u8]) -> Result<Vec<u8>, ParseError> {
    if escaped.contains(&0) {
        return Err(ParseError::EmbeddedNul);
    }
    validate(escaped, false)?;
    unescape(escaped)
}

/// Appends `data` to `out`, escaping `%`, CR and LF as libassuan does for `D` lines.
///
/// NUL is not escaped: a `D` line may carry it raw.
pub fn escape_data_into(data: &[u8], out: &mut Vec<u8>) {
    for &byte in data {
        if matches!(byte, b'%' | b'\r' | b'\n') {
            push_escaped(out, byte);
        } else {
            out.push(byte);
        }
    }
}

/// Appends `data` to `out` as command parameters.
///
/// Escapes `%`, CR, LF and NUL, and a leading space (which a parser would
/// otherwise skip).
pub fn escape_param_into(data: &[u8], out: &mut Vec<u8>) {
    for (index, &byte) in data.iter().enumerate() {
        if matches!(byte, b'%' | b'\r' | b'\n' | 0) || (index == 0 && byte == b' ') {
            push_escaped(out, byte);
        } else {
            out.push(byte);
        }
    }
}

/// Number of bytes `byte` takes in `D` line payload.
pub(crate) const fn data_escaped_len(byte: u8) -> usize {
    if matches!(byte, b'%' | b'\r' | b'\n') {
        3
    } else {
        1
    }
}
