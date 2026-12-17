//! What reaches the terminal.
//!
//! Message content is whatever another user put in a packet, or whatever a
//! relay that records traffic can replay. A terminal acts on much of what it
//! is given, so everything that is shown goes through here first: control
//! characters are written out as text, and a message is always one line.

use core::fmt::Write as _;

use kard_core::IdentityId;

/// Hexadecimal characters of an identity id shown next to a message.
const PREFIX_HEX: usize = 16;

/// The start of an identity id: enough to tell a handful of contacts apart,
/// and to compare against `kard id`. It is not the whole fingerprint.
pub fn id_prefix(id: &IdentityId) -> String {
    let hex = id.to_hex();
    hex.get(..PREFIX_HEX).unwrap_or(&hex).to_owned()
}

/// `bytes` as one line of text that a terminal will only print.
///
/// Backslashes, newlines, tabs, every other control character, the Unicode
/// format characters that turn text invisible or reorder it, and bytes that
/// are not UTF-8 are written as escapes. Everything else is kept as it is.
pub fn printable(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut rest = bytes;
    loop {
        match core::str::from_utf8(rest) {
            Ok(text) => {
                escape(text, &mut out);
                return out;
            }
            Err(error) => {
                let (valid, broken) = rest.split_at(error.valid_up_to());
                if let Ok(text) = core::str::from_utf8(valid) {
                    escape(text, &mut out);
                }
                match error.error_len() {
                    // Some whole bytes that are not UTF-8, then more.
                    Some(len) => {
                        let (bad, tail) = broken.split_at(len);
                        for byte in bad {
                            escape_byte(*byte, &mut out);
                        }
                        rest = tail;
                    }
                    // The rest is cut off in the middle of a character.
                    None => {
                        for byte in broken {
                            escape_byte(*byte, &mut out);
                        }
                        return out;
                    }
                }
            }
        }
    }
}

fn escape(text: &str, out: &mut String) {
    for unit in text.chars() {
        match unit {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ' '..='~' => out.push(unit),
            unit if acts_on_terminal(unit) => escape_unit(unit, out),
            unit => out.push(unit),
        }
    }
}

/// Whether a terminal may do more with `unit` than print it: the C0 and C1
/// control characters (escape sequences begin with ESC), line and paragraph
/// separators, zero-width and bidirectional format characters, and tags.
fn acts_on_terminal(unit: char) -> bool {
    matches!(
        unit as u32,
        0x00..=0x1f
            | 0x7f..=0x9f
            | 0x200b..=0x200f
            | 0x2028..=0x202e
            | 0x2060..=0x206f
            | 0xfeff
            | 0xe0000..=0xe007f
    )
}

fn escape_unit(unit: char, out: &mut String) {
    let value = unit as u32;
    if value < 0x100 {
        escape_byte(value as u8, out);
    } else {
        let _ = write!(out, "\\u{{{value:x}}}");
    }
}

fn escape_byte(byte: u8, out: &mut String) {
    let _ = write!(out, "\\x{byte:02x}");
}

#[cfg(test)]
#[path = "display_tests.rs"]
mod tests;
