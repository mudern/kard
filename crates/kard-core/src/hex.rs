//! Lowercase hexadecimal rendering. Only what kard needs for identity ids.

/// One hex digit. `nibble` is a value 0..=15 by construction at both call sites.
const fn digit(nibble: u8) -> char {
    if nibble < 10 {
        (b'0' + nibble) as char
    } else {
        (b'a' + (nibble - 10)) as char
    }
}

/// Lowercase hex, two characters per byte.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(digit(byte >> 4));
        out.push(digit(byte & 0x0f));
    }
    out
}
