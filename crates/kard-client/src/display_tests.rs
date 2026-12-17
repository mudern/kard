#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use kard_core::identity_id;

use super::*;
use crate::test_support::identity;

#[test]
fn plain_text_is_left_alone() {
    assert_eq!(printable(b"hello, bob! ~"), "hello, bob! ~");
    assert_eq!(printable("你好, é, 😀".as_bytes()), "你好, é, 😀");
    assert_eq!(printable(b""), "");
}

#[test]
fn escape_sequences_are_written_out() {
    assert_eq!(printable(b"\x1b[31mred\x1b[0m"), r"\x1b[31mred\x1b[0m");
    assert_eq!(printable(b"\x1b]0;pwned\x07"), r"\x1b]0;pwned\x07");
    // Every way there is of writing ESC in UTF-8.
    assert_eq!(printable(b"\xc2\x9b[2J"), r"\x9b[2J");
}

#[test]
fn line_breaks_and_tabs_do_not_make_lines() {
    assert_eq!(printable(b"a\nb\r\nc\td"), r"a\nb\r\nc\td");
    assert_eq!(
        printable("\u{2028}\u{2029}".as_bytes()),
        r"\u{2028}\u{2029}"
    );
}

#[test]
fn every_other_control_character_is_written_out() {
    for byte in 0..=0x1fu8 {
        if matches!(byte, b'\n' | b'\r' | b'\t') {
            continue;
        }
        assert_eq!(printable(&[byte]), format!(r"\x{byte:02x}"));
    }
    assert_eq!(printable(b"\x7f"), r"\x7f");
    // C1, as UTF-8.
    assert_eq!(printable("\u{85}\u{9b}".as_bytes()), r"\x85\x9b");
}

#[test]
fn what_is_not_utf8_is_written_out_byte_by_byte() {
    assert_eq!(printable(b"a\xff\xfeb"), r"a\xff\xfeb");
    // A character cut off at each possible place.
    assert_eq!(printable(b"a\xe2\x82"), r"a\xe2\x82");
    assert_eq!(printable(b"\xf0\x9f\x98"), r"\xf0\x9f\x98");
    // The whole of it is kept.
    assert_eq!(printable("😀".as_bytes()), "😀");
}

#[test]
fn what_is_invisible_or_reorders_text_is_written_out() {
    for unit in [
        '\u{200b}',
        '\u{200e}',
        '\u{202a}',
        '\u{202e}',
        '\u{2066}',
        '\u{2069}',
        '\u{feff}',
        '\u{e0041}',
    ] {
        assert_eq!(
            printable(unit.to_string().as_bytes()),
            format!("\\u{{{:x}}}", unit as u32)
        );
    }
}

#[test]
fn an_escape_is_never_mistaken_for_the_character() {
    // The two characters `\n` in a message do not look like a line break.
    assert_eq!(printable(br"\n"), r"\\n");
    assert_eq!(printable(b"\n"), r"\n");
    assert_eq!(printable(br"\x1b[31m"), r"\\x1b[31m");
}

#[test]
fn nothing_that_comes_out_can_act_on_a_terminal() {
    let all: Vec<u8> = (0..=255u8).collect();
    let out = printable(&all);
    assert!(out.chars().all(|unit| !acts_on_terminal(unit)), "{out:?}");
    for byte in 0..=255u8 {
        let out = printable(&[byte; 300]);
        assert!(out.chars().all(|unit| !acts_on_terminal(unit)), "{out:?}");
    }
    // Every four bytes, for whatever they decode to.
    let mut mixed = Vec::new();
    for at in 0..1024usize {
        mixed.push((at * 7 % 256) as u8);
    }
    let out = printable(&mixed);
    assert!(out.chars().all(|unit| !acts_on_terminal(unit)), "{out:?}");
}

#[test]
fn an_id_is_shown_by_its_first_sixteen_hex_characters() {
    let id = identity_id(identity(1).public());
    let prefix = id_prefix(&id);
    assert_eq!(prefix.len(), 16);
    assert!(id.to_hex().starts_with(&prefix));
    assert_ne!(prefix, id_prefix(&identity_id(identity(2).public())));
}
