//! Unit tests for [`crate::packet`].

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use super::*;
use crate::test_support::scramble;

/// A well-formed header followed by `ciphertext_len` opaque bytes.
fn packet(ciphertext_len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; PACKET_HEADER_LEN + ciphertext_len];
    bytes[0] = PACKET_VERSION;
    for (i, byte) in bytes.iter_mut().skip(1).enumerate() {
        *byte = (i % 251) as u8;
    }
    bytes
}

#[test]
fn sizes_match_the_specification() {
    assert_eq!(ENCAPSULATION_LEN, 1120);
    assert_eq!(PACKET_HEADER_LEN, 1153);
    assert_eq!(AEAD_TAG_LEN, 16);
    // 3201 + 32 + 16 + 4 + 64 + 3309
    assert_eq!(PAYLOAD_OVERHEAD_LEN, 6626);
    assert_eq!(MAX_CIPHERTEXT_LEN, 10738);
    // A maximum message fits the 16 KiB limit with room to spare.
    assert_eq!(PACKET_HEADER_LEN + MAX_CIPHERTEXT_LEN, 11891);
}

#[test]
fn header_fields_are_split_at_the_documented_offsets() {
    let bytes = packet(100);
    let parsed = parse_packet(&bytes).unwrap();
    assert_eq!(parsed.version, 1);
    assert_eq!(parsed.destination.as_slice(), &bytes[1..33]);
    assert_eq!(parsed.encapsulation.as_slice(), &bytes[33..1153]);
    assert_eq!(parsed.ciphertext, &bytes[1153..]);
}

/// The relay's view: the header must be exact, and everything after it is
/// opaque bytes that are never interpreted.
#[test]
fn any_ciphertext_bytes_are_forwarded_unchanged() {
    let mut bytes = packet(MAX_CIPHERTEXT_LEN);
    scramble(b"opaque", &mut bytes[PACKET_HEADER_LEN..]);
    let parsed = parse_packet(&bytes).unwrap();
    assert_eq!(parsed.ciphertext.len(), MAX_CIPHERTEXT_LEN);
    assert_eq!(parsed.ciphertext, &bytes[PACKET_HEADER_LEN..]);
}

#[test]
fn every_truncation_and_one_extra_byte_are_refused() {
    let smallest = packet(AEAD_TAG_LEN);
    for length in 0..smallest.len() {
        assert_eq!(
            parse_packet(&smallest[..length]).err(),
            Some(Error::Malformed),
            "length {length}"
        );
    }
    parse_packet(&smallest).unwrap();
    assert_eq!(smallest.len(), PACKET_HEADER_LEN + AEAD_TAG_LEN);

    let largest = packet(MAX_CIPHERTEXT_LEN);
    parse_packet(&largest).unwrap();
    let mut one_more = largest.clone();
    one_more.push(0);
    assert_eq!(parse_packet(&one_more).err(), Some(Error::Malformed));
}

#[test]
fn beyond_the_packet_limit_is_too_large() {
    let mut padded = vec![0u8; MAX_PACKET_LEN];
    padded[0] = PACKET_VERSION;
    assert_eq!(
        parse_packet(&padded).err(),
        Some(Error::Malformed),
        "overlong ciphertext"
    );
    padded.push(0);
    assert_eq!(parse_packet(&padded).err(), Some(Error::TooLarge));
}

#[test]
fn unknown_versions_are_refused() {
    for version in [0u8, 2, 0x10, 0x7f, 0x80, 0xff] {
        let mut bytes = packet(50);
        bytes[0] = version;
        assert_eq!(
            parse_packet(&bytes).err(),
            Some(Error::Malformed),
            "version {version}"
        );
    }
}

#[test]
fn arbitrary_input_never_panics() {
    let mut buffer = vec![0u8; MAX_PACKET_LEN + 16];
    for i in 0..20_000u32 {
        // Concentrate around the header, the tag and the maximum size.
        let length = match i % 6 {
            0 => i % 64,
            1 => 1100 + i % 100,
            2 => 7700 + i % 300,
            3 => 11800 + i % 400,
            4 => i * 13 % buffer.len() as u32,
            _ => (buffer.len() - 1 - (i % 8) as usize) as u32,
        } as usize;
        // Only the head matters to the parser; the rest keeps old contents.
        scramble(b"packet", &mut buffer[..length.min(96)]);
        // Only a well-formed packet may parse; nothing may panic.
        if let Ok(parsed) = parse_packet(&buffer[..length]) {
            assert_eq!(parsed.version, PACKET_VERSION);
            assert!(
                AEAD_TAG_LEN <= parsed.ciphertext.len()
                    && parsed.ciphertext.len() <= MAX_CIPHERTEXT_LEN
            );
        }
    }
}
