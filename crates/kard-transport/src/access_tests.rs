//! Unit tests for [`crate::access`].

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use crate::error::Error;

use super::*;

fn token(len: usize) -> String {
    (0..len)
        .map(|i| char::from(b'a' + (i % 26) as u8))
        .collect()
}

#[test]
fn only_long_visible_ascii_tokens_are_accepted() {
    assert_eq!(check_access_token(&token(MIN_ACCESS_TOKEN_LEN)), Ok(()));
    assert_eq!(check_access_token(&token(MAX_ACCESS_TOKEN_LEN)), Ok(()));
    // Every visible ASCII character, including the ones that are awkward in
    // other contexts, is allowed.
    let all: String = (0x21u8..=0x7e).map(char::from).collect();
    assert_eq!(check_access_token(&all), Ok(()));

    let refused = Error::Protocol("access token must be 32 to 512 visible ASCII characters");
    for len in [0usize, 1, 31] {
        assert_eq!(
            check_access_token(&token(len)).err(),
            Some(refused.clone()),
            "length {len}"
        );
    }
    assert_eq!(check_access_token(&token(513)).err(), Some(refused.clone()));
    for bad in [" a", "\t", "\n", "\0", "é", "€", "\u{7f}", "\u{1b}"] {
        let mut padded = token(MIN_ACCESS_TOKEN_LEN);
        padded.replace_range(0..bad.len(), bad);
        assert_eq!(
            check_access_token(&padded).err(),
            Some(refused.clone()),
            "{bad:?}"
        );
    }
}

#[test]
fn tokens_match_only_when_identical() {
    for len in [MIN_ACCESS_TOKEN_LEN, 33, 64, MAX_ACCESS_TOKEN_LEN] {
        let expected = token(len);
        assert!(access_token_matches(&expected, &expected), "length {len}");

        // One character different, at every position.
        for at in 0..len {
            let mut presented = expected.clone();
            let next = b'b' + (presented.as_bytes()[at] - b'a' + 1) % 26;
            presented.replace_range(at..at + 1, &(next as char).to_string());
            assert!(
                !access_token_matches(&presented, &expected),
                "length {len}, position {at}"
            );
        }

        // Different length, in both directions, with the shorter a prefix.
        let longer = token(len + 1);
        assert!(!access_token_matches(&expected, &longer));
        assert!(!access_token_matches(&longer, &expected));
        if len > MIN_ACCESS_TOKEN_LEN {
            let shorter = token(len - 1);
            assert!(!access_token_matches(&shorter, &expected));
            assert!(!access_token_matches(&expected, &shorter));
        }
    }
    // A token one character past the length limit never equals a valid one,
    // even when it is a valid token with one extra character.
    let valid = token(MAX_ACCESS_TOKEN_LEN);
    let mut overlong = valid.clone();
    overlong.push('z');
    assert!(!access_token_matches(&overlong, &valid));
}

#[test]
fn arbitrary_inputs_never_panic() {
    let mut state = 0x746f_6b65u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..5000u32 {
        let mut presented = String::new();
        let mut expected = String::new();
        for _ in 0..(next() % 520) {
            presented.push(char::from_u32((next() % 0x3000) as u32).unwrap_or('?'));
        }
        for _ in 0..(next() % 520) {
            expected.push(char::from_u32((next() % 0x3000) as u32).unwrap_or('?'));
        }
        let _ = check_access_token(&presented);
        let _ = check_access_token(&expected);
        // Matching must be symmetric and reflexive whatever the inputs.
        if round % 3 == 0 {
            expected = presented.clone();
        }
        assert_eq!(
            access_token_matches(&presented, &expected),
            access_token_matches(&expected, &presented)
        );
        if presented == expected {
            assert!(access_token_matches(&presented, &expected));
        }
    }
}
