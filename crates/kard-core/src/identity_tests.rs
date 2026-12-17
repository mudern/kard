//! Unit tests for [`crate::identity`].

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use super::*;
use crate::test_support::ED25519_TEST_1_PUBLIC_KEY;
#[cfg(feature = "secret")]
use crate::test_support::TestRng;
use crate::test_support::from_hex;

/// `identity_id` of [`sample`], computed with Python's `hashlib.sha3_256`: an
/// implementation with nothing in common with the Rust one under test.
const ID_OF_SAMPLE: &str = "7819009da80366346b3593f44af2a39a00f793b66863fb2bfb476c354b3cae7f";

fn sample() -> PublicIdentity {
    PublicIdentity::from_parts(
        &[0x11; XWING_PUBLIC_KEY_LEN],
        &ED25519_TEST_1_PUBLIC_KEY,
        &[0x22; ML_DSA_65_PUBLIC_KEY_LEN],
    )
    .unwrap()
}

#[test]
fn layout_is_version_then_three_keys() {
    let public = sample();
    assert_eq!(PUBLIC_IDENTITY_LEN, 3201);

    let bytes = public.as_bytes();
    assert_eq!(bytes[0], 1);
    assert_eq!(&bytes[1..1217], &[0x11; 1216]);
    assert_eq!(&bytes[1217..1249], &ED25519_TEST_1_PUBLIC_KEY);
    assert_eq!(&bytes[1249..], &[0x22; 1952]);
    assert_eq!(public.encryption_key(), &[0x11; XWING_PUBLIC_KEY_LEN]);
}

#[test]
fn parsing_the_encoding_rebuilds_the_same_identity() {
    let public = sample();
    let parsed = PublicIdentity::from_bytes(public.as_bytes()).unwrap();
    assert_eq!(parsed, public);
    assert_eq!(parsed.as_bytes(), public.as_bytes());
    assert_eq!(identity_id(&parsed), identity_id(&public));
}

#[test]
fn id_is_sha3_256_of_label_and_encoding() {
    assert_eq!(identity_id(&sample()).to_hex(), ID_OF_SAMPLE);
    assert_eq!(
        identity_id(&sample()).as_bytes(),
        from_hex(ID_OF_SAMPLE).as_slice()
    );
}

#[test]
fn id_prints_as_64_lowercase_hex_characters() {
    let hex = identity_id(&sample()).to_hex();
    assert_eq!(hex.len(), 64);
    assert!(
        hex.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
    assert_eq!(format!("{:?}", identity_id(&sample())), hex);
}

#[test]
fn every_key_change_changes_the_id() {
    let id = identity_id(&sample());
    let mut changed_xwing = [0x11; XWING_PUBLIC_KEY_LEN];
    changed_xwing[1000] ^= 1;
    let mut changed_ml_dsa = [0x22; ML_DSA_65_PUBLIC_KEY_LEN];
    changed_ml_dsa[1000] ^= 1;

    for other in [
        PublicIdentity::from_parts(&changed_xwing, &ED25519_TEST_1_PUBLIC_KEY, &[0x22; 1952])
            .unwrap(),
        // RFC 8032 TEST 2 public key: a different signing key.
        PublicIdentity::from_parts(
            &[0x11; XWING_PUBLIC_KEY_LEN],
            &from_hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
                .try_into()
                .unwrap(),
            &[0x22; 1952],
        )
        .unwrap(),
        PublicIdentity::from_parts(
            &[0x11; XWING_PUBLIC_KEY_LEN],
            &ED25519_TEST_1_PUBLIC_KEY,
            &changed_ml_dsa,
        )
        .unwrap(),
    ] {
        assert_ne!(identity_id(&other), id);
    }
}

#[test]
fn rejects_wrong_version_lengths_and_trailing_bytes() {
    let mut bytes = *sample().as_bytes();

    for version in [0u8, 2, 0xff] {
        bytes[0] = version;
        assert_eq!(PublicIdentity::from_bytes(&bytes), Err(Error::Malformed));
    }
    bytes[0] = IDENTITY_VERSION;

    // Every truncation, and one byte too many.
    for length in [0usize, 1, 2, 1216, 1217, 3200] {
        assert_eq!(
            PublicIdentity::from_bytes(&bytes[..length]),
            Err(Error::Malformed),
            "length {length}"
        );
    }
    let mut extended = bytes.to_vec();
    extended.push(0);
    assert_eq!(PublicIdentity::from_bytes(&extended), Err(Error::Malformed));
}

#[test]
fn rejects_non_canonical_ed25519_keys() {
    // The library decodes y by reducing it modulo p, so each of these is the
    // same point as the canonical encoding written after it, in another form.
    // Accepting both would give one signing key two identities.
    let mut p = [0xffu8; ED25519_PUBLIC_KEY_LEN];
    p[0] = 0xed;
    p[31] = 0x7f;
    let mut signed_p = [0xffu8; ED25519_PUBLIC_KEY_LEN];
    signed_p[0] = 0xed;
    let mut signed_zero = [0u8; ED25519_PUBLIC_KEY_LEN];
    signed_zero[31] = 0x80;
    for (non_canonical, canonical) in [(p, [0u8; 32]), (signed_p, signed_zero)] {
        let decoded = VerifyingKey::from_bytes(&non_canonical).unwrap();
        let twin = VerifyingKey::from_bytes(&canonical).unwrap();
        assert_eq!(
            decoded.to_edwards(),
            twin.to_edwards(),
            "same point, two encodings"
        );

        assert_eq!(
            PublicIdentity::from_parts(
                &[0x11; XWING_PUBLIC_KEY_LEN],
                &non_canonical,
                &[0x22; 1952]
            ),
            Err(Error::Malformed)
        );
        // The canonical form of each point is accepted.
        assert!(
            PublicIdentity::from_parts(&[0x11; XWING_PUBLIC_KEY_LEN], &canonical, &[0x22; 1952])
                .is_ok()
        );
    }
}

#[test]
fn rejects_an_undecodable_ed25519_key() {
    // Setting the sign bit of the RFC key changes nothing about decodability,
    // so search for a byte string that is not on the curve at all.
    let mut not_a_point = None;
    for candidate in 0..1000u32 {
        let mut ed25519 = [0u8; ED25519_PUBLIC_KEY_LEN];
        ed25519[..4].copy_from_slice(&candidate.to_be_bytes());
        if VerifyingKey::from_bytes(&ed25519).is_err() {
            not_a_point = Some(ed25519);
            break;
        }
    }
    let not_a_point = not_a_point.expect("some 32-byte strings are not points");
    assert_eq!(
        PublicIdentity::from_parts(&[0x11; XWING_PUBLIC_KEY_LEN], &not_a_point, &[0x22; 1952]),
        Err(Error::Malformed)
    );
}

#[test]
fn debug_shows_the_fingerprint_and_not_the_keys() {
    let text = format!("{:?}", sample());
    assert!(text.contains(ID_OF_SAMPLE), "{text}");
    assert!(
        !text.contains("111111"),
        "the keys must not be printed: {text}"
    );
}

#[cfg(feature = "secret")]
#[test]
fn generated_identities_are_canonical_and_reproducible_per_seed() {
    let identity = crate::generate_identity(&mut TestRng::new(b"identity-tests")).unwrap();
    let again = crate::generate_identity(&mut TestRng::new(b"identity-tests")).unwrap();
    let different = crate::generate_identity(&mut TestRng::new(b"another")).unwrap();

    assert_eq!(identity.public(), again.public());
    assert_ne!(identity.id(), different.id());
    PublicIdentity::from_bytes(identity.public().as_bytes()).unwrap();
}
