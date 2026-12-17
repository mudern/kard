//! Unit tests for [`crate::sig`].

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use super::*;
use crate::identity::{ML_DSA_65_PUBLIC_KEY_LEN, PublicIdentity, XWING_PUBLIC_KEY_LEN};
use crate::test_support::from_hex;
#[cfg(feature = "secret")]
use crate::test_support::{FailingRng, TestRng};

/// RFC 8032 section 7.1: `secret key, public key, message, signature`.
const RFC_8032: [(&str, &str, &[u8], &str); 3] = [
    // RFC 8032 section 7.1, TEST 1: 0-byte message
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        &[],
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    // RFC 8032 section 7.1, TEST 2: 1-byte message
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        &[0x72],
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    // RFC 8032 section 7.1, TEST 3: 2-byte message
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        &[0xaf, 0x82],
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
];

/// The Ed25519 group order L, little-endian. An `S` of at least L is not a
/// canonical encoding and must not verify.
const GROUP_ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn fixed<const N: usize>(hex: &str) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&from_hex(hex));
    out
}

fn identity_with(ed25519: &[u8; ED25519_SIGNATURE_LEN / 2]) -> PublicIdentity {
    PublicIdentity::from_parts(
        &[0x11; XWING_PUBLIC_KEY_LEN],
        ed25519,
        &[0x22; ML_DSA_65_PUBLIC_KEY_LEN],
    )
    .unwrap()
}

/// `signature` with L added to its `S`: the same scalar, non-canonically encoded.
fn add_order_to_s(signature: &[u8; ED25519_SIGNATURE_LEN]) -> [u8; ED25519_SIGNATURE_LEN] {
    let mut out = *signature;
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(out[32 + i]) + u16::from(GROUP_ORDER[i]) + carry;
        out[32 + i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L must still fit in 32 bytes");
    out
}

#[test]
fn ed25519_half_matches_rfc_8032() {
    for (_, public, message, signature) in RFC_8032 {
        let identity = identity_with(&fixed(public));
        let key = identity.ed25519_key();
        let canonical = Ed25519Signature::from_bytes(&fixed(signature));
        key.verify_strict(message, &canonical)
            .expect("the RFC vector must verify");

        // A non-canonical S encodes the same scalar. kard pins the strict
        // entry point, which refuses it.
        let non_canonical = Ed25519Signature::from_bytes(&add_order_to_s(&fixed(signature)));
        assert!(
            key.verify_strict(message, &non_canonical).is_err(),
            "a non-canonical S must not verify"
        );
    }
}

#[test]
fn ed25519_half_rejects_any_change() {
    for (index, (_, public, message, signature)) in RFC_8032.into_iter().enumerate() {
        let identity = identity_with(&fixed(public));
        let key = identity.ed25519_key();
        let signature: [u8; ED25519_SIGNATURE_LEN] = fixed(signature);
        key.verify_strict(message, &Ed25519Signature::from_bytes(&signature))
            .unwrap();

        let mut changed = message.to_vec();
        changed.push(0);
        assert!(
            key.verify_strict(&changed, &Ed25519Signature::from_bytes(&signature))
                .is_err()
        );

        for position in [0usize, 31, 32, 63] {
            let mut changed = signature;
            changed[position] ^= 1;
            assert!(
                key.verify_strict(message, &Ed25519Signature::from_bytes(&changed))
                    .is_err()
            );
        }

        let stranger = identity_with(&fixed(RFC_8032[(index + 1) % RFC_8032.len()].1));
        let other = stranger.ed25519_key();
        assert!(
            other
                .verify_strict(message, &Ed25519Signature::from_bytes(&signature))
                .is_err()
        );
    }
}

#[test]
fn dual_signature_encoding_round_trip() {
    let signature =
        DualSignature::from_parts([1; ED25519_SIGNATURE_LEN], [2; ML_DSA_65_SIGNATURE_LEN]);
    let bytes = signature.to_bytes();
    assert_eq!(bytes.len(), DUAL_SIGNATURE_LEN);
    assert_eq!(&bytes[..ED25519_SIGNATURE_LEN], &[1; ED25519_SIGNATURE_LEN]);
    assert_eq!(
        &bytes[ED25519_SIGNATURE_LEN..],
        &[2; ML_DSA_65_SIGNATURE_LEN]
    );
    assert_eq!(DualSignature::from_bytes(&bytes).unwrap(), signature);

    for length in [
        0usize,
        1,
        63,
        64,
        65,
        DUAL_SIGNATURE_LEN - 1,
        DUAL_SIGNATURE_LEN + 1,
        9000,
    ] {
        assert_eq!(
            DualSignature::from_bytes(&vec![0u8; length]),
            Err(Error::Malformed),
            "length {length}"
        );
    }
}

#[cfg(feature = "secret")]
const SIGNED: &[u8] = b"kard/message/v1\0not actually parsed here";

#[cfg(feature = "secret")]
#[test]
fn both_signatures_are_required() {
    let mut rng = TestRng::new(b"sig-tests");
    let identity = crate::generate_identity(&mut rng).unwrap();
    let good = sign_dual(identity.ed25519(), identity.ml_dsa_65(), SIGNED, &mut rng).unwrap();
    assert_eq!(verify_dual(identity.public(), SIGNED, &good), Ok(()));

    let bytes = good.to_bytes();
    let mut without_ed25519 = bytes;
    without_ed25519[..ED25519_SIGNATURE_LEN].fill(0);
    let mut without_ml_dsa = bytes;
    without_ml_dsa[ED25519_SIGNATURE_LEN..].fill(0);
    // The same two signatures in the wrong order.
    let mut reordered = [0u8; DUAL_SIGNATURE_LEN];
    reordered[..ML_DSA_65_SIGNATURE_LEN].copy_from_slice(&bytes[ED25519_SIGNATURE_LEN..]);
    reordered[ML_DSA_65_SIGNATURE_LEN..].copy_from_slice(&bytes[..ED25519_SIGNATURE_LEN]);

    for bad in [without_ed25519, without_ml_dsa, reordered] {
        let bad = DualSignature::from_bytes(&bad).unwrap();
        assert_eq!(
            verify_dual(identity.public(), SIGNED, &bad),
            Err(Error::SignatureInvalid)
        );
    }

    // A good signature over something else, or checked against someone else.
    let other_message = b"kard/message/v1\0something else";
    assert_eq!(
        verify_dual(identity.public(), other_message, &good),
        Err(Error::SignatureInvalid)
    );
    let stranger = crate::generate_identity(&mut rng).unwrap();
    assert_eq!(
        verify_dual(stranger.public(), SIGNED, &good),
        Err(Error::SignatureInvalid)
    );
}

#[cfg(feature = "secret")]
#[test]
fn ml_dsa_signing_is_hedged() {
    let mut rng = TestRng::new(b"sig-tests");
    let identity = crate::generate_identity(&mut rng).unwrap();
    let first = sign_dual(identity.ed25519(), identity.ml_dsa_65(), SIGNED, &mut rng).unwrap();
    let second = sign_dual(identity.ed25519(), identity.ml_dsa_65(), SIGNED, &mut rng).unwrap();
    let bytes = |signature: &DualSignature| signature.to_bytes();

    // Ed25519 is deterministic, ML-DSA is randomized by the caller's source.
    assert_eq!(
        &bytes(&first)[..ED25519_SIGNATURE_LEN],
        &bytes(&second)[..ED25519_SIGNATURE_LEN]
    );
    assert_ne!(
        &bytes(&first)[ED25519_SIGNATURE_LEN..],
        &bytes(&second)[ED25519_SIGNATURE_LEN..]
    );
    assert_eq!(verify_dual(identity.public(), SIGNED, &first), Ok(()));
    assert_eq!(verify_dual(identity.public(), SIGNED, &second), Ok(()));
}

#[cfg(feature = "secret")]
#[test]
fn signing_fails_closed_when_randomness_fails() {
    let mut rng = TestRng::new(b"sig-tests");
    let identity = crate::generate_identity(&mut rng).unwrap();
    assert_eq!(
        sign_dual(
            identity.ed25519(),
            identity.ml_dsa_65(),
            SIGNED,
            &mut FailingRng
        ),
        Err(Error::Randomness)
    );
}
