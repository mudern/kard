//! Helpers for tests. Compiled into test builds only.
//!
//! kard-transport builds `kard-core` without the `secret` feature, so there is
//! no way here to generate a real identity or seal a packet. The frame codec
//! and the scripted-relay tests only need values that *parse*: the relay never
//! looks inside a packet, and a scripted relay never verifies a proof. Real
//! keys and real proofs are exercised by the relay crate's tests, which do
//! have that feature.

#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use kard_core::{
    ED25519_PUBLIC_KEY_LEN, ENCAPSULATION_LEN, IDENTITY_ID_LEN, ML_DSA_65_PUBLIC_KEY_LEN,
    PACKET_HEADER_LEN, PACKET_VERSION, PublicIdentity, XWING_PUBLIC_KEY_LEN,
};

/// Public key of RFC 8032 §7.1 TEST 1: a known-valid Ed25519 encoding. It is
/// the only part of a public identity that kard-core checks without the
/// `secret` feature, so every test identity carries it.
const ED25519_TEST_1_PUBLIC_KEY: [u8; ED25519_PUBLIC_KEY_LEN] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

/// xorshift64*: a tiny deterministic generator for "arbitrary input" tests.
/// It is not a random source in any sense and never leaves the tests.
pub(crate) struct XorShift64(u64);

impl XorShift64 {
    pub(crate) fn new(seed: u64) -> Self {
        // Zero is a fixed point; the low bit keeps the state nonzero.
        Self(seed | 1)
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub(crate) fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }

    pub(crate) fn fill(&mut self, buf: &mut [u8]) {
        for byte in buf.iter_mut() {
            *byte = self.next_u64() as u8;
        }
    }
}

/// A public identity whose X-Wing and ML-DSA-65 keys are arbitrary bytes
/// derived from `seed`, so that each seed is a different identity.
pub(crate) fn identity(seed: u64) -> PublicIdentity {
    let mut rng = XorShift64::new(seed);
    let mut xwing = [0u8; XWING_PUBLIC_KEY_LEN];
    let mut ml_dsa_65 = [0u8; ML_DSA_65_PUBLIC_KEY_LEN];
    rng.fill(&mut xwing);
    rng.fill(&mut ml_dsa_65);
    PublicIdentity::from_parts(&xwing, &ED25519_TEST_1_PUBLIC_KEY, &ml_dsa_65).unwrap()
}

/// A destination id derived from `seed`.
pub(crate) fn destination(seed: u64) -> [u8; IDENTITY_ID_LEN] {
    let mut id = [0u8; IDENTITY_ID_LEN];
    XorShift64::new(seed).fill(&mut id);
    id
}

/// A well-formed packet header addressed to `destination`, followed by
/// `ciphertext_len` opaque bytes.
pub(crate) fn packet(destination: &[u8; IDENTITY_ID_LEN], ciphertext_len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; PACKET_HEADER_LEN + ciphertext_len];
    bytes[0] = PACKET_VERSION;
    bytes[1..1 + IDENTITY_ID_LEN].copy_from_slice(destination);
    for (i, byte) in bytes.iter_mut().skip(1 + IDENTITY_ID_LEN).enumerate() {
        *byte = (i % 251) as u8;
    }
    assert_eq!(ENCAPSULATION_LEN, 1120);
    bytes
}
