//! Unit tests for [`crate::secret`].

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use super::*;
use crate::test_support::{FailingRng, FlakyRng, TestRng, scramble};

/// `version | X-Wing seed | Ed25519 seed | ML-DSA-65 seed | public identity`
const SEEDS_END: usize = 1 + 3 * SECRET_SEED_LEN;

fn generated(label: &[u8]) -> SecretIdentity {
    generate_identity(&mut TestRng::new(label)).unwrap()
}

/// The key file layout and the packet header are written in terms of these
/// sizes, so they must be the sizes the pinned library actually uses.
#[test]
fn library_sizes_match_the_format() {
    assert_eq!(
        <<Suite as Kem>::PrivateKey as Serializable>::size(),
        SECRET_SEED_LEN
    );
    assert_eq!(
        <<Suite as Kem>::PublicKey as Serializable>::size(),
        crate::identity::XWING_PUBLIC_KEY_LEN
    );
    assert_eq!(
        <<Suite as Kem>::EncappedKey as Serializable>::size(),
        crate::packet::ENCAPSULATION_LEN
    );
}

#[test]
fn key_file_round_trips() {
    let identity = generated(b"secret-tests");
    let bytes = identity.to_bytes();
    assert_eq!(bytes.len(), SECRET_IDENTITY_LEN);
    assert_eq!(SECRET_IDENTITY_LEN, 3298);

    let reloaded = SecretIdentity::from_bytes(&bytes).unwrap();
    assert_eq!(reloaded.id(), identity.id());
    assert_eq!(reloaded.public(), identity.public());
    assert_eq!(reloaded.to_bytes().as_slice(), bytes.as_slice());

    // The reloaded identity works: it can open what was sealed to it.
    let bob = generated(b"bob");
    let packet = crate::seal(
        &bob,
        identity.public(),
        b"reloaded",
        &mut TestRng::new(b"x"),
    )
    .unwrap();
    assert_eq!(
        crate::open(&reloaded, &packet).unwrap().content(),
        b"reloaded"
    );
}

#[test]
fn key_file_layout_is_version_then_seeds_then_public() {
    let identity = generated(b"secret-tests");
    let bytes = identity.to_bytes();
    assert_eq!(bytes[0], SECRET_IDENTITY_VERSION);
    assert_eq!(&bytes[SEEDS_END..], identity.public().as_bytes());
    // Three different seeds.
    assert_ne!(&bytes[1..33], &bytes[33..65]);
    assert_ne!(&bytes[1..33], &bytes[65..97]);
    assert_ne!(&bytes[33..65], &bytes[65..97]);
}

/// Every byte of the file matters: one flipped bit anywhere must make the file
/// unusable. For the seeds that is the exact "seeds determine the identity"
/// check; for the public half it is the comparison against it.
#[test]
fn a_damaged_key_file_is_never_loaded() {
    let original = generated(b"secret-tests").to_bytes();
    // Every byte of the seeds, plus the public half at its boundaries, at the
    // boundaries between keys, and on a stride: each check expands the seeds,
    // which costs a key generation.
    let mut positions: Vec<usize> = (0..SEEDS_END).collect();
    positions.extend((SEEDS_END..SECRET_IDENTITY_LEN).step_by(97));
    positions.extend([
        SECRET_IDENTITY_LEN - 1,
        SEEDS_END + 1216,
        SEEDS_END + 1216 + 32,
        SEEDS_END + 1215,
        SEEDS_END + 1216 + 31,
    ]);
    for position in positions {
        for bit in [0u8, 7] {
            let mut damaged = original.to_vec();
            damaged[position] ^= 1 << bit;
            assert!(
                SecretIdentity::from_bytes(&damaged).is_err(),
                "position {position} bit {bit} was accepted"
            );
        }
    }
}

#[test]
fn a_spliced_key_file_is_refused() {
    let alice = generated(b"alice");
    let bob = generated(b"bob");
    let alice_bytes = alice.to_bytes();

    // Alice's seeds presented as Bob.
    let mut spliced = alice_bytes.to_vec();
    spliced[SEEDS_END..].copy_from_slice(bob.public().as_bytes());
    assert_eq!(
        SecretIdentity::from_bytes(&spliced).err(),
        Some(Error::InvalidKey)
    );

    // Bob's identity with exactly one of Alice's seeds.
    for start in [1usize, 33, 65] {
        let mut spliced = bob.to_bytes().to_vec();
        spliced[start..start + SECRET_SEED_LEN]
            .copy_from_slice(&alice_bytes[start..start + SECRET_SEED_LEN]);
        assert_eq!(
            SecretIdentity::from_bytes(&spliced).err(),
            Some(Error::InvalidKey)
        );
    }
}

#[test]
fn wrong_version_truncation_and_trailing_bytes_are_refused() {
    let original = generated(b"secret-tests").to_bytes();

    for version in [0u8, 2, 0xff] {
        let mut bytes = original.to_vec();
        bytes[0] = version;
        assert_eq!(
            SecretIdentity::from_bytes(&bytes).err(),
            Some(Error::Malformed)
        );
    }
    for length in [0usize, 1, 2, 33, 65, 97, SEEDS_END, SECRET_IDENTITY_LEN - 1] {
        assert_eq!(
            SecretIdentity::from_bytes(&original[..length]).err(),
            Some(Error::Malformed),
            "length {length}"
        );
    }
    let mut extended = original.to_vec();
    extended.push(0);
    assert_eq!(
        SecretIdentity::from_bytes(&extended).err(),
        Some(Error::Malformed)
    );
}

/// A public identity that is itself malformed is refused with the parser's own
/// error, not as a key mismatch.
#[test]
fn a_malformed_public_half_is_reported_as_malformed() {
    let mut bytes = generated(b"secret-tests").to_bytes().to_vec();
    bytes[SEEDS_END] = 0; // the public identity's version byte
    assert_eq!(
        SecretIdentity::from_bytes(&bytes).err(),
        Some(Error::Malformed)
    );
}

#[test]
fn generation_needs_working_randomness() {
    assert_eq!(
        generate_identity(&mut FailingRng).err(),
        Some(Error::Randomness)
    );
    // However far the source got before dying, no identity comes out.
    for ok_draws in 0..3 {
        assert_eq!(
            generate_identity(&mut FlakyRng { ok_draws }).err(),
            Some(Error::Randomness),
            "after {ok_draws} draws"
        );
    }
    // Exactly three draws: one seed per algorithm.
    assert!(generate_identity(&mut FlakyRng { ok_draws: 3 }).is_ok());
}

#[test]
fn keys_are_reproducible_per_seed_and_independent() {
    let alice = generated(b"alice");
    let again = generated(b"alice");
    let bob = generated(b"bob");
    assert_eq!(alice.public(), again.public());
    assert_ne!(alice.id(), bob.id());
    assert_ne!(alice.to_bytes().as_slice(), bob.to_bytes().as_slice());
}

#[test]
fn arbitrary_input_never_panics() {
    let mut buffer = vec![0u8; SECRET_IDENTITY_LEN + 8];
    for i in 0..2000u32 {
        // Half of the inputs have the right length and version, so they get as
        // far as the key checks; the rest are arbitrary lengths.
        let length = if i % 2 == 0 {
            SECRET_IDENTITY_LEN + (i % 4) as usize / 2 - 1
        } else {
            (i * 7 % buffer.len() as u32) as usize
        };
        scramble(b"key file", &mut buffer[..length]);
        if i % 2 == 0 {
            buffer[0] = SECRET_IDENTITY_VERSION;
        }
        if let Ok(identity) = SecretIdentity::from_bytes(&buffer[..length]) {
            // Anything accepted must itself re-encode to exactly that input.
            assert_eq!(identity.to_bytes().as_slice(), &buffer[..length]);
        }
    }
    // And the one input that must be accepted is a real key file.
    assert!(SecretIdentity::from_bytes(&generated(b"secret-tests").to_bytes()).is_ok());
}
