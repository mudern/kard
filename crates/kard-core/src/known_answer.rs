//! Known-answer tests against vectors published by the projects kard depends on.
//!
//! The vectors live in `vectors/known_answer.txt`; its header names the
//! repository, commit and file each group was taken from. Every value was
//! produced independently of kard and of the Rust code under test, so these
//! tests fail if a dependency changes behavior after a version bump, or if
//! kard stops calling it the way the format assumes.

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use ed25519_dalek::Signer;
use hpke::{Deserializable, Kem, Serializable};
use libcrux_ml_dsa::ml_dsa_65;
use sha3::{Digest, Sha3_256};

use crate::identity::{PublicIdentity, XWING_PUBLIC_KEY_LEN};
use crate::packet::ENCAPSULATION_LEN;
use crate::secret::Suite;
use crate::sig::{DualSignature, verify_dual};
use crate::test_support::{ED25519_TEST_1_PUBLIC_KEY, FixedRng, Vectors};

const VECTORS: &str = include_str!("../vectors/known_answer.txt");

/// RFC 8032 section 7.1, TEST 1: the seed of [`ED25519_TEST_1_PUBLIC_KEY`].
const ED25519_TEST_1_SECRET_KEY: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

fn sha3_256(bytes: &[u8]) -> Vec<u8> {
    Sha3_256::digest(bytes).to_vec()
}

fn fixed<const N: usize>(vectors: &Vectors, key: &str) -> [u8; N] {
    vectors
        .hex(key)
        .try_into()
        .unwrap_or_else(|e| panic!("{key}: {e:?}"))
}

/// Every direction of the KEM, against both upstream vector sets: key
/// generation from the seed, encapsulation with published randomness, and
/// decapsulation.
#[test]
fn xwing_matches_upstream_vectors() {
    let vectors = Vectors::parse(VECTORS);
    let mut checked = 0;
    for section in ["xwing", "hpke_xwing"]
        .into_iter()
        .flat_map(|prefix| vectors.sections(prefix))
    {
        let field = |name: &str| format!("{section}.{name}");
        let seed = fixed::<32>(&vectors, &field("seed"));
        let eseed = vectors.hex(&field("eseed"));
        let sk = vectors.hex(&field("sk"));
        let pk = vectors.hex(&field("pk"));
        let ct = vectors.hex(&field("ct"));
        let ss = vectors.hex(&field("ss"));
        assert_eq!(eseed.len(), 64, "{section}");
        assert_eq!(ct.len(), ENCAPSULATION_LEN, "{section}");

        // Key generation is the seed: the stored key is the seed itself, and
        // the public key follows from it.
        let secret = <<Suite as Kem>::PrivateKey as Deserializable>::from_bytes(&seed).unwrap();
        assert_eq!(secret.to_bytes().as_slice(), sk, "{section}: stored seed");
        let public = <Suite as Kem>::sk_to_pk(&secret);
        assert_eq!(
            public.to_bytes().as_slice(),
            pk,
            "{section}: encapsulation key"
        );

        // Encapsulate with the published randomness.
        let pk: &[u8; XWING_PUBLIC_KEY_LEN] = pk.first_chunk().unwrap();
        let public = <<Suite as Kem>::PublicKey as Deserializable>::from_bytes(pk).unwrap();
        let (shared, ciphertext) =
            <Suite as Kem>::encap_with_rng(&public, None, &mut FixedRng::new(eseed)).unwrap();
        assert_eq!(
            ciphertext.to_bytes().as_slice(),
            ct,
            "{section}: ciphertext"
        );
        assert_eq!(
            shared.0.as_slice(),
            ss,
            "{section}: shared secret from encapsulation"
        );

        // Decapsulate.
        let ct: &[u8; ENCAPSULATION_LEN] = ct.first_chunk().unwrap();
        let ciphertext = <<Suite as Kem>::EncappedKey as Deserializable>::from_bytes(ct).unwrap();
        let shared = <Suite as Kem>::decap(&secret, None, &ciphertext).unwrap();
        assert_eq!(
            shared.0.as_slice(),
            ss,
            "{section}: shared secret from decapsulation"
        );
        checked += 1;
    }
    assert_eq!(checked, 7, "3 x-wing vectors and 4 hpke hybrid vectors");
}

/// NIST's ML-DSA-65 known answers, straight through libcrux and then once
/// through kard's own dual-signature path.
#[test]
fn ml_dsa_65_matches_nist_known_answers() {
    let vectors = Vectors::parse(VECTORS);
    let sections = vectors.sections("mldsa65.");
    assert_eq!(sections.len(), 8);

    let ed25519 = ed25519_dalek::SigningKey::from_bytes(&ED25519_TEST_1_SECRET_KEY);
    assert_eq!(
        ed25519.verifying_key().to_bytes(),
        ED25519_TEST_1_PUBLIC_KEY
    );

    for (index, section) in sections.iter().enumerate() {
        let field = |name: &str| format!("{section}.{name}");
        let seed = fixed::<32>(&vectors, &field("key_generation_seed"));
        let randomness = fixed::<32>(&vectors, &field("signing_randomness"));
        let message = vectors.hex(&field("message"));

        let key_pair = ml_dsa_65::portable::generate_key_pair(seed);
        assert_eq!(
            key_pair.verification_key.as_slice().len(),
            1952,
            "{section}"
        );
        assert_eq!(key_pair.signing_key.as_slice().len(), 4032, "{section}");
        assert_eq!(
            sha3_256(key_pair.verification_key.as_slice()),
            vectors.hex(&field("sha3_256_hash_of_verification_key")),
            "{section}: verification key"
        );
        assert_eq!(
            sha3_256(key_pair.signing_key.as_slice()),
            vectors.hex(&field("sha3_256_hash_of_signing_key")),
            "{section}: signing key"
        );

        assert_eq!(message.len(), 33 * (index + 1), "{section}");
        let signature =
            ml_dsa_65::portable::sign(&key_pair.signing_key, &message, &[], randomness).unwrap();
        assert_eq!(signature.as_slice().len(), 3309, "{section}");
        assert_eq!(
            sha3_256(signature.as_slice()),
            vectors.hex(&field("sha3_256_hash_of_signature")),
            "{section}: signature"
        );
        ml_dsa_65::portable::verify(&key_pair.verification_key, &message, &[], &signature).unwrap();

        // kard's path: the identity carries this verification key, the dual
        // signature carries this ML-DSA signature.
        let identity = PublicIdentity::from_parts(
            &[0x11; XWING_PUBLIC_KEY_LEN],
            &ED25519_TEST_1_PUBLIC_KEY,
            key_pair.verification_key.as_ref(),
        )
        .unwrap();
        let dual = DualSignature::from_parts(
            ed25519.try_sign(&message).unwrap().to_bytes(),
            *signature.as_ref(),
        );
        assert_eq!(verify_dual(&identity, &message, &dual), Ok(()), "{section}");

        // The same signature does not verify for any other message.
        let mut other = message.clone();
        other.push(0);
        assert_eq!(
            verify_dual(&identity, &other, &dual),
            Err(crate::Error::SignatureInvalid)
        );
    }
}
