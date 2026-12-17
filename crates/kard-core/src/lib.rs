//! kard-core: public-key identities, signatures, encryption and packet format.
//!
//! kard addresses packets by public key. An identity is one hybrid encryption
//! key and two signature keys; its id is the hash of their canonical encoding.
//! Every packet is encrypted and signed on its own, with no session and no
//! pre-shared secret, so the network only ever routes opaque bytes.
//!
//! # Features
//!
//! The `secret` feature, on by default, adds private keys: identity
//! generation, signing, and sealing and opening packets. Without it the crate
//! only parses public identities and verifies signatures. That is everything a
//! relay needs and nothing a relay must have, so the relay builds with
//! `default-features = false` and never compiles `hpke` at all.
//!
//! # Randomness
//!
//! Every function that needs randomness takes a fallible random source and
//! fails with [`Error::Randomness`] if the source fails. There is no way to
//! seed production code deterministically.
//!
//! # Errors
//!
//! Opening a packet reports a single coarse error, [`Error::OpenFailed`]. Which
//! check rejected a packet is never revealed, least of all to a relay.

#![deny(missing_docs)]

mod bind;
mod error;
#[cfg(all(test, feature = "secret"))]
#[path = "golden_tests.rs"]
mod golden_tests;
mod hex;
mod identity;
#[cfg(all(test, feature = "secret"))]
#[path = "known_answer.rs"]
mod known_answer;
#[cfg(feature = "secret")]
mod message;
mod packet;
#[cfg(feature = "secret")]
mod rng;
#[cfg(feature = "secret")]
mod secret;
mod sig;
#[cfg(test)]
#[path = "test_support.rs"]
mod test_support;

#[cfg(feature = "secret")]
pub use bind::prove_binding;
pub use bind::{
    BIND_DOMAIN, BIND_SIGNATURE_LEN, BindChallenge, BindProof, CHALLENGE_NONCE_LEN, RelayEndpoint,
    verify_binding,
};
pub use error::Error;
pub use identity::{
    ED25519_PUBLIC_KEY_LEN, IDENTITY_ID_LEN, IDENTITY_VERSION, IdentityId,
    ML_DSA_65_PUBLIC_KEY_LEN, PUBLIC_IDENTITY_LEN, PublicIdentity, XWING_PUBLIC_KEY_LEN,
    identity_id,
};
#[cfg(feature = "secret")]
pub use message::{VerifiedMessage, open, seal};
pub use packet::{
    AEAD_TAG_LEN, ENCAPSULATION_LEN, MAX_CIPHERTEXT_LEN, MAX_CONTENT_LEN, MAX_PACKET_LEN,
    MESSAGE_ID_LEN, PACKET_HEADER_LEN, PACKET_VERSION, PAYLOAD_OVERHEAD_LEN, Packet, parse_packet,
};
#[cfg(feature = "secret")]
pub use secret::{
    SECRET_IDENTITY_LEN, SECRET_IDENTITY_VERSION, SECRET_SEED_LEN, SecretIdentity,
    generate_identity,
};
pub use sig::{
    DUAL_SIGNATURE_LEN, DualSignature, ED25519_SIGNATURE_LEN, ML_DSA_65_SIGNATURE_LEN, verify_dual,
};
