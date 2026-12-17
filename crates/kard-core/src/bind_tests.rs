//! Unit tests for [`crate::bind`].

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use super::*;
use crate::identity::{ML_DSA_65_PUBLIC_KEY_LEN, XWING_PUBLIC_KEY_LEN};
#[cfg(feature = "secret")]
use crate::message::MESSAGE_DOMAIN;
use crate::sig::{ED25519_SIGNATURE_LEN, ML_DSA_65_SIGNATURE_LEN};
use crate::test_support::ED25519_TEST_1_PUBLIC_KEY;
#[cfg(feature = "secret")]
use crate::test_support::{FailingRng, TestRng};

const ENDPOINT: &str = "wss://relay.example.workers.dev/v1/ws";

fn identity() -> PublicIdentity {
    PublicIdentity::from_parts(
        &[0x11; XWING_PUBLIC_KEY_LEN],
        &ED25519_TEST_1_PUBLIC_KEY,
        &[0x22; ML_DSA_65_PUBLIC_KEY_LEN],
    )
    .unwrap()
}

fn challenge(endpoint: &str, nonce: u8) -> BindChallenge {
    BindChallenge::new(
        RelayEndpoint::parse(endpoint).unwrap(),
        [nonce; CHALLENGE_NONCE_LEN],
    )
}

#[test]
fn endpoints_are_canonicalized() {
    let cases = [
        (
            "wss://relay.example.workers.dev/v1/ws",
            "wss://relay.example.workers.dev/v1/ws",
        ),
        // Case is folded, on the scheme as well as the host.
        (
            "WSS://Relay.Example.COM/v1/ws",
            "wss://relay.example.com/v1/ws",
        ),
        // The default port is dropped, however it was written.
        (
            "wss://relay.example.com:443/v1/ws",
            "wss://relay.example.com/v1/ws",
        ),
        (
            "wss://relay.example.com:0443/v1/ws",
            "wss://relay.example.com/v1/ws",
        ),
        // Any other port is kept.
        (
            "wss://relay.example.com:8443/v1/ws",
            "wss://relay.example.com:8443/v1/ws",
        ),
        (
            "wss://relay.example.com:80/v1/ws",
            "wss://relay.example.com:80/v1/ws",
        ),
        // IPv6 literals keep their brackets.
        ("wss://[2001:db8::1]/v1/ws", "wss://[2001:db8::1]/v1/ws"),
        (
            "wss://[2001:db8::1]:8443/v1/ws",
            "wss://[2001:db8::1]:8443/v1/ws",
        ),
        // Plain ws is for loopback only; 80 is its default.
        ("ws://localhost:8787/v1/ws", "ws://localhost:8787/v1/ws"),
        ("ws://LOCALHOST:80/v1/ws", "ws://localhost/v1/ws"),
        ("ws://127.0.0.1/v1/ws", "ws://127.0.0.1/v1/ws"),
        ("ws://[::1]:8787/v1/ws", "ws://[::1]:8787/v1/ws"),
    ];
    for (input, expected) in cases {
        let parsed = RelayEndpoint::parse(input).unwrap_or_else(|error| panic!("{input}: {error}"));
        assert_eq!(parsed.as_str(), expected, "input {input}");
        assert_eq!(parsed.to_string(), expected);
        // Canonicalizing again changes nothing.
        assert_eq!(RelayEndpoint::parse(parsed.as_str()).unwrap(), parsed);
    }
}

#[test]
fn every_other_shape_is_refused() {
    let refused = [
        "",
        "relay.example.com/v1/ws",
        "://relay.example.com/v1/ws",
        // Not kard's path.
        "wss://relay.example.com",
        "wss://relay.example.com/",
        "wss://relay.example.com/v1",
        "wss://relay.example.com/v1/ws/",
        "wss://relay.example.com/v1/ws/extra",
        "wss://relay.example.com/V1/WS",
        // Query and fragment.
        "wss://relay.example.com/v1/ws?x=1",
        "wss://relay.example.com/v1/ws#frag",
        // Userinfo.
        "wss://user:pw@relay.example.com/v1/ws",
        "wss://user@relay.example.com/v1/ws",
        // Other schemes.
        "https://relay.example.com/v1/ws",
        "http://relay.example.com/v1/ws",
        "ws://relay.example.com/v1/ws",
        "ws://192.168.1.2/v1/ws",
        "ws://example.localhost/v1/ws",
        "ftp://relay.example.com/v1/ws",
        // Ports.
        "wss://relay.example.com:/v1/ws",
        "wss://relay.example.com:0/v1/ws",
        "wss://relay.example.com:65536/v1/ws",
        "wss://relay.example.com:99999/v1/ws",
        "wss://relay.example.com:abc/v1/ws",
        "wss://relay.example.com:-1/v1/ws",
        "wss://relay.example.com:1 2/v1/ws",
        // Hosts.
        "wss:///v1/ws",
        "wss://:8443/v1/ws",
        "wss://relay..com/v1/ws",
        "wss://.relay.example.com/v1/ws",
        "wss://relay.example.com./v1/ws",
        "wss://relay example.com/v1/ws",
        "wss://relay_example.com/v1/ws#",
        "wss://rélèy.example.com/v1/ws",
        "wss://relay.example.com\n/v1/ws",
        "wss:// relay.example.com/v1/ws",
        "wss://relay.example.com /v1/ws",
        // Brackets.
        "wss://[2001:db8::1/v1/ws",
        "wss://2001:db8::1]/v1/ws",
        "wss://[]/v1/ws",
        "wss://[2001:db8::1]8443/v1/ws",
        "wss://[v6]/v1/ws",
        "wss://[::1]:8443x/v1/ws",
        // Far longer than any host name.
        "wss://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com/v1/ws",
    ];
    for input in refused {
        assert_eq!(
            RelayEndpoint::parse(input),
            Err(Error::Malformed),
            "input {input:?}"
        );
    }
}

#[test]
fn transcript_has_the_documented_layout() {
    let challenge = challenge(ENDPOINT, 0xab);
    let id = identity_id(&identity());
    let transcript = challenge.transcript(&id).unwrap();

    let endpoint = ENDPOINT.as_bytes();
    assert_eq!(endpoint.len(), 37);
    let mut expected = Vec::new();
    expected.extend_from_slice(b"kard/relay-bind/v1\0");
    expected.extend_from_slice(id.as_bytes());
    expected.extend_from_slice(&[0xab; 32]);
    // u16, big-endian: 0x0025 is the length of the endpoint.
    expected.extend_from_slice(&[0x00, 0x25]);
    expected.extend_from_slice(endpoint);
    assert_eq!(transcript, expected);
    assert_eq!(challenge.nonce(), &[0xab; 32]);
    assert_eq!(challenge.endpoint().as_str(), ENDPOINT);
}

#[test]
fn a_proof_for_one_transcript_verifies_no_other() {
    // No signing key is needed to check that garbage never verifies.
    let proof = BindProof::from_bytes(&[0u8; BIND_SIGNATURE_LEN]).unwrap();
    assert_eq!(
        verify_binding(&identity(), &challenge(ENDPOINT, 1), &proof),
        Err(Error::SignatureInvalid)
    );
}

#[cfg(feature = "secret")]
fn prove(identity: &SecretIdentity, challenge: &BindChallenge) -> BindProof {
    prove_binding(identity, challenge, &mut TestRng::new(b"bind-tests")).unwrap()
}

#[cfg(feature = "secret")]
#[test]
fn proof_round_trips() {
    let identity = crate::generate_identity(&mut TestRng::new(b"bind-tests")).unwrap();
    let challenge = challenge(ENDPOINT, 7);
    let proof = prove(&identity, &challenge);
    assert_eq!(
        verify_binding(identity.public(), &challenge, &proof),
        Ok(())
    );
    assert_eq!(proof.to_bytes().len(), BIND_SIGNATURE_LEN);
    assert_eq!(BindProof::from_bytes(&proof.to_bytes()).unwrap(), proof);
}

#[cfg(feature = "secret")]
#[test]
fn proof_is_bound_to_identity_nonce_and_endpoint() {
    let identity = crate::generate_identity(&mut TestRng::new(b"bind-tests")).unwrap();
    let stranger = crate::generate_identity(&mut TestRng::new(b"stranger")).unwrap();
    let proof = prove(&identity, &challenge(ENDPOINT, 7));

    // Another identity.
    assert_eq!(
        verify_binding(stranger.public(), &challenge(ENDPOINT, 7), &proof),
        Err(Error::SignatureInvalid)
    );
    // Another nonce: a proof cannot be replayed onto a new connection.
    assert_eq!(
        verify_binding(identity.public(), &challenge(ENDPOINT, 8), &proof),
        Err(Error::SignatureInvalid)
    );
    // Another endpoint: a proof for one relay does not work at another, which
    // is what stops a relay from forwarding a client's AUTH frame elsewhere.
    assert_eq!(
        verify_binding(
            identity.public(),
            &challenge("wss://evil.example.com/v1/ws", 7),
            &proof
        ),
        Err(Error::SignatureInvalid)
    );
    assert_eq!(
        verify_binding(
            identity.public(),
            &challenge("wss://relay.example.workers.dev:443/v1/ws", 7),
            &proof
        ),
        Ok(()),
        "the endpoint is compared in canonical form, so an explicit default port is the same relay"
    );
}

#[cfg(feature = "secret")]
#[test]
fn proof_encoding_is_exact() {
    let identity = crate::generate_identity(&mut TestRng::new(b"bind-tests")).unwrap();
    let proof = prove(&identity, &challenge(ENDPOINT, 7));
    let bytes = proof.to_bytes();
    // Shorter: refused. Longer: refused.
    for length in [0usize, 64, BIND_SIGNATURE_LEN - 1] {
        assert_eq!(
            BindProof::from_bytes(&bytes[..length]).err(),
            Some(Error::Malformed)
        );
    }
    let mut extended = bytes.to_vec();
    extended.push(0);
    assert_eq!(
        BindProof::from_bytes(&extended).err(),
        Some(Error::Malformed)
    );
    // The same two signatures in the wrong order.
    let mut reordered = bytes;
    reordered[..ML_DSA_65_SIGNATURE_LEN].copy_from_slice(&bytes[ED25519_SIGNATURE_LEN..]);
    reordered[ML_DSA_65_SIGNATURE_LEN..].copy_from_slice(&bytes[..ED25519_SIGNATURE_LEN]);
    assert_eq!(
        verify_binding(
            identity.public(),
            &challenge(ENDPOINT, 7),
            &BindProof::from_bytes(&reordered).unwrap()
        ),
        Err(Error::SignatureInvalid)
    );
}

#[cfg(feature = "secret")]
#[test]
fn message_and_binding_domains_do_not_mix() {
    // Build the one transcript whose body could be mistaken for the other's.
    // Even then the domain labels differ, so neither signature verifies
    // outside its own purpose.
    let mut rng = TestRng::new(b"bind-tests");
    let identity = crate::generate_identity(&mut rng).unwrap();
    let challenge = challenge(ENDPOINT, 7);
    let body = challenge.transcript(&identity.id()).unwrap()[BIND_DOMAIN.len()..].to_vec();

    let mut as_message = MESSAGE_DOMAIN.to_vec();
    as_message.extend_from_slice(&body);
    let message_signature = crate::sig::sign_dual(
        identity.ed25519(),
        identity.ml_dsa_65(),
        &as_message,
        &mut rng,
    )
    .unwrap();
    assert_eq!(
        verify_binding(identity.public(), &challenge, &BindProof(message_signature)),
        Err(Error::SignatureInvalid),
        "a signature meant for a packet must not authenticate a connection"
    );

    let bind_proof = prove(&identity, &challenge);
    let mut signed = MESSAGE_DOMAIN.to_vec();
    signed.extend_from_slice(&body);
    assert_eq!(
        crate::sig::verify_dual(identity.public(), &signed, &bind_proof.0),
        Err(Error::SignatureInvalid),
        "a connection proof must not authenticate a packet"
    );
}

#[cfg(feature = "secret")]
#[test]
fn proving_needs_working_randomness() {
    let identity = crate::generate_identity(&mut TestRng::new(b"bind-tests")).unwrap();
    assert_eq!(
        prove_binding(&identity, &challenge(ENDPOINT, 7), &mut FailingRng),
        Err(Error::Randomness)
    );
}

#[test]
fn an_auth_frame_body_is_exactly_two_signatures() {
    assert_eq!(
        BIND_SIGNATURE_LEN,
        ED25519_SIGNATURE_LEN + ML_DSA_65_SIGNATURE_LEN
    );
    assert_eq!(BIND_SIGNATURE_LEN, 3373);
}
