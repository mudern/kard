//! kard's own golden vectors: fixed identities, fixed randomness, fixed bytes.
//!
//! The vectors pin the whole v1 format end to end. A change in any field
//! layout, domain label, cipher suite wiring or the order in which randomness
//! is drawn changes them, and this test then fails until the change is either
//! reverted or deliberately recorded in `vectors/golden_v1.txt`.
//!
//! Regenerate with:
//! `cargo test -p kard-core -- --ignored --nocapture print_golden_vectors`

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use core::fmt::Write as _;

use crate::bind::{BindChallenge, RelayEndpoint, prove_binding, verify_binding};
use crate::identity::IdentityId;
use crate::packet::MAX_CONTENT_LEN;
use crate::secret::{SecretIdentity, generate_identity};
use crate::sig::{ED25519_SIGNATURE_LEN, ML_DSA_65_SIGNATURE_LEN};
use crate::test_support::{TestRng, Vectors};
use crate::{open, seal};

const VECTORS: &str = include_str!("../vectors/golden_v1.txt");

/// A `key = value` line, hex wrapped so no line grows unreadable.
struct Lines(String);

impl Lines {
    fn new() -> Self {
        Self(String::new())
    }

    fn comment(&mut self, text: &str) {
        let _ = writeln!(self.0, "# {text}");
    }

    fn blank(&mut self) {
        self.0.push('\n');
    }

    fn hex(&mut self, key: &str, value: &[u8]) {
        let hex = crate::hex::to_hex(value);
        let _ = write!(self.0, "{key} = ");
        for (i, chunk) in hex.as_bytes().chunks(120).enumerate() {
            if i > 0 {
                self.0.push('\n');
            }
            self.0.push_str(std::str::from_utf8(chunk).unwrap());
        }
        self.0.push('\n');
    }

    fn text(&mut self, key: &str, value: &str) {
        let _ = writeln!(self.0, "{key} = \"{value}\"");
    }
}

fn identity(out: &mut Lines, name: &str, identity: &SecretIdentity) {
    out.hex(&format!("{name}.secret"), &identity.to_bytes());
    out.hex(&format!("{name}.public"), identity.public().as_bytes());
    out.hex(&format!("{name}.id"), identity.id().as_bytes());
}

/// The vectors, built from scratch.
fn render() -> String {
    let mut out = Lines::new();
    out.comment("kard v1 golden vectors. Do not edit by hand.");
    out.comment("Deterministic test randomness only; none of these keys protect anything.");
    out.comment(
        "Regenerate: cargo test -p kard-core -- --ignored --nocapture print_golden_vectors",
    );
    out.blank();

    let alice = generate_identity(&mut TestRng::new(b"kard-golden/alice")).unwrap();
    let bob = generate_identity(&mut TestRng::new(b"kard-golden/bob")).unwrap();
    identity(&mut out, "alice", &alice);
    identity(&mut out, "bob", &bob);
    out.blank();

    let endpoint = "wss://relay.example.workers.dev/v1/ws";
    let nonce = [0x5a; 32];
    let challenge = BindChallenge::new(RelayEndpoint::parse(endpoint).unwrap(), nonce);
    let transcript = challenge.transcript(&alice.id()).unwrap();
    let proof = prove_binding(&alice, &challenge, &mut TestRng::new(b"kard-golden/bind")).unwrap();
    assert_eq!(verify_binding(alice.public(), &challenge, &proof), Ok(()));
    out.text("bind.endpoint", endpoint);
    out.hex("bind.nonce", &nonce);
    out.hex("bind.transcript", &transcript);
    out.hex("bind.proof", &proof.to_bytes());
    out.blank();

    let maximum: Vec<u8> = (0..MAX_CONTENT_LEN).map(|i| (i % 251) as u8).collect();
    for (name, seed, plaintext) in [
        ("packet_empty", "kard-golden/packet-empty", Vec::new()),
        (
            "packet_hello",
            "kard-golden/packet-hello",
            b"hello kard".to_vec(),
        ),
        ("packet_max", "kard-golden/packet-max", maximum),
    ] {
        let packet = seal(
            &alice,
            bob.public(),
            &plaintext,
            &mut TestRng::new(seed.as_bytes()),
        )
        .unwrap();
        let message = open(&bob, &packet).unwrap();
        assert_eq!(message.content(), plaintext);
        if plaintext.len() <= 64 {
            let text = std::str::from_utf8(&plaintext).expect("short vectors are text");
            out.text(&format!("{name}.plaintext"), text);
        } else {
            out.hex(&format!("{name}.plaintext"), &plaintext);
        }
        out.hex(&format!("{name}.packet"), &packet);
        out.hex(&format!("{name}.message_id"), message.message_id());
    }
    out.0
}

/// The committed file must be exactly what the current code produces.
#[test]
fn golden_vectors_are_reproduced() {
    assert_eq!(render(), VECTORS);
}

/// Independently of producing them: the committed bytes must still load, open
/// and verify through the public API.
#[test]
fn golden_vectors_load_open_and_verify() {
    let vectors = Vectors::parse(VECTORS);
    let alice = SecretIdentity::from_bytes(&vectors.hex("alice.secret")).unwrap();
    let bob = SecretIdentity::from_bytes(&vectors.hex("bob.secret")).unwrap();
    assert_eq!(
        alice.public().as_bytes(),
        vectors.hex("alice.public").as_slice()
    );
    assert_eq!(
        bob.public().as_bytes(),
        vectors.hex("bob.public").as_slice()
    );
    assert_eq!(
        alice.id(),
        IdentityId::from_bytes(vectors.hex("alice.id").try_into().unwrap())
    );
    assert_eq!(
        bob.id(),
        IdentityId::from_bytes(vectors.hex("bob.id").try_into().unwrap())
    );

    let challenge = BindChallenge::new(
        RelayEndpoint::parse(vectors.text("bind.endpoint")).unwrap(),
        vectors.hex("bind.nonce").try_into().unwrap(),
    );
    assert_eq!(
        challenge.transcript(&alice.id()).unwrap(),
        vectors.hex("bind.transcript")
    );
    let proof = crate::bind::BindProof::from_bytes(&vectors.hex("bind.proof")).unwrap();
    assert_eq!(verify_binding(alice.public(), &challenge, &proof), Ok(()));
    assert_eq!(
        verify_binding(bob.public(), &challenge, &proof),
        Err(crate::Error::SignatureInvalid)
    );

    for name in ["packet_empty", "packet_hello", "packet_max"] {
        let stored = vectors.hex(&format!("{name}.packet"));
        let plaintext_key = format!("{name}.plaintext");
        let plaintext = if vectors.is_text(&plaintext_key) {
            vectors.text(&plaintext_key).as_bytes().to_vec()
        } else {
            vectors.hex(&plaintext_key)
        };
        let packet = stored;
        assert_eq!(
            &packet[1..33],
            bob.id().as_bytes(),
            "{name} is addressed to bob"
        );
        let message = open(&bob, &packet).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(message.sender_id(), alice.id(), "{name}");
        assert_eq!(message.content(), plaintext, "{name}");
        assert_eq!(
            message.message_id().as_slice(),
            vectors.hex(&format!("{name}.message_id")),
            "{name}"
        );
        // The parts the specification documents as fixed sizes.
        let ciphertext_len = packet.len() - crate::packet::PACKET_HEADER_LEN;
        assert_eq!(
            ciphertext_len,
            plaintext.len()
                + 16
                + 3201
                + 32
                + 16
                + 4
                + ED25519_SIGNATURE_LEN
                + ML_DSA_65_SIGNATURE_LEN
        );
    }
}

#[test]
#[ignore = "prints the vectors; write its output to vectors/golden_v1.txt"]
fn print_golden_vectors() {
    print!("{}", render());
}
