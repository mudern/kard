//! Unit tests for [`crate::message`].

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use super::*;
use crate::identity::{ED25519_PUBLIC_KEY_LEN, XWING_PUBLIC_KEY_LEN, identity_id};
use crate::packet::{AEAD_TAG_LEN, ENCAPSULATION_LEN, MAX_CIPHERTEXT_LEN, PAYLOAD_OVERHEAD_LEN};
use crate::secret::generate_identity;
use crate::sig::{DUAL_SIGNATURE_LEN, ED25519_SIGNATURE_LEN, ML_DSA_65_SIGNATURE_LEN};
use crate::test_support::{FailingRng, FlakyRng, TestRng, scramble};

fn parties() -> (SecretIdentity, SecretIdentity, SecretIdentity) {
    let mut rng = TestRng::new(b"message-tests");
    let alice = generate_identity(&mut rng).unwrap();
    let bob = generate_identity(&mut rng).unwrap();
    let carol = generate_identity(&mut rng).unwrap();
    (alice, bob, carol)
}

fn sealed(
    sender: &SecretIdentity,
    recipient: &SecretIdentity,
    plaintext: &[u8],
    rng: &mut TestRng,
) -> Vec<u8> {
    seal(sender, recipient.public(), plaintext, rng).unwrap()
}

/// The smallest and the largest packet a valid message produces.
const SMALLEST_PACKET: usize = PACKET_HEADER_LEN + AEAD_TAG_LEN + PAYLOAD_OVERHEAD_LEN;
const LARGEST_PACKET: usize = SMALLEST_PACKET + MAX_CONTENT_LEN;

#[test]
fn round_trip_for_empty_small_and_maximum_messages() {
    let (alice, bob, _) = parties();
    let mut rng = TestRng::new(b"round-trip");
    let maximum = vec![0xab; MAX_CONTENT_LEN];
    for content in [Vec::new(), b"Hi Alice".to_vec(), maximum] {
        let packet = sealed(&alice, &bob, &content, &mut rng);
        assert_eq!(packet.len(), SMALLEST_PACKET + content.len());

        let message = open(&bob, &packet).unwrap();
        assert_eq!(message.sender(), alice.public());
        assert_eq!(message.sender_id(), alice.id());
        assert_eq!(message.content(), content);
        assert_eq!(message.message_id().len(), MESSAGE_ID_LEN);
        assert_eq!(message.into_content(), content);
    }
}

#[test]
fn packet_sizes_match_the_specification() {
    let (alice, bob, _) = parties();
    let mut rng = TestRng::new(b"sizes");
    assert_eq!(SMALLEST_PACKET, 7795);
    assert_eq!(LARGEST_PACKET, 11891);
    assert_eq!(sealed(&alice, &bob, b"", &mut rng).len(), SMALLEST_PACKET);
    let largest = sealed(&alice, &bob, &[0; MAX_CONTENT_LEN], &mut rng);
    assert_eq!(largest.len(), LARGEST_PACKET);
    assert!(largest.len() <= MAX_PACKET_LEN);
}

#[test]
fn the_packet_is_addressed_to_the_recipient_id() {
    let (alice, bob, _) = parties();
    let packet = sealed(&alice, &bob, b"route", &mut TestRng::new(b"route"));
    let parsed = parse_packet(&packet).unwrap();
    assert_eq!(parsed.destination, bob.id().as_bytes());
    assert_eq!(parsed.encapsulation.len(), ENCAPSULATION_LEN);
}

#[test]
fn sealing_the_same_plaintext_twice_gives_two_different_packets() {
    let (alice, bob, _) = parties();
    let first = sealed(&alice, &bob, b"again", &mut TestRng::new(b"first"));
    let second = sealed(&alice, &bob, b"again", &mut TestRng::new(b"second"));

    // Same route; everything after the destination differs.
    let route = 1 + IDENTITY_ID_LEN;
    assert_eq!(&first[..route], &second[..route]);
    assert_ne!(&first[route..], &second[route..]);
    assert_ne!(first, second);

    let first_message = open(&bob, &first).unwrap();
    let second_message = open(&bob, &second).unwrap();
    assert_ne!(first_message.message_id(), second_message.message_id());
    assert_eq!(first_message.content(), second_message.content());
}

/// "Forwarded is not delivered" has a twin: "misrouted is not read". A packet
/// that reaches the wrong connection yields nothing, whoever opens it.
#[test]
fn only_the_addressee_can_open() {
    let (alice, bob, carol) = parties();
    let packet = sealed(&alice, &bob, b"for bob", &mut TestRng::new(b"addressed"));
    assert_eq!(open(&bob, &packet).unwrap().content(), b"for bob");
    assert_eq!(
        open(&alice, &packet).err(),
        Some(Error::OpenFailed),
        "the sender"
    );
    assert_eq!(
        open(&carol, &packet).err(),
        Some(Error::OpenFailed),
        "a stranger"
    );

    // Sealed to carol but sent on bob's route: the header refuses it before
    // any work is done, and carol herself refuses it for the same reason.
    let misrouted = sealed(
        &alice,
        &carol,
        b"for carol",
        &mut TestRng::new(b"misrouted"),
    );
    assert_eq!(open(&bob, &misrouted).err(), Some(Error::OpenFailed));
}

#[test]
fn every_field_of_the_packet_is_authenticated() {
    let (alice, bob, _) = parties();
    let packet = sealed(&alice, &bob, b"authenticated", &mut TestRng::new(b"tamper"));
    let last = packet.len() - 1;
    // version | destination | encapsulation (ML-KEM part, X25519 part) | ciphertext ... tag
    let positions = [
        0usize,
        1,
        16,
        32,
        33,
        34,
        600,
        PACKET_HEADER_LEN - 33,
        PACKET_HEADER_LEN - 32,
        PACKET_HEADER_LEN - 1,
        PACKET_HEADER_LEN,
        PACKET_HEADER_LEN + 1,
        4000,
        last - AEAD_TAG_LEN,
        last - AEAD_TAG_LEN + 1,
        last - 1,
        last,
    ];
    assert!(open(&bob, &packet).is_ok());
    for position in positions {
        for bit in [0u8, 7] {
            let mut tampered = packet.clone();
            tampered[position] ^= 1 << bit;
            assert_eq!(
                open(&bob, &tampered).err(),
                Some(Error::OpenFailed),
                "byte {position}, bit {bit}"
            );
        }
    }
}

#[test]
fn truncation_extension_and_wrong_version_are_refused() {
    let (alice, bob, _) = parties();
    let packet = sealed(&alice, &bob, b"shape", &mut TestRng::new(b"shape"));
    let length = packet.len();

    for cut in [
        0usize,
        1,
        IDENTITY_ID_LEN,
        PACKET_HEADER_LEN - 1,
        PACKET_HEADER_LEN,
        PACKET_HEADER_LEN + AEAD_TAG_LEN - 1,
        length / 2,
        length - DUAL_SIGNATURE_LEN,
        length - 1,
    ] {
        assert_eq!(
            open(&bob, &packet[..cut]).err(),
            Some(Error::OpenFailed),
            "cut at {cut}"
        );
    }
    let mut extended = packet.clone();
    extended.push(0);
    assert_eq!(open(&bob, &extended).err(), Some(Error::OpenFailed));

    for version in [0u8, 2, 0xff] {
        let mut tampered = packet.clone();
        tampered[0] = version;
        assert_eq!(open(&bob, &tampered).err(), Some(Error::OpenFailed));
    }

    // A ciphertext longer than any message could produce.
    let mut oversized = packet[..PACKET_HEADER_LEN].to_vec();
    oversized.extend_from_slice(&[0u8; MAX_CIPHERTEXT_LEN + 1]);
    assert_eq!(open(&bob, &oversized).err(), Some(Error::OpenFailed));
}

/// A payload assembled from parts the test picks, signed as `sender`.
fn payload(
    sender: &SecretIdentity,
    recipient_id: &[u8; IDENTITY_ID_LEN],
    message_id: &[u8; MESSAGE_ID_LEN],
    content: &[u8],
    rng: &mut TestRng,
) -> Vec<u8> {
    let signed = signed_bytes(
        sender.public(),
        &IdentityId::from_bytes(*recipient_id),
        message_id,
        content,
    )
    .unwrap();
    let signature = sign_dual(sender.ed25519(), sender.ml_dsa_65(), &signed, rng).unwrap();
    let mut payload = signed[MESSAGE_DOMAIN.len()..].to_vec();
    payload.extend_from_slice(&signature.to_bytes());
    payload
}

/// Encrypts a payload the way `seal` would, without asking it to build one.
fn encrypt(
    recipient: &SecretIdentity,
    destination: &IdentityId,
    payload: &[u8],
    rng: &mut TestRng,
) -> Vec<u8> {
    let kem_public = <<Suite as Kem>::PublicKey as Deserializable>::from_bytes(
        recipient.public().encryption_key(),
    )
    .unwrap();
    encrypt_payload(
        &kem_public,
        destination,
        payload,
        &mut FallibleRng::new(rng),
    )
    .unwrap()
}

/// The encryption and the transport can be perfect and a packet must still be
/// refused if what is inside does not verify.
#[test]
fn tampered_payloads_never_deliver_content() {
    let (alice, bob, carol) = parties();
    let mut rng = TestRng::new(b"payload");
    let content = b"hello";
    let message_id = [7u8; MESSAGE_ID_LEN];
    let good = payload(&alice, bob.id().as_bytes(), &message_id, content, &mut rng);
    let packet = encrypt(&bob, &bob.id(), &good, &mut rng);
    assert_eq!(open(&bob, &packet).unwrap().content(), content);

    // Offsets inside the payload.
    let length_at = PUBLIC_IDENTITY_LEN + IDENTITY_ID_LEN + MESSAGE_ID_LEN;
    let content_at = length_at + 4;
    let ed25519_at = content_at + content.len();
    let ml_dsa_at = ed25519_at + ED25519_SIGNATURE_LEN;
    assert_eq!(ml_dsa_at + ML_DSA_65_SIGNATURE_LEN, good.len());

    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut with = |name: &'static str, change: &dyn Fn(&mut Vec<u8>)| {
        let mut changed = good.clone();
        change(&mut changed);
        cases.push((name, changed));
    };

    with("ed25519 signature removed", &|p| {
        p[ed25519_at..ml_dsa_at].fill(0)
    });
    with("ml-dsa signature removed", &|p| p[ml_dsa_at..].fill(0));
    with("signatures in the wrong order", &|p| {
        let mut reordered = p[ml_dsa_at..].to_vec();
        reordered.extend_from_slice(&p[ed25519_at..ml_dsa_at]);
        p.truncate(ed25519_at);
        p.extend_from_slice(&reordered);
    });
    with("content changed after signing", &|p| p[content_at] ^= 1);
    with("message id changed after signing", &|p| {
        p[PUBLIC_IDENTITY_LEN + IDENTITY_ID_LEN] ^= 1
    });
    with("length one too large", &|p| p[length_at + 3] = 6);
    with("length one too small", &|p| p[length_at + 3] = 4);
    with("length is u32::MAX", &|p| {
        p[length_at..length_at + 4].fill(0xff)
    });
    with("length just above the limit", &|p| {
        p[length_at..length_at + 4].copy_from_slice(&((MAX_CONTENT_LEN as u32 + 1).to_be_bytes()))
    });
    with("trailing byte after the signatures", &|p| p.push(0));
    with("one byte short", &|p| {
        p.pop();
    });
    with("signatures cut short", &|p| {
        p.truncate(ml_dsa_at + ML_DSA_65_SIGNATURE_LEN / 2)
    });
    with("cut inside the sender identity", &|p| {
        p.truncate(PUBLIC_IDENTITY_LEN - 1)
    });
    with("only the sender identity", &|p| {
        p.truncate(PUBLIC_IDENTITY_LEN)
    });
    with("empty", &|p| p.clear());
    with("sender identity of unknown version", &|p| p[0] = 0);
    with("sender x-wing key changed", &|p| p[1 + 600] ^= 1);
    with("sender ed25519 key changed", &|p| {
        p[1 + XWING_PUBLIC_KEY_LEN] ^= 1
    });
    with("sender ml-dsa key changed", &|p| {
        p[1 + XWING_PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN] ^= 1
    });

    // Valid for someone else: signed for carol, delivered on bob's route.
    let for_carol = payload(
        &alice,
        carol.id().as_bytes(),
        &message_id,
        content,
        &mut rng,
    );
    cases.push(("inner recipient is not the addressee", for_carol));

    // Signatures are per message: another message's signatures do not transfer.
    let other = payload(&alice, bob.id().as_bytes(), &message_id, b"hells", &mut rng);
    let mut replayed = good.clone();
    replayed[ed25519_at..].copy_from_slice(&other[ed25519_at..]);
    cases.push(("signatures of another message", replayed));
    let other = payload(
        &alice,
        bob.id().as_bytes(),
        &[8u8; MESSAGE_ID_LEN],
        content,
        &mut rng,
    );
    let mut replayed = good.clone();
    replayed[ed25519_at..].copy_from_slice(&other[ed25519_at..]);
    cases.push(("signatures of another message id", replayed));

    assert_eq!(cases.len(), 22);
    for (name, changed) in &cases {
        let packet = encrypt(&bob, &bob.id(), changed, &mut rng);
        assert_eq!(open(&bob, &packet).err(), Some(Error::OpenFailed), "{name}");
    }
}

#[test]
fn a_replayed_packet_is_identical_so_the_application_can_drop_it() {
    // Core keeps no replay cache, by design: it reports the message id, and the
    // application is the one that remembers having seen it.
    let (alice, bob, _) = parties();
    let packet = sealed(&alice, &bob, b"once", &mut TestRng::new(b"replay"));
    let first = open(&bob, &packet).unwrap();
    let second = open(&bob, &packet).unwrap();
    assert_eq!(first.sender_id(), second.sender_id());
    assert_eq!(first.message_id(), second.message_id());
    assert_eq!(first.content(), second.content());
}

#[test]
fn a_recipient_with_an_invalid_mlkem_key_cannot_be_sealed_to() {
    // ML-KEM-768 packs t1 into 12-bit fields; 4095 is above the modulus. The
    // structural parse has no KEM, so it accepts; sealing must not.
    let (alice, bob, _) = parties();
    let mut bytes = *bob.public().as_bytes();
    bytes[1 + 32] = 0xff;
    bytes[1 + 33] = 0xff;
    let invalid = PublicIdentity::from_bytes(&bytes).unwrap();
    assert_ne!(identity_id(&invalid), bob.id());
    assert_eq!(
        seal(&alice, &invalid, b"hi", &mut TestRng::new(b"invalid")),
        Err(Error::InvalidKey)
    );
}

#[test]
fn a_ciphertext_with_no_classical_contribution_is_refused() {
    // An all-zero X25519 half of the encapsulation yields an all-zero classical
    // shared secret. The X-Wing variant kard uses refuses to decapsulate that
    // rather than quietly relying on the ML-KEM half alone.
    let (alice, bob, _) = parties();
    let packet = sealed(
        &alice,
        &bob,
        b"contributory",
        &mut TestRng::new(b"contributory"),
    );
    let parsed = parse_packet(&packet).unwrap();
    let decap = |ciphertext: &[u8; ENCAPSULATION_LEN]| {
        let encapsulated =
            <<Suite as Kem>::EncappedKey as Deserializable>::from_bytes(ciphertext).unwrap();
        <Suite as Kem>::decap(bob.kem(), None, &encapsulated)
    };
    assert!(decap(parsed.encapsulation).is_ok());

    let mut non_contributory = *parsed.encapsulation;
    non_contributory[ENCAPSULATION_LEN - 32..].fill(0);
    assert!(matches!(
        decap(&non_contributory),
        Err(hpke::HpkeError::DecapError)
    ));

    let mut tampered = packet.clone();
    tampered[PACKET_HEADER_LEN - ENCAPSULATION_LEN..PACKET_HEADER_LEN]
        .copy_from_slice(&non_contributory);
    assert_eq!(open(&bob, &tampered).err(), Some(Error::OpenFailed));
}

#[test]
fn too_large_plaintexts_are_refused() {
    let (alice, bob, _) = parties();
    assert!(
        seal(
            &alice,
            bob.public(),
            &[0; MAX_CONTENT_LEN],
            &mut TestRng::new(b"max")
        )
        .is_ok()
    );
    assert_eq!(
        seal(
            &alice,
            bob.public(),
            &[0; MAX_CONTENT_LEN + 1],
            &mut TestRng::new(b"too big")
        ),
        Err(Error::TooLarge)
    );
}

#[test]
fn a_failed_random_source_never_produces_a_packet() {
    let (alice, bob, _) = parties();
    let plaintext = b"random";
    assert_eq!(
        seal(&alice, bob.public(), plaintext, &mut FailingRng),
        Err(Error::Randomness)
    );

    // Find how many draws a seal needs; every earlier failure must be caught.
    let draws_needed = (0..64)
        .find(|ok_draws| {
            seal(
                &alice,
                bob.public(),
                plaintext,
                &mut FlakyRng {
                    ok_draws: *ok_draws,
                },
            )
            .is_ok()
        })
        .expect("a seal succeeds once the source stops failing");
    assert!(draws_needed >= 3, "message id, ML-DSA seed, encapsulation");
    for ok_draws in 0..draws_needed {
        assert_eq!(
            seal(&alice, bob.public(), plaintext, &mut FlakyRng { ok_draws }).err(),
            Some(Error::Randomness),
            "source died after {ok_draws} draws"
        );
    }
}

#[test]
fn arbitrary_input_never_panics_or_delivers() {
    let (alice, bob, _) = parties();
    let mut rng = TestRng::new(b"fuzz");
    let real = sealed(&alice, &bob, b"baseline", &mut rng);

    let mut buffer = vec![0u8; MAX_PACKET_LEN + 32];
    for i in 0..3000u32 {
        // Concentrate on the sizes at which parsing could go wrong.
        let length = match i % 5 {
            0 => i % 70,
            1 => 1100 + i % 100,
            2 => 7700 + i % 200,
            3 => 11800 + i % 300,
            _ => i * 11 % buffer.len() as u32,
        } as usize;
        scramble(b"random packet", &mut buffer[..length.min(96)]);
        assert_eq!(open(&bob, &buffer[..length]).err(), Some(Error::OpenFailed));
    }

    // The real packet with 1 to 8 bytes changed anywhere, header included.
    let mut positions = [0u8; 32];
    for i in 0..64u32 {
        let mut tampered = real.clone();
        scramble(b"positions", &mut positions);
        for group in positions.chunks(4).take(1 + i as usize % 8) {
            let at = u32::from_le_bytes(group.try_into().unwrap()) as usize % tampered.len();
            // Always a change, never a wrap back to the original byte.
            tampered[at] = tampered[at].wrapping_add(1 + at as u8 % 255);
        }
        assert_ne!(tampered, real);
        assert_eq!(
            open(&bob, &tampered).err(),
            Some(Error::OpenFailed),
            "case {i}"
        );
    }
}
