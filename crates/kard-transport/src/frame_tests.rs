//! Unit tests for [`crate::frame`].

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use super::*;
use crate::test_support::{XorShift64, destination, identity, packet};
use kard_core::{
    DUAL_SIGNATURE_LEN, MAX_CIPHERTEXT_LEN, MAX_PACKET_LEN, PACKET_HEADER_LEN, PACKET_VERSION,
    PUBLIC_IDENTITY_LEN,
};

/// The largest packet kard-core's rules accept.
fn largest_packet() -> Vec<u8> {
    packet(&destination(0x1a26), MAX_CIPHERTEXT_LEN)
}

fn encoded(frame: &Frame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    frame.encode(&mut out);
    out
}

#[test]
fn constants_match_the_specification() {
    assert_eq!(SUBPROTOCOL, "kard-relay.v1");
    assert_eq!(RELAY_PATH, "/v1/ws");
    assert_eq!(REQUEST_ID_LEN, 8);
    // "控制帧同样限制在 16 KiB + 固定头部".
    assert_eq!(MAX_FRAME_LEN, 16 * 1024 + 9);

    assert_eq!(FrameType::Hello as u8, 0x01);
    assert_eq!(FrameType::Challenge as u8, 0x02);
    assert_eq!(FrameType::Auth as u8, 0x03);
    assert_eq!(FrameType::AuthOk as u8, 0x04);
    assert_eq!(FrameType::Send as u8, 0x10);
    assert_eq!(FrameType::Status as u8, 0x11);
    assert_eq!(FrameType::Data as u8, 0x12);

    assert_eq!(StatusCode::Forwarded as u8, 0);
    assert_eq!(StatusCode::Unreachable as u8, 1);
    assert_eq!(StatusCode::Congested as u8, 2);
}

#[test]
fn every_defined_close_code_has_a_reason() {
    let mut code = close_code::MALFORMED;
    while code <= close_code::UNAVAILABLE {
        assert!(!close_code::reason(code).is_empty(), "code {code}");
        assert!(
            (4000..5000).contains(&code),
            "must be in the application range"
        );
        code += 1;
    }
    assert_eq!(close_code::UNAVAILABLE, 4008);
    assert_eq!(close_code::reason(1000), "");
    assert_eq!(close_code::reason(4999), "");
}

#[test]
fn hello_is_the_type_byte_then_the_canonical_identity() {
    let public = identity(1);
    let bytes = encoded(&Frame::Hello(public.clone()));
    assert_eq!(bytes.len(), 1 + PUBLIC_IDENTITY_LEN);
    assert_eq!(bytes[0], 0x01);
    assert_eq!(&bytes[1..], public.as_bytes());
    assert_eq!(Frame::decode(&bytes).unwrap(), Frame::Hello(public));
}

#[test]
fn challenge_is_the_type_byte_then_32_bytes() {
    let mut nonce = [0u8; CHALLENGE_NONCE_LEN];
    XorShift64::new(2).fill(&mut nonce);
    let bytes = encoded(&Frame::Challenge(nonce));
    assert_eq!(bytes.len(), 1 + CHALLENGE_NONCE_LEN);
    assert_eq!(bytes[0], 0x02);
    assert_eq!(&bytes[1..], &nonce);
    assert_eq!(Frame::decode(&bytes).unwrap(), Frame::Challenge(nonce));
}

#[test]
fn auth_is_the_type_byte_then_both_signatures() {
    let mut body = vec![0u8; DUAL_SIGNATURE_LEN];
    XorShift64::new(3).fill(&mut body);
    let proof = BindProof::from_bytes(&body).unwrap();
    let bytes = encoded(&Frame::Auth(proof));
    assert_eq!(bytes.len(), 1 + DUAL_SIGNATURE_LEN);
    assert_eq!(bytes[0], 0x03);
    assert_eq!(&bytes[1..], &body);
    assert_eq!(Frame::decode(&bytes).unwrap(), Frame::Auth(proof));
}

#[test]
fn auth_ok_is_a_single_byte() {
    assert_eq!(encoded(&Frame::AuthOk), [0x04]);
    assert_eq!(Frame::decode(&[0x04]).unwrap(), Frame::AuthOk);
}

#[test]
fn send_is_type_request_id_then_packet() {
    let dest = destination(4);
    let body = packet(&dest, 300);
    let bytes = encoded(&Frame::Send {
        request_id: 0x0102_0304_0506_0708,
        packet: &body,
    });
    assert_eq!(bytes.len(), 1 + 8 + body.len());
    assert_eq!(bytes[0], 0x10);
    // Big-endian.
    assert_eq!(
        &bytes[1..9],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
    );
    // The packet is forwarded byte for byte.
    assert_eq!(&bytes[9..], &body);
    assert_eq!(
        Frame::decode(&bytes).unwrap(),
        Frame::Send {
            request_id: 0x0102_0304_0506_0708,
            packet: &body
        }
    );
}

#[test]
fn request_ids_cover_the_whole_range() {
    let body = packet(&destination(5), 100);
    for request_id in [0, 1, 255, 0x0102_0304_0506_0708, u64::MAX] {
        let bytes = encoded(&Frame::Send {
            request_id,
            packet: &body,
        });
        assert_eq!(
            Frame::decode(&bytes).unwrap(),
            Frame::Send {
                request_id,
                packet: &body
            }
        );
    }
}

#[test]
fn status_is_type_request_id_then_status_code() {
    let bytes = encoded(&Frame::Status {
        request_id: 0x0102_0304_0506_0708,
        status: StatusCode::Congested,
    });
    assert_eq!(bytes.len(), 10);
    assert_eq!(bytes[0], 0x11);
    assert_eq!(
        &bytes[1..9],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
    );
    assert_eq!(bytes[9], 2);
    for status in [
        StatusCode::Forwarded,
        StatusCode::Unreachable,
        StatusCode::Congested,
    ] {
        let frame = Frame::Status {
            request_id: 7,
            status,
        };
        assert_eq!(Frame::decode(&encoded(&frame)).unwrap(), frame);
    }
}

#[test]
fn data_is_the_type_byte_then_the_packet() {
    let body = packet(&destination(6), 400);
    let bytes = encoded(&Frame::Data(&body));
    assert_eq!(bytes.len(), 1 + body.len());
    assert_eq!(bytes[0], 0x12);
    assert_eq!(&bytes[1..], &body);
    assert_eq!(Frame::decode(&bytes).unwrap(), Frame::Data(&body));
}

#[test]
fn the_largest_packet_kard_seals_fits_and_one_more_byte_does_not() {
    let body = largest_packet();
    // A 4096-byte message: header, 10738 bytes of ciphertext.
    assert_eq!(body.len(), PACKET_HEADER_LEN + MAX_CIPHERTEXT_LEN);
    assert!(body.len() < MAX_PACKET_LEN);
    let bytes = encoded(&Frame::Send {
        request_id: 1,
        packet: &body,
    });
    assert!(matches!(
        Frame::decode(&bytes).unwrap(),
        Frame::Send { packet, .. } if packet == body
    ));
    let data = encoded(&Frame::Data(&body));
    assert!(matches!(Frame::decode(&data).unwrap(), Frame::Data(p) if p == body));

    // One more ciphertext byte is no longer a packet the relay forwards.
    let mut over = body.clone();
    over.push(0);
    assert_eq!(
        Frame::decode(&encoded(&Frame::Data(&over))).err(),
        Some(Error::Protocol("malformed packet"))
    );
}

#[test]
fn a_frame_at_the_16_kib_limit_is_a_packet_that_is_too_large() {
    // The frame limit itself is 16 KiB plus a fixed header. A SEND there is
    // exactly MAX_FRAME_LEN bytes, which is a legal *frame* length around a
    // packet whose ciphertext is far beyond what a sealed message produces.
    let mut packet = vec![0u8; MAX_PACKET_LEN];
    packet[0] = PACKET_VERSION;
    let frame = encoded(&Frame::Send {
        request_id: u64::MAX,
        packet: &packet,
    });
    assert_eq!(frame.len(), MAX_FRAME_LEN);
    assert_eq!(
        Frame::decode(&frame).err(),
        Some(Error::Protocol("malformed packet"))
    );
    // DATA has no request id, so the same packet is a shorter frame: also a
    // malformed packet, not an oversized frame.
    let frame = encoded(&Frame::Data(&packet));
    assert_eq!(frame.len(), MAX_FRAME_LEN - 8);
    assert_eq!(
        Frame::decode(&frame).err(),
        Some(Error::Protocol("malformed packet"))
    );
}

#[test]
fn every_frame_is_at_most_max_frame_len() {
    let body = largest_packet();
    let biggest = [
        encoded(&Frame::Hello(identity(8))),
        encoded(&Frame::Challenge([0xff; CHALLENGE_NONCE_LEN])),
        encoded(&Frame::Auth(
            BindProof::from_bytes(&[0xff; DUAL_SIGNATURE_LEN]).unwrap(),
        )),
        encoded(&Frame::AuthOk),
        encoded(&Frame::Send {
            request_id: u64::MAX,
            packet: &body,
        }),
        encoded(&Frame::Status {
            request_id: u64::MAX,
            status: StatusCode::Congested,
        }),
        encoded(&Frame::Data(&body)),
    ];
    for bytes in &biggest {
        assert!(bytes.len() <= MAX_FRAME_LEN, "{} bytes", bytes.len());
    }
    // HELLO and AUTH are the two largest fixed-size frames; both are far
    // below the message-size limit the client sets.
    assert_eq!(biggest[0].len(), 1 + PUBLIC_IDENTITY_LEN);
    assert_eq!(biggest[2].len(), 1 + DUAL_SIGNATURE_LEN);
}

#[test]
fn empty_and_unknown_frames_are_refused() {
    assert_eq!(
        Frame::decode(&[]).err(),
        Some(Error::Protocol("empty frame"))
    );
    for kind in [0x00, 0x05, 0x06, 0x0f, 0x13, 0x7f, 0x80, 0xff] {
        for len in [0usize, 1, 9, 33, PUBLIC_IDENTITY_LEN] {
            let mut bytes = vec![kind; 1 + len];
            bytes[0] = kind;
            assert_eq!(
                Frame::decode(&bytes).err(),
                Some(Error::Protocol("unknown frame type")),
                "type {kind:#x}, body {len}"
            );
        }
    }
}

#[test]
fn hello_must_be_exactly_one_valid_identity() {
    let public = identity(9);
    let mut bytes = encoded(&Frame::Hello(public.clone()));

    for cut in [0usize, 1, 2, 100, PUBLIC_IDENTITY_LEN - 1] {
        let mut short = vec![0x01];
        short.extend_from_slice(&bytes[1..1 + cut]);
        assert_eq!(
            Frame::decode(&short).err(),
            Some(Error::Protocol("malformed frame")),
            "{cut} bytes of identity"
        );
    }
    bytes.push(0);
    assert_eq!(
        Frame::decode(&bytes).err(),
        Some(Error::Protocol("malformed frame")),
        "trailing byte"
    );
    bytes.pop();

    // Wrong identity version.
    bytes[1] = 2;
    assert_eq!(
        Frame::decode(&bytes).err(),
        Some(Error::Protocol("malformed frame"))
    );
    bytes[1] = 0;
    assert!(Frame::decode(&bytes).is_err());
}

#[test]
fn challenge_must_be_exactly_32_bytes() {
    for len in [0usize, 1, 31, 33, 64] {
        let bytes = vec![0x02; 1 + len];
        assert_eq!(
            Frame::decode(&bytes).err(),
            Some(Error::Protocol("malformed frame")),
            "{len} bytes of nonce"
        );
    }
}

#[test]
fn auth_must_be_exactly_both_signatures() {
    for len in [0usize, 64, DUAL_SIGNATURE_LEN - 1, DUAL_SIGNATURE_LEN + 1] {
        let bytes = vec![0x03; 1 + len];
        assert_eq!(
            Frame::decode(&bytes).err(),
            Some(Error::Protocol("malformed frame")),
            "{len} bytes of proof"
        );
    }
    let mut bytes = vec![0x03; 1 + DUAL_SIGNATURE_LEN];
    bytes.push(0);
    assert_eq!(
        Frame::decode(&bytes).err(),
        Some(Error::Protocol("malformed frame")),
        "trailing byte"
    );
}

#[test]
fn auth_ok_takes_no_body() {
    let bytes = [0x04, 0x00];
    assert_eq!(
        Frame::decode(&bytes).err(),
        Some(Error::Protocol("malformed frame"))
    );
}

#[test]
fn send_needs_a_request_id_and_a_whole_packet() {
    let dest = destination(10);
    let body = packet(&dest, 100);
    for header_len in 0..8 {
        let mut frame = vec![0x10];
        frame.extend_from_slice(&vec![0u8; header_len]);
        assert_eq!(
            Frame::decode(&frame).err(),
            Some(Error::Protocol("malformed frame")),
            "{header_len} bytes of request id"
        );
    }
    let mut frame = vec![0x10];
    frame.extend_from_slice(&1u64.to_be_bytes());
    for packet_len in [0usize, 1, 16, 32, 33, PACKET_HEADER_LEN - 1] {
        let mut short = frame.clone();
        short.extend_from_slice(&body[..packet_len]);
        assert_eq!(
            Frame::decode(&short).err(),
            Some(Error::Protocol("malformed packet")),
            "{packet_len} bytes of packet"
        );
    }
    // A ciphertext shorter than the AEAD tag cannot be a packet.
    let mut tagless = frame.clone();
    tagless.extend_from_slice(&body[..PACKET_HEADER_LEN + 15]);
    assert!(Frame::decode(&tagless).is_err());
}

#[test]
fn status_must_be_nine_bytes_with_a_known_code() {
    for len in [0usize, 1, 8, 10, 11] {
        let bytes = vec![0x11; 1 + len];
        assert_eq!(
            Frame::decode(&bytes).err(),
            Some(Error::Protocol("malformed frame")),
            "{len} bytes of status body"
        );
    }
    for code in [3u8, 4, 0x10, 0x7f, 0x80, 0xff] {
        let mut bytes = vec![0x11];
        bytes.extend_from_slice(&1u64.to_be_bytes());
        bytes.push(code);
        assert_eq!(
            Frame::decode(&bytes).err(),
            Some(Error::Protocol("unknown status code")),
            "status {code}"
        );
    }
}

#[test]
fn oversized_frames_are_refused_before_any_parsing() {
    let mut bytes = vec![0u8; MAX_FRAME_LEN + 1];
    for kind in [0x01, 0x03, 0x10, 0x12] {
        bytes[0] = kind;
        assert_eq!(
            Frame::decode(&bytes).err(),
            Some(Error::Protocol("frame too large")),
            "type {kind:#x}"
        );
    }
}

/// Whatever `decode` accepts must be consistent with what it was given.
fn assert_well_formed(bytes: &[u8], frame: &Frame<'_>) {
    match frame {
        Frame::Hello(public) => {
            assert_eq!(bytes.len(), 1 + PUBLIC_IDENTITY_LEN);
            assert_eq!(&bytes[1..], public.as_bytes());
        }
        Frame::Challenge(nonce) => assert_eq!(&bytes[1..], &nonce[..]),
        Frame::Auth(proof) => assert_eq!(&bytes[1..], &proof.to_bytes()),
        Frame::AuthOk => assert_eq!(bytes, [0x04]),
        Frame::Send { request_id, packet } => {
            assert_eq!(bytes.len(), 1 + 8 + packet.len());
            assert_eq!(&bytes[1..9], &request_id.to_be_bytes());
            assert_eq!(&bytes[9..], *packet);
            assert!(packet.len() <= MAX_PACKET_LEN);
        }
        Frame::Status { request_id, status } => {
            assert_eq!(bytes.len(), 10);
            assert_eq!(&bytes[1..9], &request_id.to_be_bytes());
            assert_eq!(bytes[9], *status as u8);
        }
        Frame::Data(packet) => {
            assert_eq!(&bytes[1..], *packet);
            assert!(packet.len() <= MAX_PACKET_LEN);
        }
    }
}

#[test]
fn arbitrary_input_never_panics() {
    let mut rng = XorShift64::new(0x6b61_7264);
    let mut buffer = vec![0u8; MAX_FRAME_LEN + 16];
    let mut accepted = 0usize;
    for i in 0..40_000u64 {
        // Concentrate on the boundaries of every frame layout.
        let length = match i % 8 {
            0 => i % 40,
            1 => (PUBLIC_IDENTITY_LEN - 3) as u64 + i % 8,
            2 => (DUAL_SIGNATURE_LEN - 2) as u64 + i % 8,
            3 => (PACKET_HEADER_LEN - 4) as u64 + i % 24,
            4 => (MAX_FRAME_LEN - 4) as u64 + i % 12,
            5 => 9 + i % 12,
            6 => (i * 13) % buffer.len() as u64,
            _ => 1160 + i % 3000,
        } as usize;
        let length = length.min(buffer.len());
        // Only the head matters to the parser; the middle keeps old bytes.
        rng.fill(&mut buffer[..length.min(96)]);
        // Every third input is nudged towards one frame layout (DATA with a
        // version-1 packet), so that the loop also reaches the accepting path.
        if i % 3 == 0 && length >= 2 {
            buffer[0] = 0x12;
            buffer[1] = PACKET_VERSION;
        }
        if let Ok(frame) = Frame::decode(&buffer[..length]) {
            assert_well_formed(&buffer[..length], &frame);
            assert_eq!(encoded(&frame), &buffer[..length]);
            accepted += 1;
        }
    }
    // If nothing was ever accepted, the loop only ever tested the first few
    // lines of `decode`.
    assert!(accepted > 100, "only {accepted} inputs decoded");
}

#[test]
fn a_single_bit_in_the_type_byte_of_a_fixed_frame_is_always_refused() {
    let fixed = [
        encoded(&Frame::Hello(identity(12))),
        encoded(&Frame::Challenge([9; CHALLENGE_NONCE_LEN])),
        encoded(&Frame::Auth(
            BindProof::from_bytes(&[5; DUAL_SIGNATURE_LEN]).unwrap(),
        )),
        encoded(&Frame::AuthOk),
        encoded(&Frame::Status {
            request_id: 42,
            status: StatusCode::Unreachable,
        }),
    ];
    for base in &fixed {
        assert!(Frame::decode(base).is_ok());
        for bit in 0..8 {
            let mut bytes = base.clone();
            bytes[0] ^= 1 << bit;
            assert!(
                Frame::decode(&bytes).is_err(),
                "type {:#x} with a {}-byte body",
                bytes[0],
                bytes.len() - 1
            );
        }
    }
}

#[test]
fn mutated_frames_decode_consistently_or_are_refused() {
    let dest = destination(11);
    let small = packet(&dest, 100);
    let large = largest_packet();
    let valid = [
        encoded(&Frame::Hello(identity(11))),
        encoded(&Frame::Challenge([9; CHALLENGE_NONCE_LEN])),
        encoded(&Frame::Auth(
            BindProof::from_bytes(&[5; DUAL_SIGNATURE_LEN]).unwrap(),
        )),
        encoded(&Frame::AuthOk),
        encoded(&Frame::Send {
            request_id: 42,
            packet: &small,
        }),
        encoded(&Frame::Send {
            request_id: 42,
            packet: &large,
        }),
        encoded(&Frame::Status {
            request_id: 42,
            status: StatusCode::Unreachable,
        }),
        encoded(&Frame::Data(&large)),
    ];
    let mut rng = XorShift64::new(0x666c_6970);
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    for base in &valid {
        assert!(Frame::decode(base).is_ok());
        for round in 0..3000 {
            let mut bytes = base.clone();
            // One bit in the head, where type, version and length live.
            let head = 80.min(bytes.len());
            let at = rng.below(head);
            bytes[at] ^= 1 << rng.below(8);
            // Every other round, also whole bytes anywhere in the frame.
            if round % 2 == 0 {
                for _ in 0..=rng.below(4) {
                    let at = rng.below(bytes.len());
                    bytes[at] ^= rng.next_u64() as u8;
                }
            }
            match Frame::decode(&bytes) {
                Ok(frame) => {
                    assert_well_formed(&bytes, &frame);
                    assert_eq!(encoded(&frame), bytes);
                    accepted += 1;
                }
                Err(_) => rejected += 1,
            }
        }
    }
    // Bytes the codec treats as opaque (nonces, signatures, ciphertext) may
    // change freely; the structured fields may not. Both paths must be
    // exercised heavily, or the test proves little.
    assert!(accepted > 5_000, "accepted {accepted}");
    assert!(rejected > 2_000, "rejected {rejected}");
}
