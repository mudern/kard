//! The outer packet: the only part a relay is allowed to read.

use crate::error::Error;
use crate::identity::{IDENTITY_ID_LEN, PUBLIC_IDENTITY_LEN};
use crate::sig::DUAL_SIGNATURE_LEN;

/// The only packet version this version understands. It fixes the cipher suite.
pub const PACKET_VERSION: u8 = 1;
/// X-Wing ciphertext: ML-KEM-768 (1088 B) followed by X25519 (32 B).
pub const ENCAPSULATION_LEN: usize = 1120;
/// ChaCha20-Poly1305 tag, appended to the ciphertext.
pub const AEAD_TAG_LEN: usize = 16;
/// `version | destination | encapsulation`
pub const PACKET_HEADER_LEN: usize = 1 + IDENTITY_ID_LEN + ENCAPSULATION_LEN;
/// Largest application plaintext in one packet.
pub const MAX_CONTENT_LEN: usize = 4096;
/// Largest complete packet.
pub const MAX_PACKET_LEN: usize = 16 * 1024;
/// Random, unique per message; what the receiver's replay cache is keyed on.
pub const MESSAGE_ID_LEN: usize = 16;

/// Everything in the decrypted payload except the content.
pub const PAYLOAD_OVERHEAD_LEN: usize =
    PUBLIC_IDENTITY_LEN + IDENTITY_ID_LEN + MESSAGE_ID_LEN + 4 + DUAL_SIGNATURE_LEN;
/// Largest `ciphertext` field: payload of a maximum message plus the AEAD tag.
pub const MAX_CIPHERTEXT_LEN: usize = PAYLOAD_OVERHEAD_LEN + MAX_CONTENT_LEN + AEAD_TAG_LEN;

const _: () = assert!(MAX_PACKET_LEN >= PACKET_HEADER_LEN + MAX_CIPHERTEXT_LEN);

/// A packet split into its header fields, before any decryption.
#[derive(Clone, Copy, Debug)]
pub struct Packet<'a> {
    /// Always [`PACKET_VERSION`]; [`parse_packet`] rejects anything else.
    pub version: u8,
    /// The [`IdentityId`](crate::identity::IdentityId) the packet is routed to.
    pub destination: &'a [u8; IDENTITY_ID_LEN],
    /// X-Wing ciphertext, opaque to everyone but the recipient.
    pub encapsulation: &'a [u8; ENCAPSULATION_LEN],
    /// Ciphertext of the payload followed by the 16 B AEAD tag.
    pub ciphertext: &'a [u8],
}

/// Checks version, lengths and field boundaries without touching the payload.
///
/// The relay needs no more than this, and a recipient runs it before spending
/// anything on decapsulation.
pub fn parse_packet(bytes: &[u8]) -> Result<Packet<'_>, Error> {
    if bytes.len() > MAX_PACKET_LEN {
        return Err(Error::TooLarge);
    }
    let (&version, rest) = bytes.split_first().ok_or(Error::Malformed)?;
    if version != PACKET_VERSION {
        return Err(Error::Malformed);
    }
    let (destination, rest) = rest
        .split_first_chunk::<IDENTITY_ID_LEN>()
        .ok_or(Error::Malformed)?;
    let (encapsulation, ciphertext) = rest
        .split_first_chunk::<ENCAPSULATION_LEN>()
        .ok_or(Error::Malformed)?;
    // Even an empty message has a multi-kilobyte payload, so the bare tag is
    // the smallest ciphertext that could possibly be well-formed.
    if ciphertext.len() < AEAD_TAG_LEN || ciphertext.len() > MAX_CIPHERTEXT_LEN {
        return Err(Error::Malformed);
    }
    Ok(Packet {
        version,
        destination,
        encapsulation,
        ciphertext,
    })
}

#[cfg(test)]
#[path = "packet_tests.rs"]
mod tests;
