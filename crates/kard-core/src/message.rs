//! Sealing and opening packets.
//!
//! One packet, one HPKE context. The payload carries the sender's full public
//! identity, the recipient's id, a fresh message id, the content and both
//! signatures; all of it is encrypted before it leaves the sender.

use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use rand_core::{TryCryptoRng, TryRng};
use zeroize::Zeroizing;

use crate::error::Error;
use crate::identity::{
    IDENTITY_ID_LEN, IdentityId, PUBLIC_IDENTITY_LEN, PublicIdentity, identity_id,
};
use crate::packet::{
    MAX_CONTENT_LEN, MAX_PACKET_LEN, MESSAGE_ID_LEN, PACKET_HEADER_LEN, PACKET_VERSION,
    parse_packet,
};
use crate::rng::FallibleRng;
use crate::secret::{SecretIdentity, Suite};
use crate::sig::{DualSignature, sign_dual, verify_dual};

type Aead = hpke::aead::ChaCha20Poly1305;
type Kdf = hpke::kdf::HkdfSha256;

const HPKE_INFO: &[u8] = b"kard/hpke/v1\0";
pub(crate) const MESSAGE_DOMAIN: &[u8] = b"kard/message/v1\0";
/// `sender | recipient id | message id | content length`: what the content is
/// bound to, and what both signatures cover together with the content.
const SIGNED_PREFIX_LEN: usize = PUBLIC_IDENTITY_LEN + IDENTITY_ID_LEN + MESSAGE_ID_LEN + 4;
/// `version | destination`
const AAD_LEN: usize = PACKET_HEADER_LEN - crate::packet::ENCAPSULATION_LEN;

/// What the recipient learns from a packet, and only after both signatures verified.
pub struct VerifiedMessage {
    sender: PublicIdentity,
    message_id: [u8; MESSAGE_ID_LEN],
    content: Vec<u8>,
}

impl VerifiedMessage {
    /// The identity the sender claims, proven by its two signatures. Whether it
    /// belongs to a known contact is for the application to decide.
    pub fn sender(&self) -> &PublicIdentity {
        &self.sender
    }

    /// [`Self::sender`]'s id, the key the application shows and caches by.
    pub fn sender_id(&self) -> IdentityId {
        identity_id(&self.sender)
    }

    /// Key for the receiver's replay cache.
    pub fn message_id(&self) -> &[u8; MESSAGE_ID_LEN] {
        &self.message_id
    }

    /// The application plaintext. Verified, but not yet known to be text or
    /// safe to print: that is the application's call.
    pub fn content(&self) -> &[u8] {
        &self.content
    }

    /// Takes the content out, leaving nothing behind to be cleared later.
    pub fn into_content(self) -> Vec<u8> {
        self.content
    }
}

/// The bytes both signatures cover: the domain label, then everything that
/// binds the content to this sender, this recipient and this message.
fn signed_bytes(
    sender: &PublicIdentity,
    destination: &IdentityId,
    message_id: &[u8; MESSAGE_ID_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut signed = Vec::with_capacity(MESSAGE_DOMAIN.len() + SIGNED_PREFIX_LEN + plaintext.len());
    signed.extend_from_slice(MESSAGE_DOMAIN);
    signed.extend_from_slice(sender.as_bytes());
    signed.extend_from_slice(destination.as_bytes());
    signed.extend_from_slice(message_id);
    signed.extend_from_slice(
        &u32::try_from(plaintext.len())
            .map_err(|_| Error::TooLarge)?
            .to_be_bytes(),
    );
    signed.extend_from_slice(plaintext);
    Ok(signed)
}

/// Encrypts an already formed payload to the recipient's X-Wing key with one
/// fresh HPKE context, and puts the packet header in front.
fn encrypt_payload<R: TryRng + ?Sized>(
    kem_public: &<Suite as Kem>::PublicKey,
    destination: &IdentityId,
    payload: &[u8],
    rng: &mut FallibleRng<'_, R>,
) -> Result<Vec<u8>, Error> {
    let (encapsulation, ciphertext) = hpke::single_shot_seal_with_rng::<Aead, Kdf, Suite>(
        &OpModeS::Base,
        kem_public,
        HPKE_INFO,
        payload,
        &authenticated_data(destination),
        rng,
    )
    .map_err(|_| Error::OperationFailed)?;
    // Checked here, so no packet may leave without the encapsulation having
    // used complete randomness.
    rng.check()?;

    let mut packet = Vec::with_capacity(PACKET_HEADER_LEN + ciphertext.len());
    packet.push(PACKET_VERSION);
    packet.extend_from_slice(destination.as_bytes());
    packet.extend_from_slice(&encapsulation.to_bytes());
    packet.extend_from_slice(&ciphertext);
    if packet.len() > MAX_PACKET_LEN {
        // Unreachable while the content limit holds. Kept so that the limit on
        // outgoing packets is enforced where the packet is built, not only
        // where it is parsed.
        return Err(Error::TooLarge);
    }
    Ok(packet)
}

/// Encrypts `plaintext` to `recipient` and signs it as `sender`.
///
/// Returns the complete packet, to be sent with destination
/// `identity_id(recipient)`.
pub fn seal(
    sender: &SecretIdentity,
    recipient: &PublicIdentity,
    plaintext: &[u8],
    rng: &mut impl TryCryptoRng,
) -> Result<Vec<u8>, Error> {
    if plaintext.len() > MAX_CONTENT_LEN {
        return Err(Error::TooLarge);
    }
    let destination = identity_id(recipient);

    // Each stage wraps the source on its own and checks it afterwards, so a
    // failure is caught before anything built from it is used.
    let message_id = {
        let mut rng = FallibleRng::new(rng);
        let mut message_id = [0u8; MESSAGE_ID_LEN];
        rng.try_fill_bytes(&mut message_id)
            .map_err(|_| Error::Randomness)?;
        rng.check()?;
        message_id
    };

    let mut signed = Zeroizing::new(signed_bytes(
        sender.public(),
        &destination,
        &message_id,
        plaintext,
    )?);
    let signature = sign_dual(sender.ed25519(), sender.ml_dsa_65(), &signed, rng)?;

    // The payload is the signed bytes without their domain label, then both signatures.
    let mut payload = Zeroizing::new(signed.split_off(MESSAGE_DOMAIN.len()));
    payload.extend_from_slice(&signature.to_bytes());

    // This is where the recipient's X-Wing key gets its encapsulation-key check.
    let kem_public =
        <<Suite as Kem>::PublicKey as Deserializable>::from_bytes(recipient.encryption_key())
            .map_err(|_| Error::InvalidKey)?;
    let mut rng = FallibleRng::new(rng);
    encrypt_payload(&kem_public, &destination, &payload, &mut rng)
}

/// Decrypts and authenticates one packet addressed to `recipient`.
///
/// Every failure is the same [`Error::OpenFailed`]: nothing about *why* a packet
/// was rejected leaves this function.
pub fn open(recipient: &SecretIdentity, packet: &[u8]) -> Result<VerifiedMessage, Error> {
    decrypt(recipient, packet).map_err(|_| Error::OpenFailed)
}

fn decrypt(recipient: &SecretIdentity, packet: &[u8]) -> Result<VerifiedMessage, Error> {
    let packet = parse_packet(packet)?;
    let own_id = recipient.id();
    // The destination is public, so rejecting before the costly decapsulation
    // tells an observer nothing it cannot already read from the packet.
    if packet.destination != own_id.as_bytes() {
        return Err(Error::OpenFailed);
    }
    let encapsulation =
        <<Suite as Kem>::EncappedKey as Deserializable>::from_bytes(packet.encapsulation)
            .map_err(|_| Error::OpenFailed)?;
    let plaintext = hpke::single_shot_open::<Aead, Kdf, Suite>(
        &OpModeR::Base,
        recipient.kem(),
        &encapsulation,
        HPKE_INFO,
        packet.ciphertext,
        &authenticated_data(&own_id),
    )
    .map_err(|_| Error::OpenFailed)?;
    let payload = Zeroizing::new(plaintext);
    let payload = parse_payload(&payload)?;

    let sender = PublicIdentity::from_bytes(payload.sender)?;
    // Must equal both the outer destination (already checked) and our own id.
    if payload.recipient_id != own_id.as_bytes() {
        return Err(Error::OpenFailed);
    }
    // Both signatures are verified over the bytes exactly as received: the
    // domain label, then the payload from the sender identity through the content.
    let mut signed = Zeroizing::new(Vec::with_capacity(
        MESSAGE_DOMAIN.len() + payload.signed.len(),
    ));
    signed.extend_from_slice(MESSAGE_DOMAIN);
    signed.extend_from_slice(payload.signed);
    verify_dual(&sender, &signed, &payload.signature)?;

    Ok(VerifiedMessage {
        sender,
        message_id: payload.message_id,
        content: payload.content.to_vec(),
    })
}

/// The fields of the decrypted payload that the signatures cover.
struct Payload<'a> {
    sender: &'a [u8],
    recipient_id: &'a [u8; IDENTITY_ID_LEN],
    message_id: [u8; MESSAGE_ID_LEN],
    content: &'a [u8],
    /// The payload from `sender_public_identity` through `content`, verbatim.
    signed: &'a [u8],
    signature: DualSignature,
}

fn parse_payload(payload: &[u8]) -> Result<Payload<'_>, Error> {
    let (sender, rest) = payload
        .split_first_chunk::<PUBLIC_IDENTITY_LEN>()
        .ok_or(Error::Malformed)?;
    let (recipient_id, rest) = rest
        .split_first_chunk::<IDENTITY_ID_LEN>()
        .ok_or(Error::Malformed)?;
    let (message_id, rest) = rest
        .split_first_chunk::<MESSAGE_ID_LEN>()
        .ok_or(Error::Malformed)?;
    let (length, _) = rest.split_first_chunk::<4>().ok_or(Error::Malformed)?;
    let content_len = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| Error::Malformed)?;
    if content_len > MAX_CONTENT_LEN {
        return Err(Error::Malformed);
    }
    // The stored length decides where the content ends and the signatures
    // begin, so a length that disagrees with the actual sizes fails here.
    let (signed, signature) = payload
        .split_at_checked(
            SIGNED_PREFIX_LEN
                .checked_add(content_len)
                .ok_or(Error::Malformed)?,
        )
        .ok_or(Error::Malformed)?;
    let (_, content) = signed
        .split_at_checked(SIGNED_PREFIX_LEN)
        .ok_or(Error::Malformed)?;
    Ok(Payload {
        sender,
        recipient_id,
        message_id: *message_id,
        content,
        signed,
        signature: DualSignature::from_bytes(signature)?,
    })
}

/// HPKE associated data: the packet version and the route, so a ciphertext
/// cannot be moved to another destination or suite.
fn authenticated_data(destination: &IdentityId) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    aad[0] = PACKET_VERSION;
    aad[1..].copy_from_slice(destination.as_bytes());
    aad
}

#[cfg(all(test, feature = "secret"))]
#[path = "message_tests.rs"]
mod tests;
