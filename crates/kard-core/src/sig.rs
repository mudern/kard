//! Dual Ed25519 + ML-DSA-65 signatures.
//!
//! kard authenticates with two independent signatures over the same bytes, and
//! both must verify. This is a kard-defined format, not a standard composite
//! signature scheme, and is not claimed to have been audited as one.

use ed25519_dalek::Signature as Ed25519Signature;
use libcrux_ml_dsa::ml_dsa_65;
use libcrux_ml_dsa::ml_dsa_65::MLDSA65Signature;
#[cfg(feature = "secret")]
use libcrux_ml_dsa::ml_dsa_65::MLDSA65SigningKey;
#[cfg(feature = "secret")]
use rand_core::{TryCryptoRng, TryRng};

use crate::error::Error;
use crate::identity::PublicIdentity;
#[cfg(feature = "secret")]
use crate::rng::FallibleRng;

/// RFC 8032 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// FIPS 204: c~ (48) + z (5 x 640) + omega-hint (55 + 6).
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
/// Ed25519 signature followed by ML-DSA-65 signature.
pub const DUAL_SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN + ML_DSA_65_SIGNATURE_LEN;

const _: () = assert!(MLDSA65Signature::len() == ML_DSA_65_SIGNATURE_LEN);

/// Both signatures, in wire order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DualSignature {
    ed25519: [u8; ED25519_SIGNATURE_LEN],
    ml_dsa_65: [u8; ML_DSA_65_SIGNATURE_LEN],
}

// Signatures are public, but 3 KiB of numbers helps nobody reading a log.
impl core::fmt::Debug for DualSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DualSignature").finish_non_exhaustive()
    }
}

impl DualSignature {
    /// Assembles the pair from the two encodings, without checking either.
    pub const fn from_parts(
        ed25519: [u8; ED25519_SIGNATURE_LEN],
        ml_dsa_65: [u8; ML_DSA_65_SIGNATURE_LEN],
    ) -> Self {
        Self { ed25519, ml_dsa_65 }
    }

    /// Parses exactly `DUAL_SIGNATURE_LEN` bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (ed25519, rest) = bytes
            .split_first_chunk::<ED25519_SIGNATURE_LEN>()
            .ok_or(Error::Malformed)?;
        let (ml_dsa_65, rest) = rest
            .split_first_chunk::<ML_DSA_65_SIGNATURE_LEN>()
            .ok_or(Error::Malformed)?;
        if !rest.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self::from_parts(*ed25519, *ml_dsa_65))
    }

    /// Ed25519 signature followed by ML-DSA-65 signature.
    pub fn to_bytes(&self) -> [u8; DUAL_SIGNATURE_LEN] {
        let mut out = [0u8; DUAL_SIGNATURE_LEN];
        out[..ED25519_SIGNATURE_LEN].copy_from_slice(&self.ed25519);
        out[ED25519_SIGNATURE_LEN..].copy_from_slice(&self.ml_dsa_65);
        out
    }
}

/// Verifies both signatures over `signed`, which already carries its domain
/// label. Ed25519 is checked strictly; a failure of either one fails the whole.
pub fn verify_dual(
    public: &PublicIdentity,
    signed: &[u8],
    signature: &DualSignature,
) -> Result<(), Error> {
    public
        .ed25519_key()
        .verify_strict(signed, &Ed25519Signature::from_bytes(&signature.ed25519))
        .map_err(|_| Error::SignatureInvalid)?;
    let ml_dsa_65 = MLDSA65Signature::new(signature.ml_dsa_65);
    ml_dsa_65::portable::verify(&public.ml_dsa_65_key(), signed, &[], &ml_dsa_65)
        .map_err(|_| Error::SignatureInvalid)
}

/// Signs `signed` with both keys. ML-DSA is hedged: the random seed it mixes in
/// is drawn from `rng`.
#[cfg(feature = "secret")]
pub(crate) fn sign_dual(
    ed25519: &ed25519_dalek::SigningKey,
    ml_dsa_65: &MLDSA65SigningKey,
    signed: &[u8],
    rng: &mut impl TryCryptoRng,
) -> Result<DualSignature, Error> {
    use ed25519_dalek::Signer;
    use libcrux_ml_dsa::SIGNING_RANDOMNESS_SIZE;
    use zeroize::Zeroizing;

    let mut rng = FallibleRng::new(rng);
    let ed25519 = ed25519
        .try_sign(signed)
        .map_err(|_| Error::OperationFailed)?;
    let mut seed = Zeroizing::new([0u8; SIGNING_RANDOMNESS_SIZE]);
    rng.try_fill_bytes(&mut *seed)
        .map_err(|_| Error::Randomness)?;
    rng.check()?;
    let ml_dsa_65 = ml_dsa_65::portable::sign(ml_dsa_65, signed, &[], *seed)
        .map_err(|_| Error::OperationFailed)?;
    Ok(DualSignature::from_parts(
        ed25519.to_bytes(),
        *ml_dsa_65.as_ref(),
    ))
}

#[cfg(test)]
#[path = "sig_tests.rs"]
mod tests;
