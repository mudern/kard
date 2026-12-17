//! Private identities: generation and the key file layout.
//!
//! Everything here holds secret key material and is compiled only with the
//! `secret` feature.

use ed25519_dalek::SigningKey;
use hpke::{Deserializable, Kem, Serializable};
use libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE;
use libcrux_ml_dsa::ml_dsa_65;
use libcrux_ml_dsa::ml_dsa_65::{MLDSA65KeyPair, MLDSA65SigningKey};
use rand_core::{TryCryptoRng, TryRng};
use zeroize::{Zeroize, Zeroizing};

use crate::error::Error;
use crate::identity::{PUBLIC_IDENTITY_LEN, PublicIdentity, identity_id};
use crate::rng::FallibleRng;

/// The suite's KEM: X-Wing (X25519 + ML-KEM-768) as implemented by `hpke`, in
/// the variant that rejects an all-zero X25519 shared secret on decapsulation.
pub(crate) type Suite = hpke::kem::XWingRejectNonContrib;

/// The only key file version this version understands.
pub const SECRET_IDENTITY_VERSION: u8 = 1;
/// Each of the three private keys is a 32-byte seed that the whole key is
/// derived from: the X-Wing decapsulation seed, the Ed25519 seed, and the
/// ML-DSA-65 key generation seed.
pub const SECRET_SEED_LEN: usize = 32;
/// `version | X-Wing seed | Ed25519 seed | ML-DSA-65 seed | public identity`
pub const SECRET_IDENTITY_LEN: usize = 1 + 3 * SECRET_SEED_LEN + PUBLIC_IDENTITY_LEN;

const _: () = {
    assert!(ed25519_dalek::SECRET_KEY_LENGTH == SECRET_SEED_LEN);
    assert!(KEY_GENERATION_RANDOMNESS_SIZE == SECRET_SEED_LEN);
};

/// All three private keys of an identity.
///
/// Deliberately neither `Debug`, `Display` nor `Clone`. Each key clears itself
/// on drop.
pub struct SecretIdentity {
    public: PublicIdentity,
    kem: <Suite as Kem>::PrivateKey,
    ed25519: SigningKey,
    ml_dsa_seed: Zeroizing<[u8; SECRET_SEED_LEN]>,
    ml_dsa_65: MlDsaSigningKey,
}

/// libcrux does not clear its signing key, so clear it here.
struct MlDsaSigningKey(MLDSA65SigningKey);

impl Drop for MlDsaSigningKey {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// Generates a fresh identity from `rng`.
///
/// The three keys are drawn from three independent seeds; no seed is shared
/// between algorithms.
pub fn generate_identity(rng: &mut impl TryCryptoRng) -> Result<SecretIdentity, Error> {
    let mut rng = FallibleRng::new(rng);
    let mut kem_seed = Zeroizing::new([0u8; SECRET_SEED_LEN]);
    let mut ed25519_seed = Zeroizing::new([0u8; SECRET_SEED_LEN]);
    let mut ml_dsa_seed = Zeroizing::new([0u8; SECRET_SEED_LEN]);
    rng.try_fill_bytes(&mut *kem_seed)
        .map_err(|_| Error::Randomness)?;
    rng.try_fill_bytes(&mut *ed25519_seed)
        .map_err(|_| Error::Randomness)?;
    rng.try_fill_bytes(&mut *ml_dsa_seed)
        .map_err(|_| Error::Randomness)?;
    rng.check()?;

    from_seeds(&kem_seed, &ed25519_seed, &ml_dsa_seed, None)
}

/// Builds an identity from its three seeds.
///
/// With `expected` given, the result must be exactly that public identity.
fn from_seeds(
    kem_seed: &[u8; SECRET_SEED_LEN],
    ed25519_seed: &[u8; SECRET_SEED_LEN],
    ml_dsa_seed: &[u8; SECRET_SEED_LEN],
    expected: Option<&PublicIdentity>,
) -> Result<SecretIdentity, Error> {
    let kem = <<Suite as Kem>::PrivateKey as Deserializable>::from_bytes(kem_seed)
        .map_err(|_| Error::InvalidKey)?;
    let ed25519 = SigningKey::from_bytes(ed25519_seed);
    let MLDSA65KeyPair {
        signing_key,
        verification_key,
    } = ml_dsa_65::portable::generate_key_pair(*ml_dsa_seed);

    // The seeds alone determine the identity. A file that pairs them with any
    // other public identity is damaged or spliced, and is refused as a whole.
    let public = PublicIdentity::from_parts(
        &fixed(&<Suite as Kem>::sk_to_pk(&kem).to_bytes())?,
        &ed25519.verifying_key().to_bytes(),
        verification_key.as_ref(),
    )?;
    if expected.is_some_and(|expected| expected != &public) {
        return Err(Error::InvalidKey);
    }

    Ok(SecretIdentity {
        public,
        kem,
        ed25519,
        ml_dsa_seed: Zeroizing::new(*ml_dsa_seed),
        ml_dsa_65: MlDsaSigningKey(signing_key),
    })
}

/// Copies a fixed-size array out of a buffer the library hands back untyped.
fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::OperationFailed)
}

impl SecretIdentity {
    /// Loads a key file produced by [`SecretIdentity::to_bytes`].
    ///
    /// The three seeds are expanded and the public identity they define must
    /// equal the one stored beside them. The check is exact, so a damaged or
    /// spliced file fails here instead of yielding an identity whose keys do
    /// not belong together.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (&version, rest) = bytes.split_first().ok_or(Error::Malformed)?;
        if version != SECRET_IDENTITY_VERSION {
            return Err(Error::Malformed);
        }
        let (kem_seed, rest) = rest
            .split_first_chunk::<SECRET_SEED_LEN>()
            .ok_or(Error::Malformed)?;
        let (ed25519_seed, rest) = rest
            .split_first_chunk::<SECRET_SEED_LEN>()
            .ok_or(Error::Malformed)?;
        let (ml_dsa_seed, rest) = rest
            .split_first_chunk::<SECRET_SEED_LEN>()
            .ok_or(Error::Malformed)?;
        let (public, rest) = rest
            .split_first_chunk::<PUBLIC_IDENTITY_LEN>()
            .ok_or(Error::Malformed)?;
        if !rest.is_empty() {
            return Err(Error::Malformed);
        }
        from_seeds(
            kem_seed,
            ed25519_seed,
            ml_dsa_seed,
            Some(&PublicIdentity::from_bytes(public)?),
        )
    }

    /// The key file: version, the three seeds, then the public identity.
    ///
    /// The buffer clears itself on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SECRET_IDENTITY_LEN));
        out.push(SECRET_IDENTITY_VERSION);
        out.extend_from_slice(&self.kem.to_bytes());
        out.extend_from_slice(self.ed25519.as_bytes());
        out.extend_from_slice(&*self.ml_dsa_seed);
        out.extend_from_slice(self.public.as_bytes());
        out
    }

    /// The public half, to export and hand to contacts.
    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    /// This identity's [`IdentityId`](crate::identity::IdentityId).
    pub fn id(&self) -> crate::identity::IdentityId {
        identity_id(&self.public)
    }

    pub(crate) fn kem(&self) -> &<Suite as Kem>::PrivateKey {
        &self.kem
    }

    pub(crate) fn ed25519(&self) -> &SigningKey {
        &self.ed25519
    }

    pub(crate) fn ml_dsa_65(&self) -> &MLDSA65SigningKey {
        &self.ml_dsa_65.0
    }
}

#[cfg(all(test, feature = "secret"))]
#[path = "secret_tests.rs"]
mod tests;
