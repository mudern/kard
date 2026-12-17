//! Public identities and their fingerprints.

use core::fmt;
use core::hash::{Hash, Hasher};

use ed25519_dalek::VerifyingKey;
use libcrux_ml_dsa::ml_dsa_65::MLDSA65VerificationKey;
use sha3::Digest;

use crate::error::Error;
use crate::hex;

/// The only identity encoding this version understands.
pub const IDENTITY_VERSION: u8 = 1;
/// X-Wing encapsulation key: ML-KEM-768 (1184 B) followed by X25519 (32 B).
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;
/// Ed25519 compressed Edwards-Y.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// ML-DSA-65 verification key: rho (32 B) followed by t1 (1920 B).
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
/// `version | X-Wing | Ed25519 | ML-DSA-65`
pub const PUBLIC_IDENTITY_LEN: usize =
    1 + XWING_PUBLIC_KEY_LEN + ED25519_PUBLIC_KEY_LEN + ML_DSA_65_PUBLIC_KEY_LEN;
/// SHA3-256 output.
pub const IDENTITY_ID_LEN: usize = 32;

const IDENTITY_ID_DOMAIN: &[u8] = b"kard/identity/v1\0";

// The layout must match what the pinned libraries actually encode, not only the
// text of the specification.
const _: () = assert!(ed25519_dalek::PUBLIC_KEY_LENGTH == ED25519_PUBLIC_KEY_LEN);
const _: () = assert!(MLDSA65VerificationKey::len() == ML_DSA_65_PUBLIC_KEY_LEN);

const OFFSET_XWING: usize = 1;
const OFFSET_ED25519: usize = OFFSET_XWING + XWING_PUBLIC_KEY_LEN;
const OFFSET_ML_DSA_65: usize = OFFSET_ED25519 + ED25519_PUBLIC_KEY_LEN;

/// A public identity: one hybrid encryption key and two signature keys.
///
/// The value carries its canonical v1 encoding, so there is exactly one way to
/// write any given identity. Any of its three keys changing yields a different
/// [`IdentityId`]; kard v1 has no key rotation.
#[derive(Clone)]
pub struct PublicIdentity {
    xwing: [u8; XWING_PUBLIC_KEY_LEN],
    /// Parsed once on construction; every verify needs it.
    ed25519: VerifyingKey,
    ml_dsa_65: [u8; ML_DSA_65_PUBLIC_KEY_LEN],
    canonical: [u8; PUBLIC_IDENTITY_LEN],
}

impl PublicIdentity {
    /// Parses the canonical encoding.
    ///
    /// The version, the exact length and the canonical form of the Ed25519 key
    /// are checked here. Every 1952-byte string is a valid ML-DSA-65 key. The
    /// X-Wing key is only length-checked: its encapsulation-key check needs the
    /// KEM implementation, which the relay does not carry, so it runs when a
    /// packet is sealed to this identity.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (&version, rest) = bytes.split_first().ok_or(Error::Malformed)?;
        if version != IDENTITY_VERSION {
            return Err(Error::Malformed);
        }
        let (xwing, rest) = rest
            .split_first_chunk::<XWING_PUBLIC_KEY_LEN>()
            .ok_or(Error::Malformed)?;
        let (ed25519, rest) = rest
            .split_first_chunk::<ED25519_PUBLIC_KEY_LEN>()
            .ok_or(Error::Malformed)?;
        let (ml_dsa_65, rest) = rest
            .split_first_chunk::<ML_DSA_65_PUBLIC_KEY_LEN>()
            .ok_or(Error::Malformed)?;
        if !rest.is_empty() {
            return Err(Error::Malformed);
        }
        Self::from_parts(xwing, ed25519, ml_dsa_65)
    }

    /// Builds an identity from the three standard public key encodings, as the
    /// pinned libraries define them.
    pub fn from_parts(
        xwing: &[u8; XWING_PUBLIC_KEY_LEN],
        ed25519: &[u8; ED25519_PUBLIC_KEY_LEN],
        ml_dsa_65: &[u8; ML_DSA_65_PUBLIC_KEY_LEN],
    ) -> Result<Self, Error> {
        let key = VerifyingKey::from_bytes(ed25519).map_err(|_| Error::Malformed)?;
        // The library decodes some non-canonical encodings by reducing them
        // (y = p decodes exactly like y = 0), which would let one signing key be
        // written several ways and get several identities. Re-encoding from the
        // point gives the canonical form; require the input to already be it.
        if key.to_edwards().compress().to_bytes() != *ed25519 {
            return Err(Error::Malformed);
        }
        let mut canonical = [0u8; PUBLIC_IDENTITY_LEN];
        canonical[0] = IDENTITY_VERSION;
        canonical[OFFSET_XWING..OFFSET_ED25519].copy_from_slice(xwing);
        canonical[OFFSET_ED25519..OFFSET_ML_DSA_65].copy_from_slice(ed25519);
        canonical[OFFSET_ML_DSA_65..].copy_from_slice(ml_dsa_65);
        Ok(Self {
            xwing: *xwing,
            ed25519: key,
            ml_dsa_65: *ml_dsa_65,
            canonical,
        })
    }

    /// The canonical v1 encoding, as carried in a HELLO frame or a `.pub` file.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_IDENTITY_LEN] {
        &self.canonical
    }

    /// The X-Wing encapsulation key, unchecked.
    pub fn encryption_key(&self) -> &[u8; XWING_PUBLIC_KEY_LEN] {
        &self.xwing
    }

    pub(crate) fn ed25519_key(&self) -> &VerifyingKey {
        &self.ed25519
    }

    pub(crate) fn ml_dsa_65_key(&self) -> MLDSA65VerificationKey {
        MLDSA65VerificationKey::new(self.ml_dsa_65)
    }
}

impl PartialEq for PublicIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.canonical == other.canonical
    }
}

impl Eq for PublicIdentity {}

impl Hash for PublicIdentity {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical.hash(state);
    }
}

// Identities are logged by fingerprint only; the keys themselves are user data.
impl fmt::Debug for PublicIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicIdentity")
            .field("id", &identity_id(self).to_hex())
            .finish()
    }
}

/// SHA3-256 of the domain label and the canonical public identity.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityId([u8; IDENTITY_ID_LEN]);

impl IdentityId {
    /// Wraps a raw id, as read from a packet header or supplied by a caller.
    pub const fn from_bytes(bytes: [u8; IDENTITY_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The 32 raw bytes, as carried on the wire.
    pub const fn as_bytes(&self) -> &[u8; IDENTITY_ID_LEN] {
        &self.0
    }

    /// 64 lowercase hex characters, the form used on the command line.
    pub fn to_hex(&self) -> String {
        hex::to_hex(&self.0)
    }
}

impl fmt::Debug for IdentityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// `SHA3-256("kard/identity/v1\0" || canonical_public_identity)`
pub fn identity_id(public: &PublicIdentity) -> IdentityId {
    let mut hasher = sha3::Sha3_256::new();
    hasher.update(IDENTITY_ID_DOMAIN);
    hasher.update(public.as_bytes());
    IdentityId(hasher.finalize().into())
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod tests;
