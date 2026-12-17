//! Errors reported by the crypto core.

use core::fmt;

/// Everything the crypto core can fail with.
///
/// Decryption failures are deliberately coarse. Nothing here tells a bad
/// encapsulation from a bad tag or a bad signature, so no caller can leak *why*
/// a packet was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Malformed input: wrong version, length, trailing bytes or non-canonical
    /// encoding.
    Malformed,
    /// A key could not be loaded, or a private half does not match its public
    /// half.
    InvalidKey,
    /// The random source failed. Nothing produced with incomplete randomness is
    /// ever returned.
    Randomness,
    /// A plaintext or packet exceeds the v1 size limits.
    TooLarge,
    /// A packet could not be decrypted and authenticated.
    OpenFailed,
    /// A signature failed verification.
    SignatureInvalid,
    /// A crypto library refused an operation that should have succeeded
    /// (signing, encapsulating). Never produced by untrusted input alone.
    OperationFailed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Malformed => "malformed input",
            Self::InvalidKey => "invalid key",
            Self::Randomness => "random source failed",
            Self::TooLarge => "input exceeds the v1 size limit",
            Self::OpenFailed => "packet rejected",
            Self::SignatureInvalid => "signature verification failed",
            Self::OperationFailed => "cryptographic operation failed",
        };
        f.write_str(message)
    }
}

impl std::error::Error for Error {}
