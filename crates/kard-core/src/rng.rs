//! Bridging a fallible random source to libraries that require an infallible one.

use core::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};

use crate::error::Error;

/// Wraps a fallible random source so it satisfies the infallible `CryptoRng`
/// bound of the crypto libraries.
///
/// On a failure the error is remembered, the destination is filled with zeros
/// so that the library's control flow stays defined, and [`Self::check`] makes
/// the caller discard everything that was produced. Nothing built from
/// incomplete randomness is ever handed out, and no RNG failure panics.
pub(crate) struct FallibleRng<'a, R: TryRng + ?Sized> {
    inner: &'a mut R,
    failed: bool,
}

impl<'a, R: TryRng + ?Sized> FallibleRng<'a, R> {
    pub(crate) fn new(inner: &'a mut R) -> Self {
        Self {
            inner,
            failed: false,
        }
    }

    /// Fails if any draw since construction failed.
    pub(crate) fn check(&self) -> Result<(), Error> {
        if self.failed {
            Err(Error::Randomness)
        } else {
            Ok(())
        }
    }
}

impl<R: TryRng + ?Sized> TryRng for FallibleRng<'_, R> {
    type Error = Infallible;

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        if self.inner.try_fill_bytes(dst).is_err() {
            dst.fill(0);
            self.failed = true;
        }
        Ok(())
    }

    // The libraries only ever call `fill_bytes`; these exist for completeness
    // and draw from the same source.
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut word = [0u8; 4];
        self.try_fill_bytes(&mut word)?;
        Ok(u32::from_le_bytes(word))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut word = [0u8; 8];
        self.try_fill_bytes(&mut word)?;
        Ok(u64::from_le_bytes(word))
    }
}

impl<R: TryRng + ?Sized> TryCryptoRng for FallibleRng<'_, R> {}
