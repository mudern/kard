#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

//! Identities, randomness and files for the tests.

use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use kard_core::{SecretIdentity, generate_identity};
use rand_core::{TryCryptoRng, TryRng};

/// Counters so that tests running at once get directories of their own.
static SCRATCHES: AtomicU64 = AtomicU64::new(0);

/// xorshift64*, for identities and sealing in tests. Not a random source in
/// any real sense, and never used outside them.
#[derive(Clone)]
pub struct XorShift(pub u64);

impl TryRng for XorShift {
    type Error = Infallible;

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for byte in dst.iter_mut() {
            *byte = self.try_next_u64()? as u8;
        }
        Ok(())
    }

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.try_next_u64()? as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut x = if self.0 == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            self.0
        };
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        Ok(x.wrapping_mul(0x2545_F491_4F6C_DD1D))
    }
}

impl TryCryptoRng for XorShift {}

pub fn identity(seed: u64) -> SecretIdentity {
    generate_identity(&mut XorShift(seed)).unwrap()
}

/// A new, empty directory under the system's temporary directory.
pub fn scratch(name: &str) -> PathBuf {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "kard-client-{}-{now}-{}-{name}",
        std::process::id(),
        SCRATCHES.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
