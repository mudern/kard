//! Random sources and helpers for tests. Compiled into test builds only.
//!
//! Nothing here reaches a production build: the crate has no seeded code path,
//! and the only way to get a deterministic identity or packet is through these
//! test types.

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

#[cfg(feature = "secret")]
use core::convert::Infallible;

#[cfg(feature = "secret")]
use rand_core::{TryCryptoRng, TryRng};
use sha3::{Digest, Sha3_256};

/// A reproducible stream: SHA3-256 in feedback mode, seeded by a label.
///
/// It reproduces the golden vectors and nothing else. It is not a secure
/// random source and must never be used outside tests.
#[cfg(feature = "secret")]
pub(crate) struct TestRng {
    state: [u8; 32],
    block: [u8; 32],
    pos: usize,
}

#[cfg(feature = "secret")]
impl TestRng {
    pub(crate) fn new(label: &[u8]) -> Self {
        let mut hasher = Sha3_256::new();
        hasher.update(b"kard/test-rng/v1\0");
        hasher.update(label);
        Self {
            state: hasher.finalize().into(),
            block: [0u8; 32],
            pos: 32,
        }
    }

    fn refill(&mut self) {
        self.state = Sha3_256::digest(self.state).into();
        self.block = self.state;
        self.pos = 0;
    }
}

#[cfg(feature = "secret")]
impl TryRng for TestRng {
    type Error = Infallible;

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let mut filled = 0;
        while filled < dst.len() {
            if self.pos == 32 {
                self.refill();
            }
            let take = (dst.len() - filled).min(32 - self.pos);
            dst[filled..filled + take].copy_from_slice(&self.block[self.pos..self.pos + take]);
            self.pos += take;
            filled += take;
        }
        Ok(())
    }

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

#[cfg(feature = "secret")]
impl TryCryptoRng for TestRng {}

/// The error reported by the failing test sources.
#[cfg(feature = "secret")]
#[derive(Debug)]
pub(crate) struct Exhausted;

#[cfg(feature = "secret")]
impl core::fmt::Display for Exhausted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("test random source exhausted")
    }
}

#[cfg(feature = "secret")]
impl std::error::Error for Exhausted {}

/// Fails every draw, like an exhausted system random source.
#[cfg(feature = "secret")]
#[derive(Default)]
pub(crate) struct FailingRng;

#[cfg(feature = "secret")]
impl TryRng for FailingRng {
    type Error = Exhausted;

    fn try_fill_bytes(&mut self, _dst: &mut [u8]) -> Result<(), Exhausted> {
        Err(Exhausted)
    }

    fn try_next_u32(&mut self) -> Result<u32, Exhausted> {
        Err(Exhausted)
    }

    fn try_next_u64(&mut self) -> Result<u64, Exhausted> {
        Err(Exhausted)
    }
}

#[cfg(feature = "secret")]
impl TryCryptoRng for FailingRng {}

/// Succeeds for the first `ok_draws` draws, then fails: the worst case, where
/// a key or signature is half built when the source dies.
#[cfg(feature = "secret")]
pub(crate) struct FlakyRng {
    pub(crate) ok_draws: usize,
}

#[cfg(feature = "secret")]
impl TryRng for FlakyRng {
    type Error = Exhausted;

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Exhausted> {
        if self.ok_draws == 0 {
            return Err(Exhausted);
        }
        self.ok_draws -= 1;
        dst.fill(0xa5);
        Ok(())
    }

    fn try_next_u32(&mut self) -> Result<u32, Exhausted> {
        let mut word = [0u8; 4];
        self.try_fill_bytes(&mut word)?;
        Ok(u32::from_le_bytes(word))
    }

    fn try_next_u64(&mut self) -> Result<u64, Exhausted> {
        let mut word = [0u8; 8];
        self.try_fill_bytes(&mut word)?;
        Ok(u64::from_le_bytes(word))
    }
}

#[cfg(feature = "secret")]
impl TryCryptoRng for FlakyRng {}

/// Overwrites `buf` with a deterministic byte stream, for "arbitrary input"
/// tests. Available in every build configuration, unlike the random sources.
pub(crate) fn scramble(label: &[u8], buf: &mut [u8]) {
    for (counter, chunk) in buf.chunks_mut(32).enumerate() {
        let mut hasher = Sha3_256::new();
        hasher.update(b"kard/test-stream/v1\0");
        hasher.update(label);
        hasher.update((counter as u32).to_be_bytes());
        let block: [u8; 32] = hasher.finalize().into();
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
}

/// Decodes lowercase or uppercase hex. Panics on anything else, which in a test
/// means the vector file is broken.
pub(crate) fn from_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd-length hex");
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16).expect("hex digit");
            let low = (pair[1] as char).to_digit(16).expect("hex digit");
            (high * 16 + low) as u8
        })
        .collect()
}

#[cfg(feature = "secret")]
/// A vector file: `key = value` lines, `#` comments, optional `[section]`
/// headers, and a value may continue on lines that contain no ` = `. Inside a
/// section a key is addressed as `section.key`.
pub(crate) struct Vectors(Vec<(String, String)>);

#[cfg(feature = "secret")]
impl Vectors {
    pub(crate) fn parse(text: &str) -> Self {
        let mut section = String::new();
        let mut values: Vec<(String, String)> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = name.trim().to_owned();
                continue;
            }
            match line.split_once(" = ") {
                Some((key, value)) => {
                    let key = if section.is_empty() {
                        key.trim().to_owned()
                    } else {
                        format!("{section}.{}", key.trim())
                    };
                    values.push((key, value.trim().to_owned()));
                }
                None => values
                    .last_mut()
                    .expect("continuation line without a key")
                    .1
                    .push_str(line),
            }
        }
        Self(values)
    }

    /// The value stored under `key`. Panics, in a test, if it is missing.
    pub(crate) fn get(&self, key: &str) -> &str {
        &self
            .0
            .iter()
            .find(|(k, _)| k == key)
            .unwrap_or_else(|| panic!("missing vector {key}"))
            .1
    }

    pub(crate) fn hex(&self, key: &str) -> Vec<u8> {
        from_hex(self.get(key))
    }

    /// Whether the value stored under `key` is a quoted string rather than hex.
    pub(crate) fn is_text(&self, key: &str) -> bool {
        self.get(key).starts_with('"')
    }

    /// The value stored under `key`, with its surrounding quotes removed.
    pub(crate) fn text(&self, key: &str) -> &str {
        self.get(key)
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or_else(|| panic!("{key} is not a quoted string"))
    }

    /// The distinct section names beginning with `prefix`, in file order. A
    /// section is whatever precedes the last dot of a key.
    pub(crate) fn sections(&self, prefix: &str) -> Vec<String> {
        let mut sections: Vec<String> = Vec::new();
        for (key, _) in &self.0 {
            if let Some((section, _)) = key.rsplit_once('.')
                && section.starts_with(prefix)
                && !sections.iter().any(|s| s == section)
            {
                sections.push(section.to_owned());
            }
        }
        sections
    }
}

/// Hands out exactly the given bytes, then zeros. It exists to replay
/// published encapsulation randomness in the known-answer tests.
#[cfg(feature = "secret")]
pub(crate) struct FixedRng {
    data: Vec<u8>,
    pos: usize,
}

#[cfg(feature = "secret")]
impl FixedRng {
    pub(crate) fn new(data: Vec<u8>) -> Self {
        Self { data, pos: 0 }
    }
}

#[cfg(feature = "secret")]
impl TryRng for FixedRng {
    type Error = Infallible;

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let take = dst.len().min(self.data.len().saturating_sub(self.pos));
        let (head, tail) = dst.split_at_mut(take);
        head.copy_from_slice(
            self.data
                .get(self.pos..self.pos + take)
                .expect("sized above"),
        );
        tail.fill(0);
        self.pos += take;
        Ok(())
    }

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

#[cfg(feature = "secret")]
impl TryCryptoRng for FixedRng {}

/// RFC 8032 section 7.1, TEST 1: the public key of the test vector used in
/// [`crate::sig_tests`].
pub(crate) const ED25519_TEST_1_PUBLIC_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
