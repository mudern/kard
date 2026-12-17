//! A ceiling on how fast packets are opened.
//!
//! Opening a packet costs a decryption and two signature verifications. An
//! honest relay already limits what it hands to one connection; this is for
//! one that does not.

use std::time::Instant;

/// A bucket that refills at a fixed rate and holds a burst, counted in
/// thousandths of a packet so that the arithmetic is exact.
pub struct Limiter {
    /// Thousandths of a packet added per millisecond. The same number as the
    /// packets per second.
    refill_per_milli: u64,
    capacity_milli: u64,
    tokens_milli: u64,
    updated: Option<Instant>,
}

impl Limiter {
    /// `burst` packets at once, then `per_second` a second.
    pub fn new(per_second: u64, burst: u64) -> Self {
        Self {
            refill_per_milli: per_second,
            capacity_milli: milli(burst),
            tokens_milli: milli(burst),
            updated: None,
        }
    }

    /// Takes a packet if there is one to take. Nothing is taken otherwise.
    pub fn allow(&mut self, now: Instant) -> bool {
        if let Some(at) = self.updated {
            let elapsed = now.saturating_duration_since(at).as_millis() as u64;
            self.tokens_milli = self
                .tokens_milli
                .saturating_add(elapsed.saturating_mul(self.refill_per_milli))
                .min(self.capacity_milli);
        }
        // Never to an earlier moment: a clock that steps back must not let
        // the same time be counted twice.
        self.updated = Some(self.updated.map_or(now, |at| at.max(now)));
        if self.tokens_milli < 1000 {
            return false;
        }
        self.tokens_milli -= 1000;
        true
    }
}

fn milli(units: u64) -> u64 {
    units.saturating_mul(1000)
}

#[cfg(test)]
#[path = "limiter_tests.rs"]
mod tests;
