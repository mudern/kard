//! Token buckets for the relay's rate limits.

use crate::time::Millis;

/// A bucket that refills at a fixed rate and can hold a burst.
///
/// It counts in thousandths of a unit, so that a rate of a few units per
/// second refills smoothly, one millisecond at a time, and exactly.
#[derive(Clone, Copy, Debug)]
pub struct TokenBucket {
    /// Thousandths of a unit added per millisecond. Numerically equal to the
    /// configured units per second.
    refill_per_milli: u64,
    /// Thousandths of a unit the bucket holds when full.
    capacity_milli: u64,
    tokens_milli: u64,
    updated: Millis,
}

impl TokenBucket {
    /// A bucket holding `burst` units, refilled by `per_second` every second.
    /// It starts full.
    pub fn new(per_second: u64, burst: u64, now: Millis) -> Self {
        Self {
            refill_per_milli: per_second,
            capacity_milli: milli(burst),
            tokens_milli: milli(burst),
            updated: now,
        }
    }

    /// Refills for the time that has passed.
    fn refill(&mut self, now: Millis) {
        let elapsed = now.since(self.updated);
        self.tokens_milli = self
            .tokens_milli
            .saturating_add(elapsed.saturating_mul(self.refill_per_milli))
            .min(self.capacity_milli);
        self.updated = now;
    }

    /// Whether `units` could be taken now, without taking them.
    pub fn has(&mut self, units: u64, now: Millis) -> bool {
        self.refill(now);
        self.tokens_milli >= milli(units)
    }

    /// Takes `units` if they are there. Nothing is taken otherwise.
    pub fn take(&mut self, units: u64, now: Millis) -> bool {
        if !self.has(units, now) {
            return false;
        }
        self.tokens_milli -= milli(units);
        true
    }
}

/// Units to thousandths of a unit. The sums stay far below `u64::MAX`.
fn milli(units: u64) -> u64 {
    units.saturating_mul(1000)
}
