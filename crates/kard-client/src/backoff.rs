//! How long to wait before trying the relay again.

use std::time::Duration;

/// Waits that start at `first`, double, and stop at `longest`. Each one has a
/// random part, so that clients that lost the relay at the same moment do not
/// all come back at the same moment either.
pub struct Backoff {
    first: Duration,
    longest: Duration,
    /// Waits so far since the last reset.
    waits: u32,
}

impl Backoff {
    /// Waits from `first`, never longer than `longest`.
    pub fn new(first: Duration, longest: Duration) -> Self {
        Self {
            first: first.min(longest),
            longest,
            waits: 0,
        }
    }

    /// Back to the first wait, after a connection that lasted.
    pub fn reset(&mut self) {
        self.waits = 0;
    }

    /// The next wait: the whole current range less a random part, so never
    /// less than half of it. `draw` is asked for a number below that half;
    /// without one, the wait is the whole range, which is still correct, only
    /// predictable.
    pub fn next_wait(&mut self, draw: impl FnOnce(u64) -> Option<u64>) -> Duration {
        let ceiling = self.ceiling();
        self.waits = self.waits.saturating_add(1);
        let half = ceiling / 2;
        let below = u64::try_from(half.as_nanos())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let taken = draw(below).map_or(0, |random| random % below);
        ceiling - Duration::from_nanos(taken)
    }

    /// The longest wait of the current range.
    fn ceiling(&self) -> Duration {
        let mut wait = self.first;
        for _ in 0..self.waits {
            if wait >= self.longest {
                return self.longest;
            }
            wait = wait.saturating_mul(2).min(self.longest);
        }
        wait
    }
}

#[cfg(test)]
#[path = "backoff_tests.rs"]
mod tests;
