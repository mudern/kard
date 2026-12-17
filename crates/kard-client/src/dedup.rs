//! Which messages were shown lately.
//!
//! A relay can hand the same packet over any number of times. This remembers
//! recent ones by sender and message id, so that a repeat is not shown twice.
//! It is small and in memory only: after a restart, or once an entry has
//! expired, an old packet looks new again.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use kard_core::{IdentityId, MESSAGE_ID_LEN};

/// The key a message is known by.
type Key = (IdentityId, [u8; MESSAGE_ID_LEN]);

/// Which messages from whom were seen lately. New on [`Dedup::new`], and
/// asked one question, [`Dedup::is_new`].
pub struct Dedup {
    /// How long a message is remembered.
    ttl: Duration,
    /// How many are remembered at most.
    capacity: usize,
    seen: HashMap<Key, Instant>,
    /// The same keys, oldest first.
    oldest: VecDeque<Key>,
}

impl Dedup {
    /// Remembers `capacity` messages for `ttl`.
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            ttl,
            // Zero would leave nothing to forget when full.
            capacity: capacity.max(1),
            seen: HashMap::with_capacity(capacity),
            oldest: VecDeque::with_capacity(capacity),
        }
    }

    /// Whether the message is new, and remembers it if so. `false` means the
    /// same message from the same sender was already seen within the time
    /// limit.
    pub fn is_new(
        &mut self,
        sender: IdentityId,
        message_id: &[u8; MESSAGE_ID_LEN],
        now: Instant,
    ) -> bool {
        self.forget_expired(now);
        let key = (sender, *message_id);
        if self.seen.contains_key(&key) {
            return false;
        }
        // Full: the oldest go, however recent they are.
        while self.seen.len() >= self.capacity {
            if let Some(gone) = self.oldest.pop_front() {
                self.seen.remove(&gone);
            }
        }
        self.seen.insert(key, now);
        self.oldest.push_back(key);
        true
    }

    /// How many messages are remembered.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen.len()
    }

    fn forget_expired(&mut self, now: Instant) {
        while self.front_is_gone(now) {
            if let Some(key) = self.oldest.pop_front() {
                self.seen.remove(&key);
            }
        }
    }

    /// Whether the oldest entry is past its time, or only its place in the
    /// queue is left. An empty queue has nothing to forget.
    fn front_is_gone(&self, now: Instant) -> bool {
        match self.oldest.front() {
            None => false,
            Some(key) => self
                .seen
                .get(key)
                .is_none_or(|at| now.saturating_duration_since(*at) >= self.ttl),
        }
    }
}

#[cfg(test)]
#[path = "dedup_tests.rs"]
mod tests;
