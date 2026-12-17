//! Time as the relay sees it: a count of milliseconds that the caller supplies.

/// A point in time, in milliseconds.
///
/// The relay never reads a clock itself. Every method takes the current time,
/// so that a test can move it and the Worker can supply `Date.now()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Millis(pub u64);

impl Millis {
    /// The milliseconds from `earlier` to now. A clock that jumps backwards
    /// counts as no time having passed.
    pub fn since(self, earlier: Millis) -> u64 {
        self.0.saturating_sub(earlier.0)
    }

    /// `millis` from now, saturating instead of overflowing.
    pub fn plus(self, millis: u64) -> Millis {
        Millis(self.0.saturating_add(millis))
    }
}
