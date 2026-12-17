#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use super::*;

/// One moment for the whole file, fixed the first time it is asked for.
static START: OnceLock<Instant> = OnceLock::new();

fn start() -> Instant {
    *START.get_or_init(Instant::now)
}

fn ms(millis: u64) -> Instant {
    start() + Duration::from_millis(millis)
}

#[test]
fn the_burst_then_nothing_until_time_passes() {
    let mut limit = Limiter::new(5, 10);
    for _ in 0..10 {
        assert!(limit.allow(start()), "the burst");
    }
    assert!(!limit.allow(start()));
    assert!(!limit.allow(ms(1)));
    // A second buys five.
    for _ in 0..5 {
        assert!(limit.allow(ms(1000)));
    }
    assert!(!limit.allow(ms(1000)));
}

#[test]
fn the_rate_is_exact() {
    let mut limit = Limiter::new(5, 10);
    for _ in 0..10 {
        assert!(limit.allow(start()));
    }
    // Five a second is one every two hundred milliseconds.
    assert!(!limit.allow(ms(199)));
    assert!(limit.allow(ms(200)));
    assert!(!limit.allow(ms(399)));
    assert!(limit.allow(ms(400)));
}

#[test]
fn it_never_holds_more_than_the_burst() {
    let mut limit = Limiter::new(20, 40);
    for _ in 0..40 {
        assert!(limit.allow(start()));
    }
    // However long it rests.
    for _ in 0..40 {
        assert!(limit.allow(ms(3_600_000)));
    }
    assert!(!limit.allow(ms(3_600_000)));
}

#[test]
fn a_clock_that_goes_backwards_adds_nothing() {
    let mut limit = Limiter::new(5, 10);
    for _ in 0..10 {
        assert!(limit.allow(ms(10_000)));
    }
    assert!(!limit.allow(ms(9_000)));
    assert!(!limit.allow(ms(10_000)));
    assert!(limit.allow(ms(10_200)));
}

#[test]
fn the_defaults_let_an_honest_relay_through() {
    // The relay's limit for one connection is twenty a second, burst forty.
    let mut limit = Limiter::new(20, 40);
    for second in 0..120u64 {
        for packet in 0..20u64 {
            let at = ms(second * 1000 + packet * 50);
            assert!(limit.allow(at), "second {second}, packet {packet}");
        }
    }
}
