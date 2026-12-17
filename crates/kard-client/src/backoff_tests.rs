#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::time::Duration;

use super::*;

const SECOND: Duration = Duration::from_secs(1);

#[test]
fn the_waits_double_up_to_the_limit() {
    let mut backoff = Backoff::new(SECOND, 4 * SECOND);
    assert_eq!(backoff.next_wait(|_| Some(0)), SECOND);
    assert_eq!(backoff.next_wait(|_| Some(0)), 2 * SECOND);
    assert_eq!(backoff.next_wait(|_| Some(0)), 4 * SECOND);
    assert_eq!(backoff.next_wait(|_| Some(0)), 4 * SECOND);
    assert_eq!(backoff.next_wait(|_| Some(0)), 4 * SECOND);
}

#[test]
fn no_wait_is_shorter_than_half_the_range() {
    let mut backoff = Backoff::new(SECOND, 4 * SECOND);
    assert_eq!(backoff.next_wait(|below| Some(below - 1)), SECOND / 2);
    assert_eq!(backoff.next_wait(|below| Some(below - 1)), SECOND);
    assert_eq!(backoff.next_wait(|below| Some(below - 1)), 2 * SECOND);
    assert_eq!(backoff.next_wait(|below| Some(below - 1)), 2 * SECOND);
}

#[test]
fn the_random_part_spreads_the_waits() {
    let mut waits = Vec::new();
    for seed in 1..64u64 {
        let mut backoff = Backoff::new(Duration::from_millis(100), Duration::from_secs(4));
        for _ in 0..4 {
            let wait =
                backoff.next_wait(|below| Some(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) % below));
            waits.push(wait);
        }
    }
    // The last wait of each is in the upper half of [0, 800 ms]: 400 to 800.
    let last: Vec<Duration> = waits.chunks(4).map(|four| four[3]).collect();
    assert!(last.iter().all(|wait| *wait >= Duration::from_millis(400)));
    assert!(last.iter().all(|wait| *wait <= Duration::from_millis(800)));
    // They are not all the same, which is the point.
    let distinct: std::collections::HashSet<Duration> = last.iter().copied().collect();
    assert!(distinct.len() > 50, "{} distinct waits", distinct.len());
}

#[test]
fn a_long_connection_starts_the_waits_over() {
    let mut backoff = Backoff::new(SECOND, 8 * SECOND);
    for _ in 0..4 {
        backoff.next_wait(|below| Some(below - 1));
    }
    backoff.reset();
    assert_eq!(backoff.next_wait(|_| Some(0)), SECOND);
}

#[test]
fn without_randomness_the_wait_is_the_whole_range() {
    let mut backoff = Backoff::new(SECOND, 4 * SECOND);
    assert_eq!(backoff.next_wait(|_| None), SECOND);
    assert_eq!(backoff.next_wait(|_| None), 2 * SECOND);
}

#[test]
fn a_first_wait_past_the_limit_is_the_limit() {
    let mut backoff = Backoff::new(30 * SECOND, 10 * SECOND);
    assert_eq!(backoff.next_wait(|_| Some(0)), 10 * SECOND);
    assert_eq!(backoff.next_wait(|below| Some(below - 1)), 5 * SECOND);
    assert_eq!(backoff.next_wait(|below| Some(below - 1)), 5 * SECOND);
}

#[test]
fn many_failures_do_not_overflow() {
    let mut backoff = Backoff::new(SECOND, 4 * SECOND);
    for _ in 0..3 {
        backoff.next_wait(|_| Some(0));
    }
    for _ in 0..100 {
        assert_eq!(backoff.next_wait(|_| Some(0)), 4 * SECOND);
    }
}
