#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use kard_core::IdentityId;

use super::*;

const TTL: Duration = Duration::from_secs(600);
/// One moment for the whole file, fixed the first time it is asked for.
static START: OnceLock<Instant> = OnceLock::new();

fn start() -> Instant {
    *START.get_or_init(Instant::now)
}

fn sender(n: u8) -> IdentityId {
    IdentityId::from_bytes([n; 32])
}

#[test]
fn a_message_is_new_once() {
    let mut seen = Dedup::new(4096, TTL);
    assert!(seen.is_new(sender(1), &[7; 16], start()));
    assert!(!seen.is_new(sender(1), &[7; 16], start()));
    assert!(!seen.is_new(sender(1), &[7; 16], start() + Duration::from_secs(1)));
}

#[test]
fn the_same_message_id_from_another_sender_is_another_message() {
    let mut seen = Dedup::new(4096, TTL);
    assert!(seen.is_new(sender(1), &[7; 16], start()));
    assert!(seen.is_new(sender(2), &[7; 16], start()));
    // And another message id from the first sender.
    assert!(seen.is_new(sender(1), &[8; 16], start()));
    assert_eq!(seen.len(), 3);
}

#[test]
fn a_message_is_forgotten_after_the_time_limit() {
    let mut seen = Dedup::new(4096, TTL);
    assert!(seen.is_new(sender(1), &[7; 16], start()));
    assert!(!seen.is_new(
        sender(1),
        &[7; 16],
        start() + TTL - Duration::from_millis(1)
    ));
    // After that an old packet looks new again. That is the limit of this.
    assert!(seen.is_new(sender(1), &[7; 16], start() + TTL));
    assert_eq!(seen.len(), 1);
}

#[test]
fn the_oldest_are_forgotten_when_it_is_full() {
    let mut seen = Dedup::new(3, TTL);
    for message in 1..=4u8 {
        assert!(seen.is_new(sender(1), &[message; 16], start()));
    }
    assert_eq!(seen.len(), 3);
    // The first is gone, and looks new again; the rest are kept.
    assert!(!seen.is_new(sender(1), &[2; 16], start()));
    assert!(!seen.is_new(sender(1), &[3; 16], start()));
    assert!(!seen.is_new(sender(1), &[4; 16], start()));
    assert!(seen.is_new(sender(1), &[1; 16], start()));
    assert_eq!(seen.len(), 3);
    // Which cost the oldest kept one its place.
    assert!(seen.is_new(sender(1), &[2; 16], start()));
    assert!(!seen.is_new(sender(1), &[1; 16], start()));
    assert!(!seen.is_new(sender(1), &[4; 16], start()));
}

#[test]
fn it_stays_small_however_much_arrives() {
    let mut seen = Dedup::new(2, TTL);
    let mut now = start();
    for message in 0..=200u8 {
        assert!(seen.is_new(sender(message), &[message; 16], now));
        now += Duration::from_secs(1);
    }
    assert_eq!(seen.len(), 2);
    // Only the last two are kept.
    assert!(seen.is_new(sender(0), &[0; 16], now));
    assert!(!seen.is_new(sender(200), &[200; 16], now));
}

#[test]
fn what_expired_makes_room_for_others() {
    let mut seen = Dedup::new(4, TTL);
    for message in 1..=4u8 {
        assert!(seen.is_new(sender(1), &[message; 16], start()));
    }
    // Three are long past it, one is not.
    let later = start() + TTL + Duration::from_secs(1);
    assert!(seen.is_new(sender(1), &[4; 16], later));
    assert_eq!(seen.len(), 1);
    assert!(seen.is_new(sender(1), &[1; 16], later));
}

#[test]
fn a_clock_that_goes_backwards_forgets_nothing() {
    let mut seen = Dedup::new(4096, TTL);
    assert!(seen.is_new(sender(1), &[7; 16], start()));
    assert!(!seen.is_new(sender(1), &[7; 16], start() - Duration::from_secs(3600)));
}

#[test]
fn no_capacity_at_all_still_terminates() {
    let mut seen = Dedup::new(0, TTL);
    assert!(seen.is_new(sender(1), &[7; 16], start()));
    assert_eq!(seen.len(), 1);
}
