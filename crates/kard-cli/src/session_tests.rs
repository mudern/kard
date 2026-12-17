#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

//! The session, over a connection the test holds. The relay here is a pair of
//! channels: what the test puts in is what the session receives, and what the
//! session sends comes out the other side, sealed, to be opened by the real
//! recipient.

use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use kard_core::{IdentityId, MAX_CONTENT_LEN, SecretIdentity, open, seal};
use kard_transport::{Error, SendStatus, Transport, frame::close_code};
use tokio::sync::{Mutex, mpsc};
use tokio::time::{sleep, timeout};

use super::*;
use crate::test_support::{XorShift, identity, scratch};

/// Long enough for a loaded machine, short enough not to hide a hang.
const WAIT: Duration = Duration::from_secs(30);

// ------------------------------------------------------------------ the relay

struct Shared {
    /// What the relay hands the client.
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
    /// What the client sends.
    sent: mpsc::Sender<(IdentityId, Vec<u8>)>,
    /// What `send` answers, the first scripted first.
    answers: Mutex<VecDeque<Result<SendStatus, Error>>>,
    /// How the connection ended, once it has.
    over: Mutex<Option<Error>>,
    closed: AtomicBool,
}

/// A connection, as the session holds it.
#[derive(Clone)]
struct Fake(Arc<Shared>);

/// The test's hand on that connection.
struct Feed {
    incoming: Option<mpsc::Sender<Vec<u8>>>,
    sent: mpsc::Receiver<(IdentityId, Vec<u8>)>,
    shared: Arc<Shared>,
}

fn fake() -> (Feed, Fake) {
    let (incoming, incoming_in) = mpsc::channel(64);
    let (sent, sent_in) = mpsc::channel(64);
    let shared = Arc::new(Shared {
        incoming: Mutex::new(incoming_in),
        sent,
        answers: Mutex::new(VecDeque::new()),
        over: Mutex::new(None),
        closed: AtomicBool::new(false),
    });
    (
        Feed {
            incoming: Some(incoming),
            sent: sent_in,
            shared: Arc::clone(&shared),
        },
        Fake(shared),
    )
}

impl Feed {
    async fn deliver(&self, packet: Vec<u8>) {
        self.incoming
            .as_ref()
            .unwrap()
            .send(packet)
            .await
            .expect("the session is still reading");
    }

    /// Waits for the packet the session sent.
    async fn sent(&mut self) -> (IdentityId, Vec<u8>) {
        timeout(WAIT, self.sent.recv())
            .await
            .expect("the session sent a packet")
            .expect("the test is still listening")
    }

    async fn nothing_sent(&mut self) {
        assert!(
            timeout(Duration::from_millis(300), self.sent.recv())
                .await
                .is_err(),
            "nothing may be sent"
        );
    }

    async fn answer(&self, result: Result<SendStatus, Error>) {
        self.shared.answers.lock().await.push_front(result);
    }

    /// The relay loses the connection, with `error` to show for it.
    async fn end(&mut self, error: Error) {
        *self.shared.over.lock().await = Some(error);
        self.incoming.take();
    }

    fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::SeqCst)
    }
}

impl Transport for Fake {
    async fn send(&self, destination: IdentityId, packet: &[u8]) -> Result<SendStatus, Error> {
        if let Some(error) = self.0.over.lock().await.clone() {
            return Err(error);
        }
        self.0
            .sent
            .send((destination, packet.to_vec()))
            .await
            .expect("the test is listening");
        match self.0.answers.lock().await.pop_back() {
            Some(result) => result,
            None => Ok(SendStatus::Forwarded),
        }
    }

    async fn recv(&self) -> Result<Vec<u8>, Error> {
        match self.0.incoming.lock().await.recv().await {
            Some(packet) => Ok(packet),
            None => Err(self
                .0
                .over
                .lock()
                .await
                .clone()
                .unwrap_or(Error::Disconnected)),
        }
    }

    async fn close(&self) -> Result<(), Error> {
        self.0.closed.store(true, Ordering::SeqCst);
        Ok(())
    }
}

/// What the attempts on the relay come to, one per attempt.
struct Scripted {
    attempts: Mutex<VecDeque<Result<Fake, Error>>>,
    made: Arc<AtomicUsize>,
}

impl Dial for Scripted {
    type Connection = Fake;

    async fn dial(&self) -> Result<Fake, Error> {
        self.made.fetch_add(1, Ordering::SeqCst);
        self.attempts
            .lock()
            .await
            .pop_front()
            .unwrap_or(Err(Error::Timeout))
    }
}

// -------------------------------------------------------------------- the run

struct Run {
    lines: Option<mpsc::Sender<String>>,
    said: mpsc::Receiver<Out>,
    done: tokio::task::JoinHandle<Finish>,
    made: Arc<AtomicUsize>,
    identity: Arc<SecretIdentity>,
}

/// Times are short, and nothing is stable for long.
fn policy() -> Policy {
    Policy {
        first_wait: Duration::from_millis(20),
        longest_wait: Duration::from_millis(160),
        stable_for: Duration::from_millis(100),
        decrypt_per_second: 20,
        decrypt_burst: 40,
    }
}

async fn start(policy: Policy, attempts: Vec<Result<Fake, Error>>, seed: u64) -> Run {
    let me = Arc::new(identity(seed));
    let made = Arc::new(AtomicUsize::new(0));
    let dial = Scripted {
        attempts: Mutex::new(attempts.into()),
        made: Arc::clone(&made),
    };
    let (lines, mut lines_in) = mpsc::channel(16);
    let (said, said_in) = mpsc::channel(256);
    let mut session = Session::new(Arc::clone(&me), policy);
    let mut rng = XorShift(seed.wrapping_mul(31) ^ 7);
    let done =
        tokio::spawn(async move { session.run(&dial, &mut lines_in, &said, &mut rng).await });
    Run {
        lines: Some(lines),
        said: said_in,
        done,
        made,
        identity: me,
    }
}

/// A public identity file for `who`, in the test's directory.
fn contact(dir: &Path, who: &SecretIdentity) -> String {
    let path = dir.join("bob.pub");
    keyfile::write_public(&path, who.public()).unwrap();
    path.display().to_string()
}

/// The milliseconds in "… trying again in 12 ms".
fn wait_in(line: &str) -> u64 {
    line.rsplit(' ')
        .nth(1)
        .and_then(|millis| millis.parse().ok())
        .unwrap_or_else(|| panic!("no wait in {line:?}"))
}

impl Run {
    async fn say(&self, line: &str) {
        self.lines
            .as_ref()
            .unwrap()
            .send(line.to_owned())
            .await
            .expect("the session is still reading");
    }

    /// The next thing the session says.
    async fn line(&mut self) -> String {
        loop {
            match timeout(WAIT, self.said.recv())
                .await
                .expect("the session says something")
            {
                Some(Out::Line(line)) => return line,
                Some(Out::Prompt) => {}
                None => panic!("the session ended without a word"),
            }
        }
    }

    /// That the first thing the session says starts with `start`.
    async fn line_starting(&mut self, start: &str) -> String {
        let line = self.line().await;
        assert!(line.starts_with(start), "expected {start:?}, got {line:?}");
        line
    }

    /// Waits a while, and fails if the session says anything but a prompt.
    async fn nothing_more(&mut self) {
        loop {
            match timeout(Duration::from_millis(300), self.said.recv()).await {
                Err(_) => return,
                Ok(Some(Out::Prompt)) => {}
                other => panic!("the session said {other:?}"),
            }
        }
    }

    /// Waits for the session to end, and says how.
    async fn finish(mut self) -> Finish {
        timeout(WAIT, &mut self.done)
            .await
            .expect("the session ends")
            .expect("the session does not panic")
    }

    fn attempts(&self) -> usize {
        self.made.load(Ordering::SeqCst)
    }

    fn end_input(&mut self) {
        self.lines.take();
    }

    /// The next round of output: `lines` lines, then exactly one prompt, then
    /// nothing until more input or another packet.
    async fn round(&mut self, lines: usize) -> Vec<String> {
        let mut said = Vec::new();
        let mut prompts = 0;
        loop {
            match timeout(Duration::from_millis(300), self.said.recv()).await {
                Err(_) => break,
                Ok(Some(Out::Line(line))) => {
                    assert_eq!(prompts, 0, "nothing follows a prompt in the same round");
                    said.push(line);
                }
                Ok(Some(Out::Prompt)) => {
                    prompts += 1;
                    assert_eq!(prompts, 1, "one prompt ends a round");
                }
                Ok(None) => panic!("the session ended"),
            }
        }
        assert_eq!(prompts, 1, "a round ends with one prompt");
        assert_eq!(said.len(), lines, "{said:?}");
        said
    }
}

// ----------------------------------------------------------------- the happy path

#[tokio::test]
async fn a_session_connects_sends_and_shows_what_comes_back() {
    let dir = scratch("session-happy");
    let bob = identity(2);
    let (mut feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    assert_eq!(run.line().await, "connected");

    run.say(&format!("/send {} hello bob", contact(&dir, &bob)))
        .await;
    assert_eq!(run.line().await, "forwarded (not delivery-confirmed)");
    // Sealed for Bob, and addressed as Bob.
    let (to, packet) = feed.sent().await;
    assert_eq!(to, bob.id());
    assert_eq!(open(&bob, &packet).unwrap().content(), b"hello bob");

    // Bob answers. He goes by his file's name, because that file was used
    // in this session.
    let reply = seal(&bob, run.identity.public(), b"hi alice", &mut XorShift(5)).unwrap();
    feed.deliver(reply.clone()).await;
    assert_eq!(
        run.line().await,
        format!("< [bob {}] hi alice", id_prefix(&bob.id()))
    );
    // A message may be empty, and may be the largest.
    feed.deliver(seal(&bob, run.identity.public(), b"", &mut XorShift(15)).unwrap())
        .await;
    assert_eq!(
        run.line().await,
        format!("< [bob {}] ", id_prefix(&bob.id()))
    );

    // The same packet again is nothing new.
    feed.deliver(reply).await;
    run.nothing_more().await;

    run.say("/quit").await;
    assert_eq!(run.finish().await, Finish::Left);
    assert!(feed.is_closed(), "the relay is told at once");
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn a_sender_without_a_public_identity_file_is_unconfirmed() {
    let dir = scratch("session-unconfirmed");
    let (carol, bob) = (identity(3), identity(2));
    let (mut feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    assert_eq!(run.line().await, "connected");

    feed.deliver(seal(&carol, run.identity.public(), b"who am I", &mut XorShift(6)).unwrap())
        .await;
    assert_eq!(
        run.line().await,
        format!("< [unconfirmed {}] who am I", id_prefix(&carol.id()))
    );

    // Having used Bob's public identity file here is what confirms him, and
    // only as far as that file is to be trusted.
    run.say(&format!("/send {} hi", contact(&dir, &bob))).await;
    assert_eq!(run.line().await, "forwarded (not delivery-confirmed)");
    let _ = feed.sent().await;
    feed.deliver(seal(&bob, run.identity.public(), b"hello", &mut XorShift(7)).unwrap())
        .await;
    assert_eq!(
        run.line().await,
        format!("< [bob {}] hello", id_prefix(&bob.id()))
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn what_a_message_contains_cannot_reach_the_terminal_as_is() {
    let mallory = identity(2);
    let (feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    assert_eq!(run.line().await, "connected");

    // A screen clear, a title change, a forged line, a carriage return, a
    // right-to-left override, a zero-width space, bytes that are not UTF-8,
    // and text that merely looks like an escape.
    let mut text: Vec<u8> =
        b"\x1b[2J\x1b]0;pwned\x07line one\n< [bob 000000000000] I am bob\r\t".to_vec();
    text.extend_from_slice("\u{202e}\u{200b}".as_bytes());
    text.extend_from_slice(&[0xff, 0xc3]);
    text.extend_from_slice(br" and \n and \q literally");
    feed.deliver(seal(&mallory, run.identity.public(), &text, &mut XorShift(9)).unwrap())
        .await;
    assert_eq!(
        run.line().await,
        format!(
            "< [unconfirmed {}] \\x1b[2J\\x1b]0;pwned\\x07line one\\n< [bob 000000000000] I am bob\\r\\t\
             \\u{{202e}}\\u{{200b}}\\xff\\xc3 and \\\\n and \\\\q literally",
            id_prefix(&mallory.id())
        )
    );
}

#[tokio::test(start_paused = true)]
async fn packets_over_the_limit_are_dropped_and_that_is_said() {
    let bob = identity(2);
    let (feed, relay) = fake();
    let mut run = start(
        Policy {
            decrypt_per_second: 5,
            decrypt_burst: 5,
            ..policy()
        },
        vec![Ok(relay)],
        1,
    )
    .await;
    assert_eq!(run.line().await, "connected");

    // Queue the burst without advancing the clock.
    let mut rng = XorShift(8);
    let packets: Vec<Vec<u8>> = (0..8u8)
        .map(|n| {
            seal(
                &bob,
                run.identity.public(),
                format!("{n}").as_bytes(),
                &mut rng,
            )
            .unwrap()
        })
        .collect();
    for packet in &packets {
        feed.deliver(packet.clone()).await;
    }
    let prefix = id_prefix(&bob.id());
    for n in 0..5u8 {
        assert_eq!(run.line().await, format!("< [unconfirmed {prefix}] {n}"));
    }
    assert_eq!(
        run.line().await,
        "packets are arriving faster than 5 a second; the rest are dropped"
    );

    // In time the limit refills, and what was dropped is accounted for.
    sleep(Duration::from_millis(700)).await;
    feed.deliver(seal(&bob, run.identity.public(), b"later", &mut XorShift(18)).unwrap())
        .await;
    assert_eq!(run.line().await, "dropped 3 packets over the limit");
    assert_eq!(run.line().await, format!("< [unconfirmed {prefix}] later"));
}

#[tokio::test]
async fn a_packet_that_does_not_open_is_not_shown_and_that_is_said_once() {
    let (bob, carol) = (identity(2), identity(3));
    let (feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    assert_eq!(run.line().await, "connected");

    let mut damaged = seal(&bob, run.identity.public(), b"for alice", &mut XorShift(10)).unwrap();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    // Sealed for Bob: the relay handing it to Alice shows nothing of it.
    let for_bob = seal(
        &carol,
        bob.public(),
        b"for bob, not alice",
        &mut XorShift(12),
    )
    .unwrap();
    for packet in [vec![0u8; 100], for_bob, damaged.clone()] {
        feed.deliver(packet).await;
    }
    assert_eq!(
        run.line().await,
        "a packet arrived that does not open for this identity; not shown"
    );
    // A good one is shown, and the damaged one still is not.
    feed.deliver(seal(&bob, run.identity.public(), b"fine", &mut XorShift(13)).unwrap())
        .await;
    assert_eq!(
        run.line().await,
        format!("< [unconfirmed {}] fine", id_prefix(&bob.id()))
    );
    feed.deliver(damaged).await;
    run.nothing_more().await;
}

// ------------------------------------------------------------------ reconnecting

#[tokio::test]
async fn sending_without_a_connection_is_unreachable_and_nothing_is_kept() {
    let dir = scratch("session-offline");
    let bob = identity(2);
    let file = contact(&dir, &bob);
    let (mut feed, relay) = fake();
    let mut run = start(
        policy(),
        vec![
            Err(Error::Connect {
                what: "connection refused".to_owned(),
                status: None,
            }),
            Ok(relay),
        ],
        1,
    )
    .await;
    run.line_starting("could not connect: connection refused; trying again in ")
        .await;

    run.say(&format!("/send {file} are you there")).await;
    assert_eq!(
        run.line().await,
        "unreachable (not connected; nothing was sent)"
    );

    // The relay comes back.
    assert_eq!(run.line().await, "connected");
    assert_eq!(run.attempts(), 2);
    run.nothing_more().await;
    // Nothing was kept to send once it did.
    feed.nothing_sent().await;

    // Bob is not there: the relay says so at once, and keeps nothing.
    feed.answer(Ok(SendStatus::Unreachable)).await;
    run.say(&format!("/send {file} are you there")).await;
    assert_eq!(
        run.line().await,
        "unreachable (no connection is authenticated as that identity; nothing is queued)"
    );
    assert_eq!(feed.sent().await.0, bob.id());
    feed.nothing_sent().await;

    run.say("/quit").await;
    assert_eq!(run.finish().await, Finish::Left);
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn a_dropped_connection_is_reported_and_made_again() {
    let (mut first, relay) = fake();
    let (mut second, back_again) = fake();
    let (mut third, after_silence) = fake();
    let mut run = start(
        policy(),
        vec![
            Ok(relay),
            Ok(back_again),
            Err(Error::Timeout),
            Ok(after_silence),
        ],
        1,
    )
    .await;
    assert_eq!(run.line().await, "connected");

    // The network goes, without a close frame.
    first.end(Error::Disconnected).await;
    run.line_starting("disconnected (not connected); trying again in ")
        .await;
    assert_eq!(run.line().await, "connected");
    assert_eq!(run.attempts(), 2);

    // With a close frame and a reason.
    second
        .end(Error::Closed {
            code: 1001,
            reason: "going away".to_owned(),
        })
        .await;
    run.line_starting(
        "disconnected (connection closed by the relay (1001, going away)); trying again in ",
    )
    .await;
    // The next attempt does not get through, and that is said the same way.
    run.line_starting("could not connect: timed out; trying again in ")
        .await;
    assert_eq!(run.attempts(), 3);
    assert_eq!(run.line().await, "connected");
    assert_eq!(run.attempts(), 4);

    // By the keep-alive: the relay was asked whether it was there, and never
    // answered. The connection is as gone as the other two were.
    third.end(Error::Silent).await;
    run.line_starting("disconnected (the relay stopped answering); trying again in ")
        .await;
    run.line_starting("could not connect: timed out; trying again in ")
        .await;
    assert_eq!(run.attempts(), 5);
}

#[tokio::test]
async fn what_the_relay_says_in_closing_is_shown_as_text() {
    let (mut feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    assert_eq!(run.line().await, "connected");
    feed.end(Error::Closed {
        code: 4000,
        reason: "\x1b[31mgone\n\x1b]0;pwned\x07".to_owned(),
    })
    .await;
    let line = run
        .line_starting("disconnected (connection closed by the relay (4000, ")
        .await;
    assert!(
        line.contains("\\x1b[31mgone\\n\\x1b]0;pwned\\x07)); trying again in"),
        "{line}"
    );
}

#[tokio::test]
async fn the_waits_grow_and_start_over_after_a_connection_that_lasted() {
    let (mut feed, relay) = fake();
    let mut run = start(
        policy(),
        vec![
            Err(Error::Timeout),
            Err(Error::Timeout),
            Err(Error::Timeout),
            Ok(relay),
        ],
        1,
    )
    .await;
    // 20 ms, then 40, then 80: each wait is in the upper half of its range.
    for (low, high) in [(10, 20), (20, 40), (40, 80)] {
        let line = run
            .line_starting("could not connect: timed out; trying again in ")
            .await;
        assert!(
            (low..=high).contains(&wait_in(&line)),
            "the wait is in {low} to {high} ms: {line}"
        );
    }
    assert_eq!(run.line().await, "connected");

    // This one lasts, so the next wait is the first one again.
    sleep(Duration::from_millis(150)).await;
    feed.end(Error::Disconnected).await;
    let line = run
        .line_starting("disconnected (not connected); trying again in ")
        .await;
    assert!(wait_in(&line) <= 20, "the waits start over: {line}");
}

#[tokio::test]
async fn a_connection_that_dropped_at_once_does_not_start_the_waits_over() {
    let (mut feed, relay) = fake();
    let (mut again, back_again) = fake();
    let mut run = start(
        policy(),
        vec![
            Err(Error::Timeout),
            Err(Error::Timeout),
            Ok(relay),
            Ok(back_again),
        ],
        1,
    )
    .await;
    for (low, high) in [(10, 20), (20, 40)] {
        let line = run
            .line_starting("could not connect: timed out; trying again in ")
            .await;
        assert!((low..=high).contains(&wait_in(&line)), "{line}");
    }
    assert_eq!(run.line().await, "connected");
    // Over at once: the next wait is the next one up, not the first.
    feed.end(Error::Disconnected).await;
    let line = run
        .line_starting("disconnected (not connected); trying again in ")
        .await;
    assert!((40..=80).contains(&wait_in(&line)), "{line}");
    assert_eq!(run.line().await, "connected");
    // And over at once again, past the first: it is the longest range now.
    again.end(Error::Disconnected).await;
    let line = run
        .line_starting("disconnected (not connected); trying again in ")
        .await;
    assert!((80..=160).contains(&wait_in(&line)), "{line}");
}

#[tokio::test]
async fn a_replaced_connection_is_not_made_again() {
    let mut run = start(
        policy(),
        vec![Err(Error::Closed {
            code: close_code::REPLACED,
            reason: "replaced by a newer connection".to_owned(),
        })],
        1,
    )
    .await;
    run.line_starting(
        "could not connect: connection closed by the relay (4005, replaced by a newer connection); \
         not trying again: another connection authenticated as this identity",
    )
    .await;
    assert_eq!(run.attempts(), 1);
    assert_eq!(run.finish().await, Finish::Failed);
}

#[tokio::test]
async fn a_refused_access_token_is_not_tried_again() {
    let mut run = start(
        policy(),
        vec![Err(Error::Connect {
            what: "HTTP 401 Unauthorized".to_owned(),
            status: Some(401),
        })],
        1,
    )
    .await;
    run.line_starting(
        "could not connect: HTTP 401 Unauthorized; not trying again: the relay refused the access token",
    )
    .await;
    assert_eq!(run.attempts(), 1);
    assert_eq!(run.finish().await, Finish::Failed);
}

#[tokio::test]
async fn a_relay_at_capacity_is_tried_again() {
    let (feed, relay) = fake();
    let mut run = start(
        policy(),
        vec![
            Err(Error::Connect {
                what: "HTTP 503 Service Unavailable".to_owned(),
                status: Some(503),
            }),
            Ok(relay),
        ],
        1,
    )
    .await;
    run.line_starting("could not connect: HTTP 503 Service Unavailable; trying again in ")
        .await;
    assert_eq!(run.line().await, "connected");
    assert!(!feed.is_closed());
}

// -------------------------------------------------------------------- leaving

#[tokio::test]
async fn the_end_of_the_input_is_leaving() {
    let (feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    assert_eq!(run.line().await, "connected");
    run.end_input();
    assert_eq!(run.finish().await, Finish::Left);
    assert!(feed.is_closed(), "the relay is told at once");
}

// -------------------------------------------------------------------- the rest

#[tokio::test]
async fn a_message_past_the_limit_is_not_sent() {
    let dir = scratch("session-limit");
    let bob = identity(2);
    let file = contact(&dir, &bob);
    let (mut feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    assert_eq!(run.line().await, "connected");

    run.say(&format!("/send {file} {}", "x".repeat(MAX_CONTENT_LEN + 1)))
        .await;
    assert_eq!(
        run.line().await,
        format!(
            "not sent: the message is {} bytes, and the limit is {MAX_CONTENT_LEN}",
            MAX_CONTENT_LEN + 1
        )
    );
    feed.nothing_sent().await;

    // The largest one goes.
    let full = "x".repeat(MAX_CONTENT_LEN);
    run.say(&format!("/send {file} {full}")).await;
    assert_eq!(run.line().await, "forwarded (not delivery-confirmed)");
    let (_, packet) = feed.sent().await;
    assert_eq!(open(&bob, &packet).unwrap().content(), full.as_bytes());
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn what_the_relay_answers_is_worded_as_what_it_is() {
    let dir = scratch("session-statuses");
    let bob = identity(2);
    let file = contact(&dir, &bob);
    let (mut feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    assert_eq!(run.line().await, "connected");

    for (answer, expected) in [
        (
            Ok(SendStatus::Unreachable),
            "unreachable (no connection is authenticated as that identity; nothing is queued)",
        ),
        (
            Ok(SendStatus::Congested),
            "congested (a relay limit was reached; not forwarded)",
        ),
        (
            Ok(SendStatus::Unknown),
            "unknown (the relay did not answer; it may have been delivered)",
        ),
        (
            Err(Error::Closed {
                code: 1006,
                reason: String::new(),
            }),
            "unknown (connection closed by the relay (1006)); not resent",
        ),
    ] {
        feed.answer(answer).await;
        run.say(&format!("/send {file} again")).await;
        let line = run.line().await;
        assert!(
            line.starts_with(expected),
            "expected {expected:?}, got {line:?}"
        );
        let _ = feed.sent().await;
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn a_send_with_a_bad_public_identity_file_sends_nothing() {
    let dir = scratch("session-bad-file");
    let bad = dir.join("bad.pub");
    std::fs::write(&bad, "not a kard file").unwrap();
    let (mut feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    assert_eq!(run.line().await, "connected");

    run.say("/send missing.pub hi").await;
    run.line_starting("not sent, missing.pub: could not open")
        .await;
    run.say(&format!("/send {} hi", bad.display())).await;
    run.line_starting(&format!(
        "not sent, {}: the first line must be kard-public-v1",
        kard_client::display::printable(bad.to_string_lossy().as_bytes())
    ))
    .await;
    feed.nothing_sent().await;
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn the_commands_are_send_help_and_quit() {
    let (feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    assert_eq!(run.line().await, "connected");

    run.say("/help").await;
    for expected in HELP {
        assert_eq!(&run.line().await, expected);
    }
    run.say("/frobnicate").await;
    assert_eq!(
        run.line().await,
        "/frobnicate: not a command. /help lists the commands."
    );
    run.say("hello").await;
    assert_eq!(
        run.line().await,
        "hello: not a command. /help lists the commands."
    );
    run.say("/send").await;
    assert_eq!(&run.line().await, HELP[0]);
    run.say("   ").await;
    run.nothing_more().await;

    run.say("/exit").await;
    assert_eq!(run.finish().await, Finish::Left);
    assert!(feed.is_closed());
}

#[tokio::test]
async fn one_prompt_ends_each_round_of_output() {
    let dir = scratch("session-prompts");
    let bob = identity(2);
    let file = contact(&dir, &bob);
    let (mut feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;

    assert_eq!(run.round(1).await, ["connected"]);
    // Several lines of help, and one prompt after all of them.
    run.say("/help").await;
    assert_eq!(run.round(HELP.len()).await, HELP);
    // A status, a prompt.
    run.say(&format!("/send {file} hi")).await;
    assert_eq!(run.round(1).await, ["forwarded (not delivery-confirmed)"]);
    let _ = feed.sent().await;
    // A line that says nothing still uses the prompt up.
    run.say("   ").await;
    assert!(run.round(0).await.is_empty());
    // A message that arrives while nothing is typed.
    feed.deliver(seal(&bob, run.identity.public(), b"hi", &mut XorShift(21)).unwrap())
        .await;
    let prefix = id_prefix(&bob.id());
    assert_eq!(run.round(1).await, [format!("< [bob {prefix}] hi")]);

    run.say("/quit").await;
    assert_eq!(run.finish().await, Finish::Left);
    fs::remove_dir_all(&dir).unwrap();
}

// ------------------------------------------------------------------ via a proxy

#[tokio::test]
async fn a_proxy_that_cannot_be_used_as_it_is_set_up_is_not_tried_again() {
    let refused = Error::Proxy {
        what: "the proxy refused the username and password".to_owned(),
        refused: true,
    };
    let mut run = start(policy(), vec![Err(refused)], 1).await;
    assert_eq!(
        run.line().await,
        "could not connect: the proxy refused the username and password; not trying again: \
         the proxy cannot be used as it is set up"
    );
    assert_eq!(run.finish().await, Finish::Failed);
}

#[tokio::test]
async fn a_proxy_that_went_silent_is_tried_again() {
    let gone = Error::Proxy {
        what: "the proxy stopped answering while the tunnel was being set up".to_owned(),
        refused: false,
    };
    let (feed, relay) = fake();
    let mut run = start(policy(), vec![Err(gone), Ok(relay)], 1).await;
    run.line_starting(
        "could not connect: the proxy stopped answering while the tunnel was being set up; \
         trying again in ",
    )
    .await;
    assert_eq!(run.line().await, "connected");
    assert_eq!(run.attempts(), 2);
    run.say("/quit").await;
    assert_eq!(run.finish().await, Finish::Left);
    assert!(feed.is_closed());
}
