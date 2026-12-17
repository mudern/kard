#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

//! The session through its own interface: commands in, events out, over a
//! connection the test holds. The relay here is a pair of channels: what the
//! test puts in is what the session receives, and nothing is verified on the
//! way; what the session sends is sealed for real.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kard_core::{MAX_CONTENT_LEN, PublicIdentity, SecretIdentity, identity_id, seal};
use kard_transport::{Error, SendStatus, Transport, frame::close_code};
use rand_core::{TryCryptoRng, TryRng};
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::*;
use crate::test_support::{XorShift, identity};

/// Long enough for a loaded machine, short enough not to hide a hang.
const WAIT: Duration = Duration::from_secs(30);

// ------------------------------------------------------------------ the relay

/// The connection, as the session holds it.
#[derive(Clone)]
struct Fake(Arc<Shared>);

struct Shared {
    /// What the relay hands the client.
    incoming: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    /// What `send` answers, the first scripted first.
    answers: Mutex<VecDeque<Result<SendStatus, Error>>>,
    over: Mutex<Option<Error>>,
    /// How many packets the session handed over.
    sends: AtomicUsize,
    closed: AtomicBool,
}

/// The test's hand on that connection.
struct Feed {
    incoming: Option<mpsc::Sender<Vec<u8>>>,
    shared: Arc<Shared>,
}

fn fake() -> (Feed, Fake) {
    let (incoming, incoming_in) = mpsc::channel(64);
    let shared = Arc::new(Shared {
        incoming: AsyncMutex::new(incoming_in),
        answers: Mutex::new(VecDeque::new()),
        over: Mutex::new(None),
        sends: AtomicUsize::new(0),
        closed: AtomicBool::new(false),
    });
    (
        Feed {
            incoming: Some(incoming),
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

    async fn answer(&self, result: Result<SendStatus, Error>) {
        self.shared.answers.lock().unwrap().push_front(result);
    }

    /// The relay loses the connection, with `error` to show for it.
    async fn end(&mut self, error: Error) {
        *self.shared.over.lock().unwrap() = Some(error);
        self.incoming.take();
    }

    fn sends(&self) -> usize {
        self.shared.sends.load(Ordering::SeqCst)
    }

    fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::SeqCst)
    }
}

impl Transport for Fake {
    async fn send(
        &self,
        _destination: kard_core::IdentityId,
        _packet: &[u8],
    ) -> Result<SendStatus, Error> {
        if let Some(error) = self.0.over.lock().unwrap().clone() {
            return Err(error);
        }
        self.0.sends.fetch_add(1, Ordering::SeqCst);
        match self.0.answers.lock().unwrap().pop_back() {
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
                .unwrap()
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
    attempts: AsyncMutex<VecDeque<Result<Fake, Error>>>,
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

// -------------------------------------------------------------- the random source

/// xorshift64*, which the test can make fail.
#[derive(Clone)]
struct Random {
    inner: XorShift,
    off: Arc<AtomicBool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Failed;

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the random source was switched off")
    }
}

impl std::error::Error for Failed {}

impl TryRng for Random {
    type Error = Failed;

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Failed> {
        for byte in dst.iter_mut() {
            *byte = self.try_next_u64()? as u8;
        }
        Ok(())
    }

    fn try_next_u32(&mut self) -> Result<u32, Failed> {
        self.try_next_u64().map(|value| value as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Failed> {
        if self.off.load(Ordering::SeqCst) {
            Err(Failed)
        } else {
            self.inner.try_next_u64().map_err(|_| Failed)
        }
    }
}

impl TryCryptoRng for Random {}

// -------------------------------------------------------------------- the run

struct Run {
    commands: Option<mpsc::Sender<Command>>,
    events: mpsc::Receiver<Event>,
    done: JoinHandle<Finish>,
    made: Arc<AtomicUsize>,
    /// Set to make the random source fail.
    off: Arc<AtomicBool>,
    me: Arc<SecretIdentity>,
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
        attempts: AsyncMutex::new(attempts.into()),
        made: Arc::clone(&made),
    };
    let (commands, mut commands_in) = mpsc::channel(16);
    let (events, events_in) = mpsc::channel(256);
    let mut session = Session::new(Arc::clone(&me), policy);
    let off = Arc::new(AtomicBool::new(false));
    let mut rng = Random {
        inner: XorShift(seed.wrapping_mul(31) ^ 7),
        off: Arc::clone(&off),
    };
    let done = tokio::spawn(async move {
        session
            .run(&dial, &mut commands_in, &events, &mut rng)
            .await
    });
    Run {
        commands: Some(commands),
        events: events_in,
        done,
        made,
        off,
        me,
    }
}

impl Run {
    /// The next thing the session says; `None` when it has nothing left to
    /// say, which is how a session that gave up ends.
    async fn next(&mut self) -> Option<Event> {
        timeout(WAIT, self.events.recv())
            .await
            .expect("the session says something")
    }

    /// Everything up to the next `Settled`, which is taken as well. A session
    /// that ends without settling ends the round.
    async fn round(&mut self) -> Vec<Event> {
        let mut said = Vec::new();
        loop {
            match self.next().await {
                Some(Event::Settled) | None => return said,
                Some(other) => said.push(other),
            }
        }
    }

    /// A round of exactly one event.
    async fn one(&mut self) -> Event {
        let round = self.round().await;
        assert_eq!(round.len(), 1, "{round:?}");
        round.into_iter().next().unwrap()
    }

    /// Waits for `Connected`, and for the end of the round it is in.
    async fn connected(&mut self) {
        while !matches!(self.next().await, Some(Event::Connected)) {}
        while !matches!(self.next().await, Some(Event::Settled) | None) {}
    }

    /// Waits a while, and fails if the session says anything at all.
    async fn nothing_more(&mut self) {
        let said = timeout(Duration::from_millis(300), self.events.recv()).await;
        assert!(said.is_err(), "the session said {said:?}");
    }

    async fn send(&self, public: PublicIdentity, text: &str, tag: u64) {
        self.commands
            .as_ref()
            .unwrap()
            .send(Command::Send {
                public,
                text: text.to_owned(),
                tag,
            })
            .await
            .expect("the session is still taking commands");
    }

    fn end_commands(&mut self) {
        self.commands.take();
    }

    async fn finish(mut self) -> Finish {
        timeout(WAIT, &mut self.done)
            .await
            .expect("the session ends")
            .expect("the session does not panic")
    }
}

// ----------------------------------------------------------------- the happy path

#[tokio::test]
async fn what_happens_is_reported_as_events_and_settled_ends_a_round() {
    let bob = identity(2);
    let (feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    assert_eq!(run.round().await, [Event::Connected]);

    run.send(bob.public().clone(), "hello bob", 7).await;
    assert_eq!(
        run.round().await,
        [Event::Sent {
            tag: 7,
            to: bob.id(),
            outcome: Outcome::Forwarded,
        }]
    );
    assert_eq!(feed.sends(), 1);

    let sealed = seal(&bob, run.me.public(), b"hi there", &mut XorShift(5)).unwrap();
    feed.deliver(sealed).await;
    assert_eq!(
        run.round().await,
        [Event::Received {
            from: bob.id(),
            sender: Box::new(bob.public().clone()),
            content: b"hi there".to_vec(),
        }]
    );

    // The commands are over: the same as leaving, and the relay is told.
    run.end_commands();
    assert_eq!(run.finish().await, Finish::Left);
    assert!(feed.is_closed(), "the relay is told at once");
}

#[tokio::test]
async fn the_outcome_of_a_send_is_what_the_relay_answered_under_the_same_tag() {
    let bob = identity(2);
    let (feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    assert_eq!(run.round().await, [Event::Connected]);

    let cases = [
        (Ok(SendStatus::Unreachable), Outcome::Unreachable),
        (Ok(SendStatus::Congested), Outcome::Congested),
        (Ok(SendStatus::Unknown), Outcome::Unknown),
        (
            Err(Error::Closed {
                code: 1006,
                reason: String::new(),
            }),
            Outcome::Failed(Error::Closed {
                code: 1006,
                reason: String::new(),
            }),
        ),
        (Err(Error::Busy), Outcome::Failed(Error::Busy)),
    ];
    let count = cases.len();
    for (at, (answer, outcome)) in cases.into_iter().enumerate() {
        feed.answer(answer).await;
        // Tags are the caller's own: nothing here depends on their order.
        let tag = u64::try_from(count - at).unwrap();
        run.send(bob.public().clone(), "again", tag).await;
        assert_eq!(
            run.round().await,
            [Event::Sent {
                tag,
                to: bob.id(),
                outcome,
            }]
        );
    }
    // And a tag may be used again: the session keeps nothing of them.
    run.send(bob.public().clone(), "once more", 5).await;
    assert_eq!(
        run.round().await,
        [Event::Sent {
            tag: 5,
            to: bob.id(),
            outcome: Outcome::Forwarded,
        }]
    );
    run.end_commands();
    assert_eq!(run.finish().await, Finish::Left);
}

#[tokio::test]
async fn a_message_that_cannot_be_sent_comes_back_not_sent_under_its_tag() {
    let bob = identity(2);
    let (feed, relay) = fake();
    let mut run = start(policy(), vec![Err(Error::Timeout), Ok(relay)], 1).await;
    assert!(matches!(
        run.one().await,
        Event::NotConnected {
            reason,
            again: Again::After(_)
        } if reason == "timed out"
    ));

    // Nothing is sent, and nothing is kept for when the relay is back.
    run.send(bob.public().clone(), "too early", 3).await;
    assert_eq!(
        run.round().await,
        [Event::NotSent {
            tag: 3,
            to: bob.id(),
            why: NotSent::NotConnected,
        }]
    );

    // Too long for a packet, connection or no connection.
    run.connected().await;
    let too_long = "x".repeat(MAX_CONTENT_LEN + 1);
    run.send(bob.public().clone(), &too_long, 4).await;
    assert_eq!(
        run.round().await,
        [Event::NotSent {
            tag: 4,
            to: bob.id(),
            why: NotSent::TooLarge {
                len: MAX_CONTENT_LEN + 1,
            },
        }]
    );
    assert_eq!(feed.sends(), 0);

    // The relay is up, but the random source is not: nothing that needs
    // randomness is made, so nothing is sent.
    run.off.store(true, Ordering::SeqCst);
    run.send(bob.public().clone(), "no luck", 5).await;
    assert_eq!(
        run.round().await,
        [Event::NotSent {
            tag: 5,
            to: bob.id(),
            why: NotSent::Sealing(kard_core::Error::Randomness),
        }]
    );
    assert_eq!(feed.sends(), 0);

    run.end_commands();
    assert_eq!(run.finish().await, Finish::Left);
}

#[tokio::test]
async fn a_sender_comes_with_the_public_identity_it_signed_with_once_a_packet() {
    let bob = identity(2);
    let carol = identity(3);
    let (feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    run.connected().await;

    let first = seal(&bob, run.me.public(), b"first", &mut XorShift(8)).unwrap();
    feed.deliver(first.clone()).await;
    let Event::Received {
        from,
        sender,
        content,
    } = run.one().await
    else {
        panic!("a message was delivered");
    };
    assert_eq!(from, bob.id());
    // The id is the hash of that public identity: it is the identity to answer.
    assert_eq!(identity_id(&sender), from);
    assert_eq!(*sender, *bob.public());
    assert_eq!(content, b"first".to_vec());

    // The same packet again is nothing new; from someone else it is.
    feed.deliver(first).await;
    feed.deliver(seal(&carol, run.me.public(), b"from carol", &mut XorShift(9)).unwrap())
        .await;
    assert_eq!(
        run.round().await,
        [Event::Received {
            from: carol.id(),
            sender: Box::new(carol.public().clone()),
            content: b"from carol".to_vec(),
        }]
    );
    run.end_commands();
    assert_eq!(run.finish().await, Finish::Left);
}

#[tokio::test]
async fn a_packet_that_does_not_open_is_reported_once_per_connection_and_nothing_of_it_comes_along()
{
    let mallory = identity(9);
    let (feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    run.connected().await;

    // Sealed for someone else, then the same again, then not a packet at all.
    let theirs = seal(&mallory, mallory.public(), b"not for me", &mut XorShift(4)).unwrap();
    feed.deliver(theirs.clone()).await;
    feed.deliver(theirs).await;
    feed.deliver(vec![1, 2, 3]).await;
    assert_eq!(run.round().await, [Event::Unopenable]);
    run.nothing_more().await;
    run.end_commands();
    assert_eq!(run.finish().await, Finish::Left);
}

// --------------------------------------------------------------- when to try again

#[tokio::test]
async fn a_relay_that_is_pointless_to_try_again_ends_the_session() {
    let refused = Error::Connect {
        what: "HTTP 401 Unauthorized".to_owned(),
        status: Some(401),
    };
    let mut run = start(policy(), vec![Err(refused)], 1).await;
    assert_eq!(
        run.round().await,
        [Event::NotConnected {
            reason: "HTTP 401 Unauthorized".to_owned(),
            again: Again::Never("the relay refused the access token"),
        }]
    );
    let made = Arc::clone(&run.made);
    assert_eq!(run.finish().await, Finish::Failed);
    assert_eq!(made.load(Ordering::SeqCst), 1);

    // Replaced while connected: the same, after a connection that was there.
    let (mut feed, relay) = fake();
    let mut run = start(policy(), vec![Ok(relay)], 1).await;
    run.connected().await;
    feed.end(Error::Closed {
        code: close_code::REPLACED,
        reason: "replaced".to_owned(),
    })
    .await;
    assert_eq!(
        run.round().await,
        [Event::Disconnected {
            reason: "connection closed by the relay (4005, replaced)".to_owned(),
            again: Again::Never(
                "another connection authenticated as this identity; two clients must not share a key",
            ),
        }]
    );
    assert_eq!(run.finish().await, Finish::Failed);
}

#[tokio::test]
async fn a_proxy_that_refused_is_not_tried_again_and_one_that_went_silent_is() {
    let silent = "the proxy stopped answering while the tunnel was being set up";
    let refused = Error::Proxy {
        what: "the proxy refused the username and password".to_owned(),
        refused: true,
    };
    let mut run = start(policy(), vec![Err(refused)], 1).await;
    assert_eq!(
        run.round().await,
        [Event::NotConnected {
            reason: "the proxy refused the username and password".to_owned(),
            again: Again::Never("the proxy cannot be used as it is set up"),
        }]
    );
    let made = Arc::clone(&run.made);
    assert_eq!(run.finish().await, Finish::Failed);
    assert_eq!(made.load(Ordering::SeqCst), 1);

    let gone = Error::Proxy {
        what: silent.to_owned(),
        refused: false,
    };
    let (feed, relay) = fake();
    let mut run = start(policy(), vec![Err(gone), Ok(relay)], 1).await;
    assert!(matches!(
        run.one().await,
        Event::NotConnected {
            reason,
            again: Again::After(_)
        } if reason == silent
    ));
    run.connected().await;
    assert_eq!(run.made.load(Ordering::SeqCst), 2);
    run.end_commands();
    assert_eq!(run.finish().await, Finish::Left);
    assert!(feed.is_closed());
}
