//! One identity talking over one relay: commands in, events out.
//!
//! The session owns no files and keeps no history. What is handed to it is
//! sealed and sent, or not sent; what comes in is opened and reported, if it
//! opens, is the first copy, and is under the limit. Nothing is ever sent
//! again, and nothing is kept for when there is a connection again.
//!
//! It is the one place where a client decides what to do about a connection
//! that is lost, so that two clients cannot come to differ about it.
//!
//! Message content is passed on as it was opened: bytes that another user
//! chose. What of them may reach a screen is [`crate::display`]'s to say.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kard_core::{MAX_CONTENT_LEN, PublicIdentity, SecretIdentity, identity_id, open, seal};
use kard_transport::frame::close_code;
use kard_transport::{Error, SendStatus, Transport};
use rand_core::TryCryptoRng;
use tokio::sync::mpsc;

use crate::backoff::Backoff;
use crate::dedup::Dedup;
use crate::limiter::Limiter;

/// Messages remembered against repeats.
const REMEMBERED: usize = 4096;
/// How long they are remembered.
const REMEMBERED_FOR: Duration = Duration::from_secs(10 * 60);
/// Packets waiting for the session's attention. The relay limits what it
/// sends, so an honest connection never fills this.
const WAITING: usize = 16;

/// Times and limits of a session. The defaults are for people; tests shorten
/// the waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// The wait before the second attempt on a relay.
    pub first_wait: Duration,
    /// No wait is longer than this.
    pub longest_wait: Duration,
    /// A connection that lasted this long starts the waits over.
    pub stable_for: Duration,
    /// Packets opened per second, before the rest are dropped.
    pub decrypt_per_second: u64,
    /// How many packets may be opened at once.
    pub decrypt_burst: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            first_wait: Duration::from_secs(1),
            longest_wait: Duration::from_secs(30),
            stable_for: Duration::from_secs(30),
            // The most an honest relay hands one connection: twenty packets a
            // second. An honest stream is never dropped.
            decrypt_per_second: 20,
            decrypt_burst: 40,
        }
    }
}

/// Makes one connection to the relay, authenticated as the session's
/// identity.
pub trait Dial {
    /// What a connection is.
    type Connection: Transport;

    /// Connects, and proves the identity. Nothing is sent or received yet.
    ///
    /// The future is `Send`, so that a session can be run on a task of its own.
    fn dial(&self) -> impl Future<Output = Result<Self::Connection, Error>> + Send;
}

/// What a session is asked to do.
///
/// There is no command for leaving. A session ends when the last sender of its
/// commands is dropped, or when going on is pointless ([`Finish::Failed`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Seal `text` for `public` and hand it to the relay.
    Send {
        /// Who the message is for.
        public: PublicIdentity,
        /// The message. At most [`kard_core::MAX_CONTENT_LEN`] bytes.
        text: String,
        /// The caller's own mark on the message. It comes back unchanged with
        /// the outcome, so that a client can tell which of its messages that
        /// outcome is about.
        tag: u64,
    },
}

/// What a session has to say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The relay accepted this identity.
    Connected,
    /// An attempt on the relay failed.
    NotConnected {
        /// What failed, in words that a user can act on.
        reason: String,
        /// What the session does next. After [`Again::Never`] the session is
        /// over, and ends with [`Finish::Failed`].
        again: Again,
    },
    /// The connection is over.
    Disconnected {
        /// Why, in words that a user can act on.
        reason: String,
        /// What the session does next. After [`Again::Never`] the session is
        /// over, and ends with [`Finish::Failed`].
        again: Again,
    },
    /// What became of a message handed to the relay.
    Sent {
        /// The mark the message was given.
        tag: u64,
        /// Who it was for.
        to: kard_core::IdentityId,
        /// The relay's word on it, or the lack of one.
        outcome: Outcome,
    },
    /// A message was not handed to the relay at all. Nothing of it is kept.
    NotSent {
        /// The mark the message was given.
        tag: u64,
        /// Who it was for.
        to: kard_core::IdentityId,
        /// Why it was not sent.
        why: NotSent,
    },
    /// A message that opened for this identity, is the first copy of it, and
    /// came in under the limit.
    ///
    /// `sender` is the identity that signed the packet, which is what makes
    /// `from` what it is. Whether it is the identity the user has in mind is
    /// for the user to say, out of band.
    Received {
        /// The sender's identity id.
        from: kard_core::IdentityId,
        /// The sender's public identity, as it signed with. On its own, so
        /// that every other event stays small.
        sender: Box<PublicIdentity>,
        /// The message, exactly as it was sealed.
        content: Vec<u8>,
    },
    /// A packet arrived that does not open for this identity. Said once per
    /// connection, and nothing of the packet comes with it.
    Unopenable,
    /// Packets are arriving faster than they are opened. The rest are dropped
    /// until they stop.
    OverTheLimit {
        /// How many a second are opened.
        per_second: u64,
    },
    /// Packets that were dropped have stopped arriving. None of them was
    /// opened, so none of them is shown.
    Dropped {
        /// How many were dropped.
        count: u64,
    },
    /// Everything there was to say about what has happened so far has been
    /// said. Nothing follows until another command, another packet, or
    /// another change in the connection.
    Settled,
}

/// What the session does after a connection attempt or a connection fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Again {
    /// It tries the relay again after this long.
    After(Duration),
    /// It does not, because of this: nothing will change by waiting.
    Never(&'static str),
}

/// What became of a message handed to the relay. None of it says that anyone
/// read the message: the relay's word is a claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The relay says it handed the message to a connection authenticated as
    /// the recipient.
    Forwarded,
    /// No connection is authenticated as the recipient. The message was
    /// dropped, and nothing is queued.
    Unreachable,
    /// A limit was reached, on this side or at the recipient. The message was
    /// not forwarded.
    Congested,
    /// The relay did not answer in time. The message may have been delivered.
    Unknown,
    /// The connection ended, or had no room, while the message was with it.
    /// Whether it was handed over is not known, and it is not sent again.
    Failed(Error),
}

/// Why a message was not handed to the relay at all. It was not sent, and
/// nothing is kept of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotSent {
    /// There was no connection at the time.
    NotConnected,
    /// The message is longer than [`kard_core::MAX_CONTENT_LEN`] bytes.
    TooLarge {
        /// How long it is, in bytes.
        len: usize,
    },
    /// It could not be sealed: the random source failed, or the recipient's
    /// key is one no packet can be sealed to.
    Sealing(kard_core::Error),
}

/// How a session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finish {
    /// The commands are over: the user left, or the client went away.
    Left,
    /// The relay, the network, or a proxy in front of either made going on
    /// pointless. The event that said so came last.
    Failed,
}

/// One identity talking over one relay.
pub struct Session<T: Transport + Send + Sync + 'static> {
    /// Shared with whatever makes the connections, which proves the identity.
    identity: Arc<SecretIdentity>,
    policy: Policy,
    backoff: Backoff,
    seen: Dedup,
    limiter: Limiter,
    /// The connection, while there is one.
    live: Option<Arc<T>>,
    /// Keeps the channel to the session's own reader open, and lets the
    /// session be run again.
    events: Option<mpsc::Sender<Incoming>>,
    connected_at: Option<Instant>,
    /// Set while waiting to try the relay again.
    retry_at: Option<Instant>,
    /// Packets dropped for coming in over the limit, since the last word about it.
    dropped: u64,
    /// Whether this connection has already had a packet that would not open.
    noted_unopenable: bool,
    /// Something was said since the session last settled.
    unsettled: bool,
}

/// What the reader of a connection has for the session.
enum Incoming {
    Packet(Vec<u8>),
    /// The connection is over.
    Ended(Error),
}

impl<T: Transport + Send + Sync + 'static> Session<T> {
    /// A session for `identity`, with the times and limits of `policy`.
    pub fn new(identity: Arc<SecretIdentity>, policy: Policy) -> Self {
        Self {
            backoff: Backoff::new(policy.first_wait, policy.longest_wait),
            seen: Dedup::new(REMEMBERED, REMEMBERED_FOR),
            limiter: Limiter::new(policy.decrypt_per_second, policy.decrypt_burst),
            identity,
            policy,
            live: None,
            events: None,
            connected_at: None,
            retry_at: None,
            dropped: 0,
            noted_unopenable: false,
            unsettled: false,
        }
    }

    /// The identity everything is sealed and opened with.
    pub fn identity(&self) -> &SecretIdentity {
        &self.identity
    }

    /// Runs until the commands are over or going on is pointless.
    ///
    /// `dial` is called for every attempt on the relay. A connection that is
    /// lost is made again after a wait that grows; nothing is ever sent again.
    /// When this returns, the connection is closed.
    pub async fn run<D, R>(
        &mut self,
        dial: &D,
        input: &mut mpsc::Receiver<Command>,
        output: &mpsc::Sender<Event>,
        rng: &mut R,
    ) -> Finish
    where
        D: Dial<Connection = T>,
        R: TryCryptoRng,
    {
        let (events, mut incoming) = mpsc::channel(WAITING);
        self.events = Some(events);
        let finish = loop {
            // Not connected, and not waiting to: time for an attempt.
            if self.live.is_none() && self.retry_at.is_none() {
                match dial.dial().await {
                    Ok(transport) => {
                        self.attached(transport);
                        self.say(output, Event::Connected).await;
                    }
                    Err(error) => {
                        let reason = connect_problem(&error);
                        if let Some(why) = hopeless(&error) {
                            self.say(
                                output,
                                Event::NotConnected {
                                    reason,
                                    again: Again::Never(why),
                                },
                            )
                            .await;
                            break Finish::Failed;
                        }
                        let wait = self.next_wait(rng);
                        self.say(
                            output,
                            Event::NotConnected {
                                reason,
                                again: Again::After(wait),
                            },
                        )
                        .await;
                        self.retry_at = Some(Instant::now() + wait);
                    }
                }
            }

            // Settled, once everything there was to say has been said.
            if self.unsettled {
                let _ = output.send(Event::Settled).await;
                self.unsettled = false;
            }

            let wake = self.retry_at;
            tokio::select! {
                command = input.recv() => {
                    // The commands are over: the same as leaving.
                    let Some(command) = command else { break Finish::Left; };
                    self.on_command(command, output, rng).await;
                }
                event = incoming.recv() => {
                    // Cannot happen while `self.events` holds a sender.
                    let Some(event) = event else { break Finish::Left; };
                    if let Some(finish) = self.on_incoming(event, output, rng).await {
                        break finish;
                    }
                }
                () = tokio::time::sleep_until(tokio::time::Instant::from_std(
                    wake.unwrap_or_else(Instant::now),
                )), if wake.is_some() => {
                    self.retry_at = None;
                }
            }
        };
        // Leaving politely: the relay learns at once that this connection is over.
        if let Some(live) = self.live.take() {
            let _ = live.close().await;
        }
        self.events = None;
        finish
    }

    /// A connection that is up and authenticated.
    fn attached(&mut self, transport: T) {
        let transport = Arc::new(transport);
        if let Some(events) = self.events.clone() {
            tokio::spawn(deliver(Arc::clone(&transport), events));
        }
        self.live = Some(transport);
        self.connected_at = Some(Instant::now());
        self.dropped = 0;
        self.noted_unopenable = false;
    }

    fn next_wait<R: TryCryptoRng>(&mut self, rng: &mut R) -> Duration {
        self.backoff
            .next_wait(|below| rng.try_next_u64().ok().map(|random| random % below))
    }

    async fn on_command<R: TryCryptoRng>(
        &mut self,
        command: Command,
        output: &mpsc::Sender<Event>,
        rng: &mut R,
    ) {
        let Command::Send { public, text, tag } = command;
        self.send(public, text, tag, output, rng).await;
    }

    /// What one connection has for the session. `Some` ends the session.
    async fn on_incoming<R: TryCryptoRng>(
        &mut self,
        incoming: Incoming,
        output: &mpsc::Sender<Event>,
        rng: &mut R,
    ) -> Option<Finish> {
        match incoming {
            Incoming::Packet(packet) => {
                self.show(packet, output).await;
                None
            }
            Incoming::Ended(error) => {
                self.live = None;
                // A connection that lasted says nothing about the next attempt
                // being hopeless, so the waits start over.
                if self
                    .connected_at
                    .is_some_and(|at| at.elapsed() >= self.policy.stable_for)
                {
                    self.backoff.reset();
                }
                let reason = error.to_string();
                if let Some(why) = hopeless(&error) {
                    self.say(
                        output,
                        Event::Disconnected {
                            reason,
                            again: Again::Never(why),
                        },
                    )
                    .await;
                    return Some(Finish::Failed);
                }
                let wait = self.next_wait(rng);
                self.say(
                    output,
                    Event::Disconnected {
                        reason,
                        again: Again::After(wait),
                    },
                )
                .await;
                self.retry_at = Some(Instant::now() + wait);
                None
            }
        }
    }

    /// Seals `text` for `public` and hands it to the relay.
    async fn send<R: TryCryptoRng>(
        &mut self,
        public: PublicIdentity,
        text: String,
        tag: u64,
        output: &mpsc::Sender<Event>,
        rng: &mut R,
    ) {
        let to = identity_id(&public);
        let Some(transport) = self.live.clone() else {
            // Not connected: nothing is kept for later.
            self.say(
                output,
                Event::NotSent {
                    tag,
                    to,
                    why: NotSent::NotConnected,
                },
            )
            .await;
            return;
        };
        if text.len() > MAX_CONTENT_LEN {
            self.say(
                output,
                Event::NotSent {
                    tag,
                    to,
                    why: NotSent::TooLarge { len: text.len() },
                },
            )
            .await;
            return;
        }
        let packet = match seal(&self.identity, &public, text.as_bytes(), rng) {
            Ok(packet) => packet,
            Err(error) => {
                self.say(
                    output,
                    Event::NotSent {
                        tag,
                        to,
                        why: NotSent::Sealing(error),
                    },
                )
                .await;
                return;
            }
        };

        // The relay's word on it. Forwarded is a claim, never a confirmation
        // that anyone read the message.
        let outcome = match transport.send(to, &packet).await {
            Ok(SendStatus::Forwarded) => Outcome::Forwarded,
            Ok(SendStatus::Unreachable) => Outcome::Unreachable,
            Ok(SendStatus::Congested) => Outcome::Congested,
            Ok(SendStatus::Unknown) => Outcome::Unknown,
            Err(error) => Outcome::Failed(error),
        };
        self.say(output, Event::Sent { tag, to, outcome }).await;
    }

    /// Reports one packet, if it opens, is new, and is not over the limit.
    async fn show(&mut self, packet: Vec<u8>, output: &mpsc::Sender<Event>) {
        let now = tokio::time::Instant::now().into_std();
        if !self.limiter.allow(now) {
            self.dropped += 1;
            if self.dropped == 1 {
                self.say(
                    output,
                    Event::OverTheLimit {
                        per_second: self.policy.decrypt_per_second,
                    },
                )
                .await;
            }
            return;
        }
        if self.dropped != 0 {
            let count = self.dropped;
            self.dropped = 0;
            self.say(output, Event::Dropped { count }).await;
        }

        // Not sealed for this identity, or damaged on the way. Nothing of it
        // is reported, not even that it came from anyone in particular.
        let message = match open(&self.identity, &packet) {
            Ok(message) => message,
            Err(_) => {
                if !self.noted_unopenable {
                    self.noted_unopenable = true;
                    self.say(output, Event::Unopenable).await;
                }
                return;
            }
        };
        // A repeat: the same message from the same sender, lately.
        if !self
            .seen
            .is_new(message.sender_id(), message.message_id(), now)
        {
            return;
        }
        let event = Event::Received {
            from: message.sender_id(),
            sender: Box::new(message.sender().clone()),
            content: message.into_content(),
        };
        self.say(output, event).await;
    }

    /// Says one event, and that the session is not settled.
    async fn say(&mut self, output: &mpsc::Sender<Event>, event: Event) {
        let _ = output.send(event).await;
        self.unsettled = true;
    }
}

/// Hands what the relay sends to the session, and tells it when that is over.
async fn deliver<T: Transport>(transport: Arc<T>, events: mpsc::Sender<Incoming>) {
    loop {
        match transport.recv().await {
            Ok(packet) => {
                if events.send(Incoming::Packet(packet)).await.is_err() {
                    return;
                }
            }
            Err(error) => {
                let _ = events.send(Incoming::Ended(error)).await;
                return;
            }
        }
    }
}

/// Why an attempt on the relay failed, as it may be shown after the words
/// "could not connect". The transport already says those for its own kinds of
/// failure, and its text is kept: it is what the user has to act on.
fn connect_problem(error: &Error) -> String {
    match error {
        Error::Connect { what, .. } | Error::Proxy { what, .. } => what.clone(),
        error => error.to_string(),
    }
}

/// Why an error means that trying the relay again cannot help.
fn hopeless(error: &Error) -> Option<&'static str> {
    match error {
        Error::Connect {
            status: Some(401 | 403),
            ..
        } => Some("the relay refused the access token"),
        Error::Connect {
            status: Some(404), ..
        } => Some("there is no kard relay at that address"),
        Error::Protocol(_) => Some("the other end does not speak the kard protocol"),
        Error::Proxy { refused: true, .. } => Some("the proxy cannot be used as it is set up"),
        Error::Auth(_) => Some("this identity could not prove itself"),
        Error::Closed { code, .. } => match *code {
            close_code::REPLACED => Some(
                "another connection authenticated as this identity; two clients must not share a key",
            ),
            close_code::MALFORMED => Some("the relay refused something this client sent"),
            close_code::ABUSING => Some("the relay closed the connection for exceeding its limits"),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
