//! Tests for [`crate::router`], with real identities and real proofs.
//!
//! The "platform" here is a [`TestLink`] that files every frame and does what
//! the test tells it to: fail a socket, back one up, run out of nonces. Time
//! moves only when a test moves it.

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;

use kard_core::{
    BindChallenge, BindProof, CHALLENGE_NONCE_LEN, DUAL_SIGNATURE_LEN, MAX_CIPHERTEXT_LEN,
    PACKET_HEADER_LEN, PAYLOAD_OVERHEAD_LEN, RelayEndpoint, SecretIdentity, generate_identity,
    identity_id, open, prove_binding, seal,
};
use kard_transport::frame::{Frame, MAX_FRAME_LEN, StatusCode, close_code};
use rand_core::{TryCryptoRng, TryRng};

use super::*;

/// xorshift64*, for identities and proofs in tests. Not a random source in
/// any real sense, and never used outside them.
struct XorShift(u64);

impl TryRng for XorShift {
    type Error = Infallible;

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for byte in dst.iter_mut() {
            *byte = self.try_next_u64()? as u8;
        }
        Ok(())
    }

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.try_next_u64()? as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        // Zero is the one seed xorshift cannot use.
        let mut x = if self.0 == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            self.0
        };
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        Ok(x.wrapping_mul(0x2545_F491_4F6C_DD1D))
    }
}

impl TryCryptoRng for XorShift {}

fn identity(seed: u64) -> SecretIdentity {
    generate_identity(&mut XorShift(seed)).unwrap()
}

/// A socket in tests: a number the link files frames under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TestSocket(u64);

/// What the router put on a socket, decoded.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Challenge([u8; CHALLENGE_NONCE_LEN]),
    AuthOk,
    Status(u64, StatusCode),
    Data(Vec<u8>),
    /// Anything else, raw.
    Other(Vec<u8>),
}

impl Seen {
    fn decode(bytes: &[u8]) -> Self {
        match Frame::decode(bytes) {
            Ok(Frame::Challenge(nonce)) => Self::Challenge(nonce),
            Ok(Frame::AuthOk) => Self::AuthOk,
            Ok(Frame::Status { request_id, status }) => Self::Status(request_id, status),
            Ok(Frame::Data(packet)) => Self::Data(packet.to_vec()),
            Ok(_) | Err(_) => Self::Other(bytes.to_vec()),
        }
    }
}

/// What the platform would do, under the test's control.
#[derive(Default)]
struct TestLink {
    /// Frames put on each socket, in order.
    sent: HashMap<u64, VecDeque<Seen>>,
    /// The close code for each socket the router closed.
    closed: HashMap<u64, u16>,
    /// Sockets whose connection is dead.
    dead: HashSet<u64>,
    /// Sockets that are alive but too backed up to take anything.
    congested: HashSet<u64>,
    /// Nonces to hand out before falling back to generated ones.
    scripted_nonces: VecDeque<[u8; CHALLENGE_NONCE_LEN]>,
    /// Whether the random source fails.
    no_randomness: bool,
    /// Every nonce handed out, in order.
    nonces_issued: Vec<[u8; CHALLENGE_NONCE_LEN]>,
}

impl Link for TestLink {
    type Socket = TestSocket;

    fn send(&mut self, socket: &TestSocket, frame: &[u8]) -> Delivery {
        if self.dead.contains(&socket.0) {
            return Delivery::Failed;
        }
        if self.congested.contains(&socket.0) {
            return Delivery::Congested;
        }
        self.sent
            .entry(socket.0)
            .or_default()
            .push_back(Seen::decode(frame));
        Delivery::Sent
    }

    fn close(&mut self, socket: &TestSocket, code: u16) {
        self.closed.insert(socket.0, code);
    }

    fn nonce(&mut self) -> Option<[u8; CHALLENGE_NONCE_LEN]> {
        if self.no_randomness {
            return None;
        }
        let nonce = self.scripted_nonces.pop_front().unwrap_or_else(|| {
            let mut nonce = [0u8; CHALLENGE_NONCE_LEN];
            XorShift(0x6e6f_6e63 + self.nonces_issued.len() as u64)
                .try_fill_bytes(&mut nonce)
                .unwrap();
            nonce
        });
        self.nonces_issued.push(nonce);
        Some(nonce)
    }
}

/// Makes the proof for one authentication attempt.
type MakeProof<'a> = Box<dyn Fn(&mut Harness, [u8; CHALLENGE_NONCE_LEN]) -> BindProof + 'a>;

/// A relay with a controllable platform and clock.
struct Harness {
    router: Router<TestSocket>,
    link: TestLink,
    endpoint: RelayEndpoint,
    now: Millis,
    rng: XorShift,
    next_socket: u64,
    next_request: u64,
    sockets: Vec<(ConnectionId, TestSocket)>,
}

impl Harness {
    fn new(limits: Limits) -> Self {
        let endpoint = RelayEndpoint::parse("wss://relay.example/v1/ws").unwrap();
        Self {
            router: Router::new(endpoint.clone(), limits, Millis(1_000_000)),
            link: TestLink::default(),
            endpoint,
            now: Millis(1_000_000),
            rng: XorShift(0x6b61_7264),
            next_socket: 0,
            next_request: 0,
            sockets: Vec::new(),
        }
    }

    /// Moves the clock, and runs whatever the relay does when time passes.
    fn advance(&mut self, millis: u64) {
        self.now = self.now.plus(millis);
        self.router.expire(self.now, &mut self.link);
    }

    /// A WebSocket that has been accepted and has said nothing yet.
    fn open(&mut self) -> ConnectionId {
        self.next_socket += 1;
        let socket = TestSocket(self.next_socket);
        let id = self
            .router
            .open(socket, self.now, &mut self.link)
            .expect("room for a connection");
        self.sockets.push((id, socket));
        id
    }

    /// Opens a socket the relay may refuse.
    fn try_open(&mut self) -> (Option<ConnectionId>, TestSocket) {
        self.next_socket += 1;
        let socket = TestSocket(self.next_socket);
        let id = self.router.open(socket, self.now, &mut self.link);
        if let Some(id) = id {
            self.sockets.push((id, socket));
        }
        (id, socket)
    }

    fn socket(&self, id: ConnectionId) -> TestSocket {
        self.sockets
            .iter()
            .find(|(known, _)| *known == id)
            .map(|(_, socket)| *socket)
            .expect("a socket the test opened")
    }

    fn frame(&mut self, from: ConnectionId, frame: Frame<'_>) {
        let mut bytes = Vec::new();
        frame.encode(&mut bytes);
        self.router.on_frame(from, &bytes, self.now, &mut self.link);
    }

    fn proof(&mut self, identity: &SecretIdentity, nonce: [u8; CHALLENGE_NONCE_LEN]) -> BindProof {
        let challenge = BindChallenge::new(self.endpoint.clone(), nonce);
        prove_binding(identity, &challenge, &mut self.rng).unwrap()
    }

    /// Says HELLO as `identity`, then proves it with the nonce the relay
    /// issued. The nonce is returned so that tests can replay it.
    fn authenticate(
        &mut self,
        id: ConnectionId,
        identity: &SecretIdentity,
    ) -> [u8; CHALLENGE_NONCE_LEN] {
        self.frame(id, Frame::Hello(identity.public().clone()));
        let nonce = *self.link.nonces_issued.last().unwrap();
        let proof = self.proof(identity, nonce);
        self.frame(id, Frame::Auth(proof));
        nonce
    }

    /// Opens a connection and authenticates it.
    fn connect(&mut self, identity: &SecretIdentity) -> ConnectionId {
        let id = self.open();
        self.authenticate(id, identity);
        let frames = self.received(id);
        assert!(
            matches!(frames.as_slice(), [Seen::Challenge(_), Seen::AuthOk]),
            "the handshake must go challenge, then AUTH_OK, not {frames:?}"
        );
        id
    }

    /// What the router put on a connection's socket since the last look.
    fn received(&mut self, id: ConnectionId) -> Vec<Seen> {
        self.link
            .sent
            .remove(&self.socket(id).0)
            .map(|frames| frames.into_iter().collect())
            .unwrap_or_default()
    }

    /// How the router closed a connection, if it did.
    fn close_code(&self, id: ConnectionId) -> Option<u16> {
        self.link.closed.get(&self.socket(id).0).copied()
    }

    fn close_code_of_socket(&self, socket: TestSocket) -> Option<u16> {
        self.link.closed.get(&socket.0).copied()
    }

    fn seal(
        &mut self,
        sender: &SecretIdentity,
        recipient: &PublicIdentity,
        text: &[u8],
    ) -> Vec<u8> {
        seal(sender, recipient, text, &mut self.rng).unwrap()
    }

    /// Sends a sealed packet, as a client would.
    fn send(&mut self, from: ConnectionId, packet: &[u8]) {
        self.next_request += 1;
        self.frame(
            from,
            Frame::Send {
                request_id: self.next_request,
                packet,
            },
        );
    }
}

/// A [`Seen::Status`] with any request id.
fn is_status(seen: &Seen, status: StatusCode) -> bool {
    matches!(seen, Seen::Status(_, found) if *found == status)
}

/// Drains a connection's socket and asserts that every frame on it is `status`.
fn only_statuses(h: &mut Harness, id: ConnectionId, status: StatusCode, count: usize) {
    let frames = h.received(id);
    assert_eq!(
        frames.len(),
        count,
        "expected {count} frames, got {frames:?}"
    );
    assert!(
        frames.iter().all(|frame| is_status(frame, status)),
        "expected only {status:?}, got {frames:?}"
    );
}

// ------------------------------------------------------------------ routing

#[test]
fn a_packet_reaches_the_connection_routed_as_its_destination() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    let a = h.connect(&alice);
    let b = h.connect(&bob);
    assert_eq!(h.router.authenticated(), 2);
    assert_eq!(h.router.route_of(&bob.id()), Some(b));

    let packet = h.seal(&alice, bob.public(), b"hello bob");
    h.send(a, &packet);

    // Bob's connection got the packet, byte for byte, behind a DATA type byte.
    // Alice's got Forwarded for the request she made.
    assert_eq!(h.received(b), [Seen::Data(packet.clone())]);
    assert_eq!(h.received(a), [Seen::Status(1, StatusCode::Forwarded)]);
    // And the relay never handed the plaintext to anyone.
    assert!(!packet.starts_with(b"hello"));
}

#[test]
fn a_destination_that_is_offline_is_unreachable_at_once_and_nothing_is_kept() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    let a = h.connect(&alice);

    // Bob has never connected.
    let packet = h.seal(&alice, bob.public(), b"are you there");
    h.send(a, &packet);
    only_statuses(&mut h, a, StatusCode::Unreachable, 1);

    // Bob comes online much later and finds nothing waiting...
    h.advance(60_000);
    let b = h.connect(&bob);
    assert!(h.received(b).is_empty());

    // ...because a new packet is delivered at once.
    let again = h.seal(&alice, bob.public(), b"now");
    h.send(a, &again);
    assert_eq!(h.received(b), [Seen::Data(again)]);
    only_statuses(&mut h, a, StatusCode::Forwarded, 1);
}

#[test]
fn a_packet_misdelivered_to_someone_else_is_opaque_to_them() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob, carol) = (identity(1), identity(2), identity(3));
    let a = h.connect(&alice);
    let b = h.connect(&bob);
    let c = h.connect(&carol);

    let packet = h.seal(&alice, bob.public(), b"for bob only");
    h.send(a, &packet);
    // Carol was online the whole time and the relay gave her nothing.
    assert!(h.received(c).is_empty());
    let delivered = h.received(b);
    let [Seen::Data(delivered)] = delivered.as_slice() else {
        panic!("Bob gets one DATA frame");
    };
    assert_eq!(delivered, &packet);

    // Even if the relay had handed the packet to Carol by mistake, all she
    // could learn is that decrypting it fails.
    assert_eq!(
        open(&carol, delivered).err(),
        Some(kard_core::Error::OpenFailed)
    );
    assert_eq!(
        open(&alice, delivered).err(),
        Some(kard_core::Error::OpenFailed)
    );
    assert_eq!(
        open(&bob, delivered).unwrap().content(),
        b"for bob only".as_slice()
    );
}

#[test]
fn an_identity_may_send_to_itself() {
    let mut h = Harness::new(Limits::DEFAULT);
    let alice = identity(1);
    let a = h.connect(&alice);
    let packet = h.seal(&alice, alice.public(), b"a note to myself");
    h.send(a, &packet);
    // The packet is handed over first, then the status for it.
    let frames = h.received(a);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0], Seen::Data(packet));
    assert!(is_status(&frames[1], StatusCode::Forwarded), "{frames:?}");
}

// ------------------------------------------------------------- authentication

#[test]
fn a_connection_that_has_not_authenticated_cannot_send() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    let b = h.connect(&bob);

    // Nothing said yet.
    let stranger = h.open();
    let packet = h.seal(&alice, bob.public(), b"smuggled");
    h.send(stranger, &packet);
    assert_eq!(h.close_code(stranger), Some(close_code::MALFORMED));
    assert!(h.received(b).is_empty());

    // HELLO said, no proof yet.
    let claimed = h.open();
    h.frame(claimed, Frame::Hello(alice.public().clone()));
    h.send(claimed, &packet);
    assert_eq!(h.close_code(claimed), Some(close_code::MALFORMED));
    assert_eq!(h.router.route_of(&identity_id(alice.public())), None);
    assert!(h.received(b).is_empty());

    // Not even a packet to itself.
    assert!(h.received(stranger).is_empty());
}

#[test]
fn a_proof_that_does_not_prove_the_claim_is_rejected() {
    let (alice, mallory) = (identity(1), identity(2));
    let other_relay = RelayEndpoint::parse("wss://evil.example/v1/ws").unwrap();

    // Alice already has a good connection; a failed attempt on another must
    // not disturb it.
    let mut h = Harness::new(Limits::DEFAULT);
    let good = h.connect(&alice);
    let good_nonce = *h.link.nonces_issued.last().unwrap();
    let replayed = h.proof(&alice, good_nonce);

    let attempts: Vec<(&str, MakeProof<'_>)> = vec![
        // Mallory proves Mallory's identity, while HELLO claimed Alice's.
        (
            "another identity's proof",
            Box::new(|_: &mut Harness, nonce: [u8; 32]| {
                prove_binding(
                    &mallory,
                    &BindChallenge::new(
                        RelayEndpoint::parse("wss://relay.example/v1/ws").unwrap(),
                        nonce,
                    ),
                    &mut XorShift(9),
                )
                .unwrap()
            }),
        ),
        // Alice's own proof, from her earlier connection, over that nonce.
        (
            "a replayed proof",
            Box::new(|_: &mut Harness, _: [u8; 32]| replayed),
        ),
        // The right nonce and identity, for a different relay.
        (
            "a proof for another relay",
            Box::new(|h: &mut Harness, nonce: [u8; 32]| {
                prove_binding(
                    &alice,
                    &BindChallenge::new(other_relay.clone(), nonce),
                    &mut h.rng,
                )
                .unwrap()
            }),
        ),
        // Not signatures at all.
        (
            "zero bytes",
            Box::new(|_: &mut Harness, _: [u8; 32]| {
                BindProof::from_bytes(&[0u8; DUAL_SIGNATURE_LEN]).unwrap()
            }),
        ),
    ];

    for (what, make_proof) in attempts {
        let attempt = h.open();
        h.frame(attempt, Frame::Hello(alice.public().clone()));
        let nonce = *h.link.nonces_issued.last().unwrap();
        let proof = make_proof(&mut h, nonce);
        h.frame(attempt, Frame::Auth(proof));
        assert_eq!(h.close_code(attempt), Some(close_code::BAD_AUTH), "{what}");
        assert_eq!(
            h.router.route_of(&identity_id(alice.public())),
            Some(good),
            "{what}"
        );
        assert_eq!(h.close_code(good), None, "{what}");
        assert!(h.router.is_live(good), "{what}");
        // No AUTH_OK ever went out.
        assert!(
            h.received(attempt)
                .iter()
                .all(|frame| matches!(frame, Seen::Challenge(_))),
            "{what}"
        );
    }
    assert!(h.router.is_live(good));
}

#[test]
fn a_nonce_belongs_to_one_connection_and_is_used_once() {
    let mut h = Harness::new(Limits::DEFAULT);
    let alice = identity(1);

    // A nonce and the proof for it, captured from a real handshake.
    let first = h.open();
    let nonce = h.authenticate(first, &alice);
    let captured = h.proof(&alice, nonce);

    // The same proof on the connection that earned it: not allowed any more.
    h.frame(first, Frame::Auth(captured));
    assert_eq!(h.close_code(first), Some(close_code::MALFORMED));
    assert_eq!(h.router.route_of(&alice.id()), None);

    // The same proof on a new connection: the relay issues a fresh nonce
    // there, so the old proof answers the wrong question.
    let second = h.open();
    h.frame(second, Frame::Hello(alice.public().clone()));
    let fresh = *h.link.nonces_issued.last().unwrap();
    assert_ne!(fresh, nonce);
    h.frame(second, Frame::Auth(captured));
    assert_eq!(h.close_code(second), Some(close_code::BAD_AUTH));
    assert_eq!(h.router.route_of(&alice.id()), None);

    // Two connections challenged at the same time never share a nonce.
    let (third, fourth) = (h.open(), h.open());
    h.frame(third, Frame::Hello(alice.public().clone()));
    let third_nonce = *h.link.nonces_issued.last().unwrap();
    h.frame(fourth, Frame::Hello(alice.public().clone()));
    let fourth_nonce = *h.link.nonces_issued.last().unwrap();
    assert_ne!(third_nonce, fourth_nonce);
    // Each proof only works on the connection that was asked.
    let third_proof = h.proof(&alice, third_nonce);
    h.frame(fourth, Frame::Auth(third_proof));
    assert_eq!(h.close_code(fourth), Some(close_code::BAD_AUTH));
    let fourth_proof = h.proof(&alice, fourth_nonce);
    h.frame(third, Frame::Auth(fourth_proof));
    assert_eq!(h.close_code(third), Some(close_code::BAD_AUTH));
    assert_eq!(h.router.route_of(&alice.id()), None);
}

#[test]
fn every_nonce_the_relay_issues_is_different() {
    let mut h = Harness::new(Limits::DEFAULT);
    let alice = identity(1);
    let mut seen = HashSet::new();
    for _ in 0..200 {
        let id = h.open();
        h.frame(id, Frame::Hello(alice.public().clone()));
        h.router.on_closed(id);
        let nonce = *h.link.nonces_issued.last().unwrap();
        assert!(seen.insert(nonce), "a nonce was issued twice");
    }
    assert_eq!(seen.len(), 200);
}

#[test]
fn a_random_source_failure_closes_the_connection_instead_of_a_weak_nonce() {
    let mut h = Harness::new(Limits::DEFAULT);
    let alice = identity(1);
    let id = h.open();
    h.link.no_randomness = true;
    let before = h.link.nonces_issued.len();
    h.frame(id, Frame::Hello(alice.public().clone()));
    assert_eq!(h.close_code(id), Some(close_code::UNAVAILABLE));
    assert_eq!(h.link.nonces_issued.len(), before, "no nonce may be issued");
    assert!(h.received(id).is_empty());
    assert_eq!(h.router.online(), 0);
}

#[test]
fn an_unauthenticated_connection_is_closed_after_five_seconds() {
    // Silent from the start.
    let mut h = Harness::new(Limits::DEFAULT);
    let silent = h.open();
    h.advance(4_999);
    assert!(h.router.is_live(silent));
    h.advance(1);
    assert_eq!(h.close_code(silent), Some(close_code::AUTH_TIMEOUT));
    assert_eq!(h.router.unauthenticated(), 0);

    // HELLO said, AUTH never sent.
    let alice = identity(1);
    let stalled = h.open();
    h.frame(stalled, Frame::Hello(alice.public().clone()));
    h.advance(4_999);
    assert!(h.router.is_live(stalled));
    // The clock ticks, then the proof arrives a moment too late.
    h.advance(1);
    assert_eq!(h.close_code(stalled), Some(close_code::AUTH_TIMEOUT));
    assert_eq!(h.router.route_of(&alice.id()), None);

    // Even when nothing ticks: a late HELLO is refused on its own clock.
    let late = h.open();
    h.now = h.now.plus(6_000);
    h.frame(late, Frame::Hello(alice.public().clone()));
    assert_eq!(h.close_code(late), Some(close_code::AUTH_TIMEOUT));
}

#[test]
fn an_authenticated_connection_is_never_timed_out() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    let a = h.connect(&alice);
    h.advance(3_600_000);
    assert!(h.router.is_live(a));
    assert_eq!(h.close_code(a), None);

    // And it still works after an hour of silence.
    let b = h.connect(&bob);
    let packet = h.seal(&alice, bob.public(), b"still here");
    h.send(a, &packet);
    assert_eq!(h.received(b), [Seen::Data(packet)]);
}

// -------------------------------------------------------------- replacement

#[test]
fn a_new_connection_takes_over_an_identity_only_once_it_has_authenticated() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    let first = h.connect(&alice);
    let bob_id = bob.id();

    // A second connection for the same identity appears. While it has only
    // said HELLO, the first one keeps the route and is left alone.
    let second = h.open();
    h.frame(second, Frame::Hello(alice.public().clone()));
    assert_eq!(h.router.route_of(&alice.id()), Some(first));
    assert_eq!(h.close_code(first), None);

    // It fails to prove itself: nothing changes for the first.
    let nonce = *h.link.nonces_issued.last().unwrap();
    let wrong_identity = h.proof(&bob, nonce);
    h.frame(second, Frame::Auth(wrong_identity));
    assert_eq!(h.close_code(second), Some(close_code::BAD_AUTH));
    assert_eq!(h.router.route_of(&alice.id()), Some(first));
    assert_eq!(h.close_code(first), None);

    // A third one proves itself. Now the route moves, and the first
    // connection is told why it is closing.
    let third = h.connect(&alice);
    assert_eq!(h.router.route_of(&alice.id()), Some(third));
    assert_eq!(h.close_code(first), Some(close_code::REPLACED));

    // The first connection's close event arrives after the fact, as it does
    // on any real platform. It must not take the new route with it.
    h.router.on_closed(first);
    assert_eq!(h.router.route_of(&alice.id()), Some(third));
    assert!(h.router.is_live(third));
    assert_eq!(h.router.online(), 1);
    assert_eq!(h.router.authenticated(), 1);
    let _ = bob_id;

    // A packet for the identity goes to the new connection only.
    let b = h.connect(&bob);
    let packet = h.seal(&bob, alice.public(), b"to the current alice");
    h.send(b, &packet);
    assert_eq!(h.received(third), [Seen::Data(packet)]);
    assert_eq!(h.received(first), []);
}

#[test]
fn the_close_of_an_old_connection_cannot_remove_a_newer_route() {
    // The exact interleaving the specification warns about: old closes while
    // the new one is already in, and the other way round.
    let mut h = Harness::new(Limits::DEFAULT);
    let alice = identity(1);
    let first = h.connect(&alice);
    let second = h.connect(&alice);
    h.router.on_closed(second);
    assert_eq!(h.router.route_of(&alice.id()), None);
    h.router.on_closed(first);
    assert_eq!(h.router.route_of(&alice.id()), None);
    assert_eq!(h.router.online(), 0);

    let third = h.connect(&alice);
    let fourth = h.connect(&alice);
    h.router.on_closed(third);
    assert_eq!(h.router.route_of(&alice.id()), Some(fourth));
    // The same close event twice.
    h.router.on_closed(third);
    assert_eq!(h.router.route_of(&alice.id()), Some(fourth));
}

#[test]
fn events_for_a_closed_connection_are_ignored_even_after_its_slot_is_reused() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    let a = h.connect(&alice);
    let packet = h.seal(&alice, bob.public(), b"late");
    h.router.on_closed(a);
    assert_eq!(h.router.online(), 0);

    // The next connection gets the same slot. Everything that still names
    // the old one must be dropped.
    let b = h.connect(&bob);
    h.send(a, &packet);
    h.router.on_closed(a);
    h.router.on_text(a, &mut h.link);
    h.frame(a, Frame::Hello(bob.public().clone()));
    assert!(h.router.is_live(b));
    assert_eq!(h.close_code(b), None);
    assert_eq!(h.router.route_of(&bob.id()), Some(b));
    assert_eq!(h.router.online(), 1);
    assert_eq!(h.router.unauthenticated(), 0);
    assert!(h.received(b).is_empty());
}

// ------------------------------------------------------------------- limits

#[test]
fn a_sender_may_send_five_packets_a_second_with_a_burst_of_ten() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    let a = h.connect(&alice);
    let b = h.connect(&bob);
    let packet = h.seal(&alice, bob.public(), b"x");

    // The burst.
    for _ in 0..10 {
        h.send(a, &packet);
    }
    only_statuses(&mut h, a, StatusCode::Forwarded, 10);
    assert_eq!(h.received(b).len(), 10);

    // Nothing more until time passes.
    for _ in 0..5 {
        h.send(a, &packet);
    }
    only_statuses(&mut h, a, StatusCode::Congested, 5);
    assert!(h.received(b).is_empty());

    // Half a second buys two more sends, not three.
    h.advance(500);
    for _ in 0..3 {
        h.send(a, &packet);
    }
    let frames = h.received(a);
    assert!(is_status(&frames[0], StatusCode::Forwarded));
    assert!(is_status(&frames[1], StatusCode::Forwarded));
    assert!(is_status(&frames[2], StatusCode::Congested), "{frames:?}");

    // A full second from the last send buys five.
    h.advance(1_000);
    for _ in 0..6 {
        h.send(a, &packet);
    }
    let frames = h.received(a);
    assert_eq!(
        frames
            .iter()
            .filter(|f| is_status(f, StatusCode::Forwarded))
            .count(),
        5,
        "{frames:?}"
    );
    assert!(is_status(&frames[5], StatusCode::Congested));
    assert!(
        h.router.is_live(a),
        "an honest client is never closed for this"
    );
    assert_eq!(h.received(b).len(), 7);
}

#[test]
fn a_sender_is_also_limited_in_bytes() {
    // A byte limit low enough to be the binding one, so the mechanism is
    // seen on its own.
    let limits = Limits {
        send_byte_rate: Rate::new(64 * 1024, 20_000),
        ..Limits::DEFAULT
    };
    let mut h = Harness::new(limits);
    let (alice, bob) = (identity(1), identity(2));
    let a = h.connect(&alice);
    let b = h.connect(&bob);
    let largest = h.seal(&alice, bob.public(), &[7u8; 4096]);
    assert_eq!(largest.len(), PACKET_HEADER_LEN + MAX_CIPHERTEXT_LEN);

    // One largest packet (11 892 bytes on the wire) fits the burst of 20 000.
    h.send(a, &largest);
    only_statuses(&mut h, a, StatusCode::Forwarded, 1);
    // A second does not.
    h.send(a, &largest);
    only_statuses(&mut h, a, StatusCode::Congested, 1);
    assert_eq!(h.received(b).len(), 1);

    // Bytes come back at 64 KiB per second, but never past the burst: the
    // bucket holds 20 000 again, which is one largest packet and not two.
    h.advance(1_000);
    h.send(a, &largest);
    h.send(a, &largest);
    h.send(a, &largest);
    let frames = h.received(a);
    assert!(is_status(&frames[0], StatusCode::Forwarded), "{frames:?}");
    assert!(is_status(&frames[1], StatusCode::Congested), "{frames:?}");
    assert!(is_status(&frames[2], StatusCode::Congested), "{frames:?}");
    // Two seconds is enough for a second one.
    h.advance(2_000);
    h.send(a, &largest);
    only_statuses(&mut h, a, StatusCode::Forwarded, 1);
}

#[test]
fn a_destination_is_also_limited_in_bytes() {
    // A byte limit low enough to be the binding one for the destination.
    let limits = Limits {
        receive_byte_rate: Rate::new(64 * 1024, 20_000),
        ..Limits::DEFAULT
    };
    let mut h = Harness::new(limits);
    let bob = identity(2);
    let b = h.connect(&bob);
    let (carol, dave) = (identity(3), identity(4));
    let (c, d) = (h.connect(&carol), h.connect(&dave));
    let from_carol = h.seal(&carol, bob.public(), b"one");
    let from_dave = h.seal(&dave, bob.public(), b"two");

    // Two of the smallest packets are 15 594 bytes; a third would pass 20 000.
    h.send(c, &from_carol);
    h.send(d, &from_dave);
    only_statuses(&mut h, c, StatusCode::Forwarded, 1);
    only_statuses(&mut h, d, StatusCode::Forwarded, 1);
    h.send(c, &from_carol);
    only_statuses(&mut h, c, StatusCode::Congested, 1);
    assert_eq!(h.received(b).len(), 2);
    assert!(h.router.is_live(b));
}

#[test]
fn a_refused_send_costs_the_sender_nothing() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    let a = h.connect(&alice);
    h.connect(&bob);
    let packet = h.seal(&alice, bob.public(), b"x");

    for _ in 0..10 {
        h.send(a, &packet);
    }
    // Nine over the limit. They must not eat into the budget that comes back.
    for _ in 0..9 {
        h.send(a, &packet);
    }
    h.advance(1_000);
    for _ in 0..5 {
        h.send(a, &packet);
    }
    let frames = h.received(a);
    let forwarded = frames
        .iter()
        .filter(|f| is_status(f, StatusCode::Forwarded))
        .count();
    assert_eq!(forwarded, 15, "{frames:?}");
}

#[test]
fn a_destination_is_limited_to_twenty_packets_a_second() {
    let mut h = Harness::new(Limits::DEFAULT);
    let bob = identity(2);
    let b = h.connect(&bob);
    let senders: Vec<(SecretIdentity, ConnectionId)> = [11, 12, 13, 14, 15, 16]
        .iter()
        .map(|&seed| {
            let who = identity(seed);
            let id = h.connect(&who);
            (who, id)
        })
        .collect();
    let packets: Vec<Vec<u8>> = senders
        .iter()
        .map(|(who, _)| h.seal(who, bob.public(), b"x"))
        .collect();

    // Four senders each spend their whole burst: forty packets, all allowed.
    for (index, (_, id)) in senders.iter().enumerate().take(4) {
        for _ in 0..10 {
            h.send(*id, &packets[index]);
        }
    }

    for (_, id) in senders.iter().take(4) {
        only_statuses(&mut h, *id, StatusCode::Forwarded, 10);
    }
    assert_eq!(h.received(b).len(), 40);

    // A fifth sender is within its own limits; Bob's are what refuse it.
    let fifth = senders[4].1;
    h.send(fifth, &packets[4]);
    only_statuses(&mut h, fifth, StatusCode::Congested, 1);
    assert!(h.router.is_live(b), "a busy destination is a healthy one");
    assert_eq!(h.close_code(b), None);
    assert!(h.received(b).is_empty());

    // A second later twenty more are welcome, from a sender with a full
    // burst of its own. The byte budget still holds most of its burst, so
    // the packet rate is the one that decides here.
    let sixth = senders[5].1;
    h.advance(1_000);
    for _ in 0..10 {
        h.send(sixth, &packets[5]);
    }
    only_statuses(&mut h, sixth, StatusCode::Forwarded, 10);
    assert_eq!(h.received(b).len(), 10);
    // Every packet carried a one-byte message: the smallest kard packet
    // there is, 7796 bytes, 7797 on the wire.
    assert_eq!(
        packets[0].len(),
        PACKET_HEADER_LEN + PAYLOAD_OVERHEAD_LEN + 1 + 16
    );
    assert_eq!(packets[0].len() + 1, 7797);
}

#[test]
fn a_connection_that_keeps_exceeding_its_limits_is_closed() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    let a = h.connect(&alice);
    let b = h.connect(&bob);
    let packet = h.seal(&alice, bob.public(), b"x");

    for _ in 0..10 {
        h.send(a, &packet);
    }
    only_statuses(&mut h, a, StatusCode::Forwarded, 10);
    assert_eq!(h.received(b).len(), 10);
    // Thirty-one refusals are tolerated; the thirty-second closes.
    for _ in 0..31 {
        h.send(a, &packet);
    }
    only_statuses(&mut h, a, StatusCode::Congested, 31);
    assert!(h.router.is_live(a));
    h.send(a, &packet);
    assert_eq!(h.close_code(a), Some(close_code::ABUSING));
    assert_eq!(h.router.route_of(&alice.id()), None);
    assert_eq!(h.router.online(), 1);
    assert!(h.received(b).is_empty());
    // Nothing further is accepted from it, and nothing was sent to it.
    h.send(a, &packet);
    assert!(h.received(a).is_empty());
}

#[test]
fn an_honest_client_that_asks_too_fast_now_and_then_is_left_alone() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    let a = h.connect(&alice);
    h.connect(&bob);
    let packet = h.seal(&alice, bob.public(), b"x");
    for _ in 0..50 {
        for _ in 0..12 {
            h.send(a, &packet);
        }
        h.received(a);
        // Every accepted send forgets the earlier refusals.
        h.advance(400);
        assert!(h.router.is_live(a));
    }
    assert_eq!(h.close_code(a), None);
}

#[test]
fn at_most_sixteen_connections_may_be_unauthenticated() {
    let mut h = Harness::new(Limits::DEFAULT);
    let alice = identity(1);
    let mut waiting = Vec::new();
    for _ in 0..16 {
        waiting.push(h.open());
    }
    assert_eq!(h.router.unauthenticated(), 16);

    // The seventeenth is closed as soon as it is registered.
    let (id, socket) = h.try_open();
    assert!(id.is_none());
    assert_eq!(h.close_code_of_socket(socket), Some(close_code::FULL));
    assert_eq!(h.router.online(), 16);

    // One of them authenticates, and there is room again.
    h.authenticate(waiting[0], &alice);
    assert_eq!(h.router.unauthenticated(), 15);
    let next = h.try_open().0;
    assert!(next.is_some(), "room after one authenticated");
    // Or one goes away.
    h.router.on_closed(waiting[1]);
    assert!(h.try_open().0.is_some());
    // Still never more than sixteen waiting.
    assert!(h.try_open().0.is_none());
    assert_eq!(h.router.unauthenticated(), 16);
}

#[test]
fn at_most_one_hundred_connections_in_all() {
    // A small relay, so that the test is quick: the mechanism is the same.
    let limits = Limits {
        max_connections: 3,
        max_unauthenticated: 8,
        ..Limits::DEFAULT
    };
    let mut h = Harness::new(limits);
    let mut connected = Vec::new();
    for seed in 1..=3 {
        connected.push(h.connect(&identity(seed)));
    }
    assert_eq!(h.router.online(), 3);
    assert!(
        h.router.is_full(),
        "the Worker answers 503 before accepting a socket"
    );

    // A socket that gets accepted anyway is closed at once.
    let (id, socket) = h.try_open();
    assert!(id.is_none());
    assert_eq!(h.close_code_of_socket(socket), Some(close_code::FULL));
    assert_eq!(h.router.online(), 3);
    // The full count is authenticated and unauthenticated connections together.
    assert_eq!(h.router.authenticated(), 3);

    h.router.on_closed(connected[1]);
    assert!(!h.router.is_full());
    assert!(h.try_open().0.is_some());
    assert!(h.router.is_full());
}

#[test]
fn authentication_has_a_budget_of_its_own() {
    let limits = Limits {
        auth_rate: Rate::new(2, 3),
        ..Limits::DEFAULT
    };
    let mut h = Harness::new(limits);
    let mut proven = Vec::new();
    for seed in 1..=3 {
        proven.push(h.connect(&identity(seed)));
    }
    // The fourth proof in a burst is not even looked at.
    let fourth = h.open();
    let alice = identity(1);
    h.authenticate(fourth, &alice);
    assert_eq!(h.close_code(fourth), Some(close_code::UNAVAILABLE));
    assert_eq!(h.router.route_of(&alice.id()), Some(proven[0]));

    // A second later two more fit.
    h.advance(1_000);
    for seed in 4..=5 {
        h.connect(&identity(seed));
    }
    let sixth = h.open();
    h.authenticate(sixth, &alice);
    assert_eq!(h.close_code(sixth), Some(close_code::UNAVAILABLE));
    assert_eq!(h.router.authenticated(), 5);
}

// ------------------------------------------------------------------- abuse

#[test]
fn frames_that_are_not_part_of_the_protocol_close_the_connection() {
    let oversized = vec![0x12; MAX_FRAME_LEN + 1];
    let mut hello = vec![0x01];
    let mut auth = vec![0x03];
    let bob = identity(2);
    hello.extend_from_slice(bob.public().as_bytes());
    auth.extend_from_slice(&[0u8; DUAL_SIGNATURE_LEN]);
    let mut not_a_packet = vec![0x10, 0, 0, 0, 0, 0, 0, 0, 1];
    not_a_packet.extend_from_slice(&[0u8; 100]);
    let mut send_bad_version = vec![0x10, 0, 0, 0, 0, 0, 0, 0, 2];
    send_bad_version.extend_from_slice(&vec![0u8; PACKET_HEADER_LEN + 16]);

    let bad = [
        (vec![0x00], "an unknown type"),
        (vec![0x05, 0x01], "an unknown type with a body"),
        (Vec::new(), "an empty message"),
        (hello, "HELLO on an authenticated connection"),
        (auth, "AUTH on an authenticated connection"),
        (vec![0x02; 33], "CHALLENGE, which only the relay sends"),
        (vec![0x04], "AUTH_OK, which only the relay sends"),
        (
            vec![0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "STATUS, which only the relay sends",
        ),
        (vec![0x12, 0x00], "DATA, which only the relay sends"),
        (not_a_packet, "SEND of something that is not a packet"),
        (send_bad_version, "SEND of a packet with another version"),
        (oversized, "a frame past the 16 KiB limit"),
    ];
    for (bytes, what) in bad {
        let mut h = Harness::new(Limits::DEFAULT);
        let (alice, bob) = (identity(1), identity(2));
        let a = h.connect(&alice);
        h.connect(&bob);
        h.router.on_frame(a, &bytes, h.now, &mut h.link);
        assert_eq!(h.close_code(a), Some(close_code::MALFORMED), "{what}");
        assert_eq!(h.router.online(), 1, "{what}");
    }
    // A stranger's connection, not an authenticated one, gets the same answer.
    let mut h = Harness::new(Limits::DEFAULT);
    let stranger = h.open();
    h.router.on_text(stranger, &mut h.link);
    assert_eq!(h.close_code(stranger), Some(close_code::MALFORMED));
}

#[test]
fn out_of_order_frames_close_the_connection() {
    // AUTH or SEND before HELLO, and so on.
    let mut h = Harness::new(Limits::DEFAULT);
    let alice = identity(1);
    let id = h.open();
    h.frame(
        id,
        Frame::Auth(BindProof::from_bytes(&[1u8; DUAL_SIGNATURE_LEN]).unwrap()),
    );
    assert_eq!(h.close_code(id), Some(close_code::MALFORMED));

    let id = h.open();
    let packet = vec![0u8; PACKET_HEADER_LEN + 16];
    h.frame(
        id,
        Frame::Send {
            request_id: 0,
            packet: &packet,
        },
    );
    assert_eq!(h.close_code(id), Some(close_code::MALFORMED));

    let id = h.open();
    h.frame(id, Frame::Hello(alice.public().clone()));
    // A second HELLO in place of AUTH.
    h.frame(id, Frame::Hello(alice.public().clone()));
    assert_eq!(h.close_code(id), Some(close_code::MALFORMED));
    assert_eq!(h.router.online(), 0);
}

#[test]
fn a_text_message_closes_the_connection() {
    let mut h = Harness::new(Limits::DEFAULT);
    let alice = identity(1);
    let a = h.connect(&alice);
    h.router.on_text(a, &mut h.link);
    assert_eq!(h.close_code(a), Some(close_code::MALFORMED));
    assert_eq!(h.router.route_of(&alice.id()), None);
}

#[test]
fn a_backed_up_destination_makes_the_sender_congested() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    let a = h.connect(&alice);
    let b = h.connect(&bob);
    let packet = h.seal(&alice, bob.public(), b"x");
    let bob_socket = h.socket(b).0;

    // The platform says Bob's connection is backed up.
    h.link.congested.insert(bob_socket);
    h.send(a, &packet);
    only_statuses(&mut h, a, StatusCode::Congested, 1);
    assert!(
        h.router.is_live(b),
        "a backed up connection is not dropped at once"
    );

    // It recovers: the next send goes through.
    h.link.congested.remove(&bob_socket);
    h.send(a, &packet);
    only_statuses(&mut h, a, StatusCode::Forwarded, 1);
    assert_eq!(h.received(b).len(), 1);

    // Backed up for good this time. Just under the limit it is still kept.
    h.link.congested.insert(bob_socket);
    h.send(a, &packet);
    only_statuses(&mut h, a, StatusCode::Congested, 1);
    h.advance(4_999);
    h.send(a, &packet);
    only_statuses(&mut h, a, StatusCode::Congested, 1);
    assert!(h.router.is_live(b));
    // Five seconds of it, and the relay lets it go.
    h.advance(1);
    h.send(a, &packet);
    only_statuses(&mut h, a, StatusCode::Unreachable, 1);
    assert_eq!(h.close_code(b), Some(close_code::UNUSABLE));
    assert_eq!(h.router.route_of(&bob.id()), None);
    assert_eq!(h.router.online(), 1);
}

#[test]
fn a_dead_destination_is_forgotten_at_once() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    let a = h.connect(&alice);
    let b = h.connect(&bob);
    let packet = h.seal(&alice, bob.public(), b"x");

    h.link.dead.insert(h.socket(b).0);
    h.send(a, &packet);
    only_statuses(&mut h, a, StatusCode::Unreachable, 1);
    assert_eq!(h.close_code(b), Some(close_code::UNUSABLE));
    assert_eq!(h.router.route_of(&bob.id()), None);
    assert_eq!(h.router.online(), 1);

    // The platform's own close event for it arrives later and finds nothing.
    h.router.on_closed(b);
    assert_eq!(h.router.online(), 1);

    // Bob reconnects, and a packet reaches the new connection.
    h.link.dead.remove(&h.socket(b).0);
    let again = h.connect(&bob);
    let packet = h.seal(&alice, bob.public(), b"again");
    h.send(a, &packet);
    assert_eq!(h.received(again), [Seen::Data(packet)]);
    assert_eq!(h.router.route_of(&bob.id()), Some(again));
}

#[test]
fn a_connection_that_cannot_take_a_status_is_dropped() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    let a = h.connect(&alice);
    let b = h.connect(&bob);
    let packet = h.seal(&alice, bob.public(), b"x");

    // The socket dies between authenticating and the first status.
    h.link.dead.insert(h.socket(a).0);
    h.send(a, &packet);
    assert_eq!(h.close_code(a), Some(close_code::UNUSABLE));
    assert_eq!(h.router.route_of(&alice.id()), None);
    assert_eq!(h.router.online(), 1);
    assert!(h.router.is_live(b));
}

#[test]
fn a_connection_whose_challenge_cannot_be_delivered_is_dropped() {
    let mut h = Harness::new(Limits::DEFAULT);
    let alice = identity(1);
    let id = h.open();
    h.link.dead.insert(h.socket(id).0);
    h.frame(id, Frame::Hello(alice.public().clone()));
    assert_eq!(h.close_code(id), Some(close_code::UNUSABLE));
    assert_eq!(h.router.online(), 0);
}

// ------------------------------------------------------------------ memory

#[test]
fn nothing_grows_with_the_number_of_connections_over_time() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    for round in 0..300 {
        let a = h.connect(&alice);
        let b = h.connect(&bob);
        let packet = h.seal(&alice, bob.public(), b"x");
        h.send(a, &packet);
        h.received(a);
        h.received(b);
        // Two proofs a second is well inside the relay's authentication budget.
        h.advance(1_000);
        if round % 2 == 0 {
            h.router.on_closed(a);
            h.router.on_closed(b);
        } else {
            // Now and then a connection misbehaves instead of leaving.
            h.router.on_text(b, &mut h.link);
            h.router.on_closed(a);
        }
        assert_eq!(h.router.online(), 0);
        assert_eq!(h.router.routes(), 0);
    }
    // Two slots were ever needed; nothing is kept for the 600 connections
    // that came and went.
    assert_eq!(h.router.slots.len(), 2);
    assert_eq!(h.router.free.len(), 2);
    assert!(
        h.link.sent.is_empty(),
        "nothing is buffered for a closed connection"
    );
}

#[test]
fn a_packet_is_never_queued_or_rewritten() {
    let mut h = Harness::new(Limits::DEFAULT);
    let (alice, bob) = (identity(1), identity(2));
    let a = h.connect(&alice);
    let b = h.connect(&bob);
    let mut plaintext = vec![0u8; 4096];
    XorShift(77).try_fill_bytes(&mut plaintext).unwrap();
    let packet = h.seal(&alice, bob.public(), &plaintext);
    h.send(a, &packet);
    let delivered = h.received(b);
    let [Seen::Data(delivered)] = delivered.as_slice() else {
        panic!("one DATA frame");
    };
    assert_eq!(delivered, &packet);
    assert_eq!(
        open(&bob, delivered).unwrap().content(),
        plaintext.as_slice()
    );
}

#[test]
fn buckets_refill_exactly_and_survive_a_clock_that_jumps() {
    let mut bucket = TokenBucket::new(5, 10, Millis(0));
    assert!(bucket.take(10, Millis(0)));
    assert!(!bucket.take(1, Millis(0)));
    assert!(!bucket.has(1, Millis(199)));
    assert!(bucket.has(1, Millis(200)));
    assert!(bucket.take(1, Millis(200)));
    assert!(!bucket.has(1, Millis(399)));
    assert!(bucket.take(1, Millis(400)));

    // The clock jumps backwards: nothing is added, nothing breaks.
    assert!(!bucket.take(5, Millis(100)));
    assert!(bucket.has(1, Millis(100 + 200)));
    // Long idle: it fills to the burst and no further.
    assert!(bucket.take(10, Millis(1_000_000)));
    assert!(!bucket.take(1, Millis(1_000_000)));
    // A bucket for one unit per second still refills, a milli-unit per milli.
    let mut slow = TokenBucket::new(1, 1, Millis(0));
    assert!(slow.take(1, Millis(0)));
    assert!(!slow.has(1, Millis(999)));
    assert!(slow.take(1, Millis(1_000)));
    // Units larger than the burst can never be taken.
    let mut small = TokenBucket::new(1_000_000, 3, Millis(0));
    assert!(!small.take(4, Millis(5_000_000)));
    assert!(small.has(3, Millis(5_000_000)));
}

// -------------------------------------------------------------- performance

/// A link that only counts. It is for the measurement below: what is timed
/// there has to be the router, not the test platform.
#[derive(Default)]
struct CountingLink {
    /// Frames put on sockets.
    sent: usize,
    /// Connections the router closed.
    closed: usize,
    /// Nonces handed out so far.
    nonces: u64,
}

impl Link for CountingLink {
    type Socket = TestSocket;

    fn send(&mut self, _socket: &TestSocket, _frame: &[u8]) -> Delivery {
        self.sent += 1;
        Delivery::Sent
    }

    fn close(&mut self, _socket: &TestSocket, _code: u16) {
        self.closed += 1;
    }

    fn nonce(&mut self) -> Option<[u8; CHALLENGE_NONCE_LEN]> {
        let nonce = self.next_nonce();
        self.nonces += 1;
        Some(nonce)
    }
}

impl CountingLink {
    /// The nonce the next HELLO is answered with. A proof for it can be made
    /// before the clock starts.
    fn next_nonce(&self) -> [u8; CHALLENGE_NONCE_LEN] {
        let mut nonce = [0u8; CHALLENGE_NONCE_LEN];
        XorShift(0x6e6f_6e63 ^ (self.nonces + 1))
            .try_fill_bytes(&mut nonce)
            .unwrap();
        nonce
    }
}

/// Opens a connection and authenticates on it, as a client would. Returns
/// the proof that was accepted, for tests that want to bend it.
fn authenticate_on(
    router: &mut Router<TestSocket>,
    link: &mut CountingLink,
    socket: TestSocket,
    who: &SecretIdentity,
    endpoint: &RelayEndpoint,
    now: Millis,
    rng: &mut XorShift,
) -> ConnectionId {
    let proof = prove_binding(
        who,
        &BindChallenge::new(endpoint.clone(), link.next_nonce()),
        rng,
    )
    .unwrap();
    let mut hello = Vec::new();
    Frame::Hello(who.public().clone()).encode(&mut hello);
    let mut auth = Vec::new();
    Frame::Auth(proof).encode(&mut auth);
    let id = router
        .open(socket, now, link)
        .expect("room for a connection");
    router.on_frame(id, &hello, now, link);
    router.on_frame(id, &auth, now, link);
    assert!(router.is_live(id), "authenticated");
    id
}

/// A SEND frame carrying `packet`.
fn send_frame(packet: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    Frame::Send {
        request_id: 1,
        packet,
    }
    .encode(&mut bytes);
    bytes
}

/// Nanoseconds per operation: median, 95th percentile, maximum.
fn summary(samples: &[u64]) -> String {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let at =
        |fraction: f64| sorted[((sorted.len() - 1) as f64 * fraction) as usize] as f64 / 1000.0;
    format!(
        "median {:7.2} µs   p95 {:7.2} µs   max {:7.2} µs   ({} samples)",
        at(0.5),
        at(0.95),
        at(1.0),
        samples.len()
    )
}

/// Not a test: a measurement for `docs/verification-log.md`. It is ignored
/// by default. It asserts only that the relay did the work it was asked to,
/// which is what makes the numbers mean anything.
///
/// ```text
/// cargo test --release -p kard-relay --lib -- --ignored --nocapture performance
/// ```
#[test]
#[ignore = "a measurement for the verification log, not a test"]
fn performance_record() {
    use std::time::Instant;

    /// Handshakes are measured one at a time.
    const HANDSHAKES: u64 = 300;
    /// One forward is quicker than the clock can see, so they are measured
    /// in batches of this many.
    const FORWARDS: u64 = 200;
    const BATCHES: u64 = 20;

    let endpoint = RelayEndpoint::parse("wss://relay.example/v1/ws").unwrap();
    let mut now = Millis(1_000_000);
    let mut link = CountingLink::default();
    let mut router = Router::new(endpoint.clone(), Limits::DEFAULT, now);
    let mut rng = XorShift(0x7065_7266);

    // The handshake, as the relay does it: accept the connection, read a
    // 3201-byte HELLO, issue a nonce, read a 3373-byte AUTH, verify both
    // signatures. Everything the client does is done before the clock starts.
    let mut accepted: Vec<u64> = Vec::new();
    let mut replayed: Vec<u64> = Vec::new();
    let mut early: Vec<u64> = Vec::new();
    let mut whole: Vec<u64> = Vec::new();
    for number in 1..=HANDSHAKES {
        let who = identity(number);
        let mut hello = Vec::new();
        Frame::Hello(who.public().clone()).encode(&mut hello);

        // Within the relay's authentication budget of twenty a second.
        now = now.plus(50);
        let proof = prove_binding(
            &who,
            &BindChallenge::new(endpoint.clone(), link.next_nonce()),
            &mut rng,
        )
        .unwrap();
        let mut auth = Vec::new();
        Frame::Auth(proof).encode(&mut auth);
        let socket = TestSocket(number);
        let started = Instant::now();
        let id = router
            .open(socket, now, &mut link)
            .expect("room for a connection");
        router.on_frame(id, &hello, now, &mut link);
        router.on_frame(id, &auth, now, &mut link);
        accepted.push(started.elapsed().as_nanos() as u64);
        assert!(router.is_live(id), "authenticated");
        router.on_closed(id);

        // Three ways to be refused, each on a new connection with its own
        // nonce. The client's work is done before the clock starts.
        now = now.plus(50);
        let mut auth = Vec::new();
        // The proof from the connection above, for a nonce that is not this
        // one: a replay.
        Frame::Auth(proof).encode(&mut auth);
        let socket = TestSocket(number);
        let started = Instant::now();
        let id = router
            .open(socket, now, &mut link)
            .expect("room for a connection");
        router.on_frame(id, &hello, now, &mut link);
        router.on_frame(id, &auth, now, &mut link);
        replayed.push(started.elapsed().as_nanos() as u64);
        assert!(!router.is_live(id), "refused");

        // Right Ed25519 half, wrong ML-DSA half. A byte of the hint is seen
        // to be wrong before any polynomial is touched; a byte of `z` is not
        // found wrong until the whole verification has run.
        for (offset, samples) in [
            (DUAL_SIGNATURE_LEN - 1, &mut early),
            (64 + 1500, &mut whole),
        ] {
            now = now.plus(50);
            let proof = prove_binding(
                &who,
                &BindChallenge::new(endpoint.clone(), link.next_nonce()),
                &mut rng,
            )
            .unwrap();
            let mut bent = proof.to_bytes();
            bent[offset] ^= 1;
            let mut auth = Vec::new();
            Frame::Auth(BindProof::from_bytes(&bent).unwrap()).encode(&mut auth);
            let socket = TestSocket(number);
            let started = Instant::now();
            let id = router
                .open(socket, now, &mut link)
                .expect("room for a connection");
            router.on_frame(id, &hello, now, &mut link);
            router.on_frame(id, &auth, now, &mut link);
            samples.push(started.elapsed().as_nanos() as u64);
            assert!(!router.is_live(id), "refused");
        }
    }
    // A challenge each time, and an AUTH_OK for each honest client.
    assert_eq!(link.sent, 5 * HANDSHAKES as usize);
    assert_eq!(
        link.closed,
        3 * HANDSHAKES as usize,
        "one close per refusal"
    );

    // Forwarding. The clock moves five packets a second, which is the
    // relay's own limit for a sender.
    let (alice, bob) = (identity(7_001), identity(7_002));
    let a = authenticate_on(
        &mut router,
        &mut link,
        TestSocket(7_001),
        &alice,
        &endpoint,
        now,
        &mut rng,
    );
    authenticate_on(
        &mut router,
        &mut link,
        TestSocket(7_002),
        &bob,
        &endpoint,
        now,
        &mut rng,
    );
    let nobody = identity(7_003);
    let mut full = vec![0u8; 4096];
    rng.try_fill_bytes(&mut full).unwrap();
    let cases: [(&str, bool, Vec<u8>); 3] = [
        (
            "forward, 1-byte message",
            true,
            send_frame(&seal(&alice, bob.public(), b"x", &mut rng).unwrap()),
        ),
        (
            "forward, 4096-byte message",
            true,
            send_frame(&seal(&alice, bob.public(), &full, &mut rng).unwrap()),
        ),
        (
            "destination offline",
            false,
            send_frame(&seal(&alice, nobody.public(), b"x", &mut rng).unwrap()),
        ),
    ];
    let mut lines: Vec<String> = Vec::new();
    for (name, delivered, frame) in &cases {
        // A status for the sender, and the packet for its destination.
        let answers = if *delivered { 2 } else { 1 };
        let packet_len = frame.len() - 9;
        let mut samples: Vec<u64> = Vec::new();
        let before = link.sent;
        for _ in 0..BATCHES {
            let started = Instant::now();
            for _ in 0..FORWARDS {
                now = now.plus(200);
                router.on_frame(a, frame, now, &mut link);
            }
            samples.push(started.elapsed().as_nanos() as u64 / FORWARDS);
        }
        assert_eq!(
            link.sent - before,
            answers * FORWARDS as usize * BATCHES as usize,
            "every send is answered, and a reachable one is delivered"
        );
        lines.push(format!(
            "{name} ({packet_len}-byte packet): {}",
            summary(&samples)
        ));
    }

    println!();
    println!("relay, release, native, one thread");
    println!("handshake, accepted:      {}", summary(&accepted));
    println!("refused: replayed proof        {}", summary(&replayed));
    println!("refused: forged ML-DSA, hint     {}", summary(&early));
    println!("refused: forged ML-DSA, z        {}", summary(&whole));
    for line in lines {
        println!("{line}");
    }
}
