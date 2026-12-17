//! The router, driven from real WebSocket clients over loopback.
//!
//! The unit tests hand the router bytes. Here the bytes travel through
//! `kard-transport`'s real client, a TCP socket, a real WebSocket server and
//! back: the handshake, the proofs, the statuses and the packets are the ones
//! that would go over a network. What this does not exercise is the Cloudflare
//! platform itself; only `wrangler dev` can.
//!
//! The "platform" is a loopback one: every connection has a small bounded
//! queue that a writer task drains onto its socket, and a channel for its
//! close.

#![allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used
)]

use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use kard_core::{
    BindChallenge, BindProof, CHALLENGE_NONCE_LEN, IdentityId, PublicIdentity, RelayEndpoint,
    SecretIdentity, generate_identity, identity_id, open, prove_binding, seal,
};
use kard_relay::{Delivery, Limits, Link, Millis, Router};
use kard_transport::frame::{Frame, MAX_FRAME_LEN, SUBPROTOCOL, StatusCode, close_code};
use kard_transport::{
    ConnectOptions, Error as ClientError, SendStatus, Transport, WebSocketTransport,
};
use rand_core::{TryCryptoRng, TryRng};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::connect_async_with_config;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::Error as TungsteniteError;
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse, Request as Upgrade, Response as UpgradeResponse,
};
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::protocol::frame::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

/// Long enough for a loaded machine, short enough not to hide a hang.
const WAIT: Duration = Duration::from_secs(10);
/// Frames a connection's writer may have waiting. It stands in for the
/// platform's own buffer.
const QUEUE: usize = 8;

/// xorshift64*, for identities, proofs and nonces in this test. Not a random
/// source in any real sense.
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

/// The id of an identity, as a client passes it to `send`.
fn address(public: &PublicIdentity) -> IdentityId {
    identity_id(public)
}

fn now() -> Millis {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    Millis(u64::try_from(millis).unwrap_or(u64::MAX))
}

// ------------------------------------------------------------ the loopback relay

/// One connection as the router holds it.
struct Handle {
    /// Bounded: when it is full the link reports the connection backed up.
    frames: mpsc::Sender<Vec<u8>>,
    /// Set once, when the relay closes the connection.
    close: watch::Sender<Option<u16>>,
}

/// The loopback platform: queues and a deterministic nonce source.
struct Loopback {
    nonce_seed: u64,
}

impl Link for Loopback {
    type Socket = Handle;

    fn send(&mut self, socket: &Handle, frame: &[u8]) -> Delivery {
        match socket.frames.try_send(frame.to_vec()) {
            Ok(()) => Delivery::Sent,
            Err(mpsc::error::TrySendError::Full(_)) => Delivery::Congested,
            Err(mpsc::error::TrySendError::Closed(_)) => Delivery::Failed,
        }
    }

    fn close(&mut self, socket: &Handle, code: u16) {
        let _ = socket.close.send(Some(code));
    }

    fn nonce(&mut self) -> Option<[u8; CHALLENGE_NONCE_LEN]> {
        self.nonce_seed = self.nonce_seed.wrapping_add(1);
        let mut nonce = [0u8; CHALLENGE_NONCE_LEN];
        XorShift(0x6e6f_6e63 ^ self.nonce_seed)
            .try_fill_bytes(&mut nonce)
            .unwrap();
        Some(nonce)
    }
}

/// The whole relay, behind one lock. Nothing holds it across an `await`.
struct Relay {
    router: Router<Handle>,
    link: Loopback,
}

impl Relay {
    /// Lends the router and its link as two separate things, so that a call
    /// may take both.
    fn with<T>(&mut self, action: impl FnOnce(&mut Router<Handle>, &mut Loopback) -> T) -> T {
        action(&mut self.router, &mut self.link)
    }
}

/// A relay listening on loopback, ready for clients.
struct Loop {
    endpoint: RelayEndpoint,
    relay: Arc<Mutex<Relay>>,
}

impl Loop {
    async fn start(limits: Limits) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = RelayEndpoint::parse(&format!("ws://127.0.0.1:{port}/v1/ws")).unwrap();
        let relay = Arc::new(Mutex::new(Relay {
            router: Router::new(endpoint.clone(), limits, now()),
            link: Loopback { nonce_seed: 0 },
        }));
        tokio::spawn(serve(listener, Arc::clone(&relay), limits));
        Self { endpoint, relay }
    }

    /// How many connections the relay is holding.
    fn online(&self) -> usize {
        self.relay.lock().unwrap().router.online()
    }

    fn authenticated(&self) -> usize {
        self.relay.lock().unwrap().router.authenticated()
    }

    /// Waits until the relay holds exactly `count` connections.
    async fn settled(&self, count: usize) {
        let deadline = tokio::time::Instant::now() + WAIT;
        while self.online() != count {
            assert!(
                tokio::time::Instant::now() < deadline,
                "relay holds {} connections, expected {count}",
                self.online()
            );
            sleep(Duration::from_millis(10)).await;
        }
    }
}

async fn serve(listener: TcpListener, relay: Arc<Mutex<Relay>>, limits: Limits) {
    while let Ok((stream, _)) = listener.accept().await {
        tokio::spawn(connection(stream, Arc::clone(&relay), limits));
    }
}

async fn connection(stream: TcpStream, relay: Arc<Mutex<Relay>>, limits: Limits) {
    // The platform's own frame limit: nothing oversized reaches the router.
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME_LEN))
        .max_frame_size(Some(MAX_FRAME_LEN));
    // The platform selects kard's subprotocol when the client offered it.
    let on_upgrade = |request: &Upgrade,
                      mut response: UpgradeResponse|
     -> Result<UpgradeResponse, ErrorResponse> {
        let offered = request
            .headers()
            .get("Sec-WebSocket-Protocol")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(',')
                    .any(|offered| offered.trim() == SUBPROTOCOL)
            });
        if offered {
            response.headers_mut().insert(
                "Sec-WebSocket-Protocol",
                HeaderValue::from_static(SUBPROTOCOL),
            );
        }
        Ok(response)
    };
    let Ok(ws) = accept_hdr_async_with_config(stream, on_upgrade, Some(config)).await else {
        return;
    };
    let (mut sink, mut stream) = ws.split();
    let (frames, mut outgoing) = mpsc::channel::<Vec<u8>>(QUEUE);
    let (close, mut closed) = watch::channel(None);

    // Puts the relay's frames on the socket, and its close frame last.
    let writer = tokio::spawn(async move {
        // Set once no sender is left, when the queue is all there is.
        let mut gone = false;
        loop {
            // A close wins over the queue ending, even when both are ready at
            // once: the router lets go of its handle before it asks for the
            // close, and the frames still queued are put on the socket before
            // the connection is over.
            tokio::select! {
                biased;
                changed = closed.changed(), if !gone => {
                    let code = changed.ok().and_then(|()| *closed.borrow());
                    if let Some(code) = code {
                        let frame = CloseFrame {
                            code: CloseCode::Library(code),
                            reason: platform_reason(code).into(),
                        };
                        let _ = sink.send(Message::Close(Some(frame))).await;
                        break;
                    }
                    gone = true;
                }
                out = outgoing.recv() => match out {
                    Some(bytes) => {
                        if sink.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
            }
        }
    });

    // A second sender, held for the life of the connection, so that the
    // queue closes only once the connection is over.
    let hold = frames.clone();
    let id = {
        let mut relay = relay.lock().unwrap();
        relay.with(|router, link| {
            router.open(
                Handle {
                    frames,
                    close: close.clone(),
                },
                now(),
                link,
            )
        })
    };
    if let Some(id) = id {
        // What the platform does when the authentication timeout comes up.
        tokio::spawn({
            let relay = Arc::clone(&relay);
            async move {
                sleep(Duration::from_millis(limits.auth_timeout_millis + 50)).await;
                relay
                    .lock()
                    .unwrap()
                    .with(|router, link| router.expire(now(), link));
            }
        });

        while let Some(message) = stream.next().await {
            let message = match message {
                Ok(message) => message,
                // What the platform does with a frame past its own limit.
                Err(TungsteniteError::Capacity(_)) => {
                    let _ = close.send(Some(1009));
                    break;
                }
                Err(_) => break,
            };
            let mut relay = relay.lock().unwrap();
            match message {
                Message::Binary(bytes) => {
                    relay.with(|router, link| router.on_frame(id, &bytes, now(), link))
                }
                Message::Text(_) => relay.with(|router, link| router.on_text(id, link)),
                Message::Close(_) => break,
                Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
            }
        }
        // The connection is gone, however it ended.
        relay.lock().unwrap().router.on_closed(id);
    }
    // Nothing more is coming, whether the relay refused the connection or
    // the client went first. These going away is what ends the writer, after
    // the close the relay asked for.
    drop(hold);
    drop(close);
    let _ = writer.await;
}

/// Why the loopback platform closes a connection. `1009` is WebSocket's own
/// "message too big"; the rest are the relay's.
fn platform_reason(code: u16) -> &'static str {
    if code == 1009 {
        "message too big"
    } else {
        close_code::reason(code)
    }
}

// ---------------------------------------------------------------- the clients

/// A real `kard-transport` client with an identity.
struct Client {
    transport: WebSocketTransport,
    identity: SecretIdentity,
    rng: XorShift,
}

impl Client {
    async fn connect(relay: &Loop, seed: u64) -> Self {
        let who = identity(seed);
        let mut rng = XorShift(seed.wrapping_mul(0x9E37_79B9));
        let transport = WebSocketTransport::connect(
            &relay.endpoint,
            who.public(),
            // What the CLI will do: prove the challenge with the identity.
            |challenge: &BindChallenge| prove_binding(&who, challenge, &mut rng),
            ConnectOptions::default(),
        )
        .await
        .unwrap();
        Self {
            transport,
            identity: who,
            rng: XorShift(seed ^ 0x5152_4f4f_4621),
        }
    }

    /// Seals `text` for `recipient`.
    fn sealed(&mut self, recipient: &PublicIdentity, text: &[u8]) -> Vec<u8> {
        seal(&self.identity, recipient, text, &mut self.rng).unwrap()
    }

    /// Seals `text` for `recipient` and sends it, as the CLI does.
    async fn say(&mut self, recipient: &PublicIdentity, text: &[u8]) -> SendStatus {
        let packet = self.sealed(recipient, text);
        self.post(recipient, &packet).await
    }

    /// Sends a packet that is already sealed.
    async fn post(&mut self, recipient: &PublicIdentity, packet: &[u8]) -> SendStatus {
        self.transport
            .send(address(recipient), packet)
            .await
            .unwrap()
    }

    /// Waits for one packet and opens it, as the CLI does.
    async fn hear(&mut self) -> Vec<u8> {
        let packet = timeout(WAIT, self.transport.recv())
            .await
            .expect("a packet arrives")
            .expect("the connection is open");
        open(&self.identity, &packet).unwrap().into_content()
    }
}

type RawSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// What the relay sent to a raw client, decoded.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Challenge([u8; CHALLENGE_NONCE_LEN]),
    AuthOk,
    Status(u64, StatusCode),
    Data(Vec<u8>),
    /// The relay closed the connection.
    Closed(u16, String),
    /// A frame the protocol does not have the relay send.
    Other(Vec<u8>),
}

/// A client that speaks the protocol by hand, so that it can break it.
struct Raw {
    sink: SplitSink<RawSocket, Message>,
    stream: SplitStream<RawSocket>,
}

impl Raw {
    async fn connect(relay: &Loop) -> Self {
        // No size limit on this side: the test decides what to send.
        let mut request = relay.endpoint.as_str().into_client_request().unwrap();
        request.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            HeaderValue::from_static(SUBPROTOCOL),
        );
        let (ws, response) =
            connect_async_with_config(request, Some(WebSocketConfig::default()), false)
                .await
                .unwrap();
        let selected = response
            .headers()
            .get("Sec-WebSocket-Protocol")
            .and_then(|value| value.to_str().ok());
        assert_eq!(selected, Some("kard-relay.v1"));
        let (sink, stream) = ws.split();
        Self { sink, stream }
    }

    async fn send(&mut self, frame: Frame<'_>) {
        let mut bytes = Vec::new();
        frame.encode(&mut bytes);
        self.sink.send(Message::Binary(bytes.into())).await.unwrap();
    }

    /// Says HELLO and returns the nonce the relay challenges with.
    async fn hello(&mut self, claimed: &SecretIdentity) -> [u8; CHALLENGE_NONCE_LEN] {
        self.send(Frame::Hello(claimed.public().clone())).await;
        match self.next().await {
            Seen::Challenge(nonce) => nonce,
            other => panic!("expected CHALLENGE, got {other:?}"),
        }
    }

    /// The full handshake with a valid proof.
    async fn authenticate(&mut self, who: &SecretIdentity, endpoint: &RelayEndpoint) {
        let nonce = self.hello(who).await;
        let proof = proof(who, endpoint, nonce);
        self.send(Frame::Auth(proof)).await;
        match self.next().await {
            Seen::AuthOk => {}
            other => panic!("expected AUTH_OK, got {other:?}"),
        }
    }

    /// The next thing the relay sends.
    async fn next(&mut self) -> Seen {
        loop {
            let message = timeout(WAIT, self.stream.next())
                .await
                .expect("the relay sent something");
            match message {
                Some(Ok(Message::Binary(bytes))) => {
                    return match Frame::decode(&bytes) {
                        Ok(Frame::Challenge(nonce)) => Seen::Challenge(nonce),
                        Ok(Frame::AuthOk) => Seen::AuthOk,
                        Ok(Frame::Status { request_id, status }) => {
                            Seen::Status(request_id, status)
                        }
                        Ok(Frame::Data(packet)) => Seen::Data(packet.to_vec()),
                        Ok(_) | Err(_) => Seen::Other(bytes.to_vec()),
                    };
                }
                Some(Ok(Message::Close(frame))) => {
                    let code = frame.as_ref().map_or(1005, |frame| u16::from(frame.code));
                    let reason = frame.map_or_else(String::new, |frame| frame.reason.to_string());
                    return Seen::Closed(code, reason);
                }
                Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => continue,
                other => panic!("expected a binary frame, got {other:?}"),
            }
        }
    }
}

/// A valid proof over `nonce`, for the relay at `endpoint`.
fn proof(
    who: &SecretIdentity,
    endpoint: &RelayEndpoint,
    nonce: [u8; CHALLENGE_NONCE_LEN],
) -> BindProof {
    let challenge = BindChallenge::new(endpoint.clone(), nonce);
    prove_binding(who, &challenge, &mut XorShift(0x7072_6f6f_6621)).unwrap()
}

fn a_packet(seed: u64, from: &SecretIdentity, to: &PublicIdentity) -> Vec<u8> {
    seal(from, to, b"a packet", &mut XorShift(seed)).unwrap()
}

// ------------------------------------------------------------------- the happy path

#[tokio::test(flavor = "multi_thread")]
async fn two_clients_talk_through_the_relay() {
    let relay = Loop::start(Limits::DEFAULT).await;
    let mut alice = Client::connect(&relay, 1).await;
    let mut bob = Client::connect(&relay, 2).await;
    let carol = Client::connect(&relay, 3).await;
    relay.settled(3).await;
    assert_eq!(relay.authenticated(), 3);

    // Each has the other's public identity from a trusted channel.
    let (alice_public, bob_public) = (
        alice.identity.public().clone(),
        bob.identity.public().clone(),
    );
    assert_eq!(
        alice.say(&bob_public, b"hello bob").await,
        SendStatus::Forwarded
    );
    assert_eq!(bob.hear().await, b"hello bob");
    assert_eq!(
        bob.say(&alice_public, b"hi alice").await,
        SendStatus::Forwarded
    );
    assert_eq!(alice.hear().await, b"hi alice");

    // A full-size message, full of bytes that are not text.
    let long: Vec<u8> = (0..4096u32).map(|i| (i * 7 % 256) as u8).collect();
    assert_eq!(alice.say(&bob_public, &long).await, SendStatus::Forwarded);
    assert_eq!(bob.hear().await, long);

    // Carol was online the whole time and was given nothing.
    let quiet = timeout(Duration::from_millis(300), carol.transport.recv()).await;
    assert!(quiet.is_err(), "carol received {quiet:?}");

    // A packet sealed for Bob does not open for anyone else, not even for
    // the sender.
    let packet = seal(&alice.identity, &bob_public, b"private", &mut XorShift(9)).unwrap();
    assert_eq!(
        open(&carol.identity, &packet).err(),
        Some(kard_core::Error::OpenFailed)
    );
    assert_eq!(
        open(&alice.identity, &packet).err(),
        Some(kard_core::Error::OpenFailed)
    );
    assert_eq!(
        open(&bob.identity, &packet).unwrap().content(),
        b"private".as_slice()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_offline_destination_is_unreachable_and_gets_nothing_later() {
    let relay = Loop::start(Limits::DEFAULT).await;
    let mut alice = Client::connect(&relay, 1).await;
    let bob = identity(2);
    assert_eq!(
        alice.say(bob.public(), b"are you there").await,
        SendStatus::Unreachable
    );

    // Bob comes online much later. Nothing was kept for him.
    let mut bob_client = Client::connect(&relay, 2).await;
    let quiet = timeout(Duration::from_millis(300), bob_client.transport.recv()).await;
    assert!(quiet.is_err(), "bob received {quiet:?}");

    // A message sent now gets through.
    assert_eq!(alice.say(bob.public(), b"now").await, SendStatus::Forwarded);
    assert_eq!(bob_client.hear().await, b"now");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_destination_that_has_gone_is_unreachable_once_the_relay_knows() {
    let relay = Loop::start(Limits::DEFAULT).await;
    let mut alice = Client::connect(&relay, 1).await;
    let bob = Client::connect(&relay, 2).await;
    let bob_public = bob.identity.public().clone();
    relay.settled(2).await;

    // Bob vanishes, without a polite close.
    drop(bob);
    // Until the relay has seen that, a send may be told anything: that is
    // the "result unknown" case. After it, the answer is Unreachable at once.
    let deadline = tokio::time::Instant::now() + WAIT;
    while relay.online() != 1 {
        assert!(tokio::time::Instant::now() < deadline);
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        alice.say(&bob_public, b"anyone").await,
        SendStatus::Unreachable
    );

    // The freed identity can connect again.
    let mut again = Client::connect(&relay, 2).await;
    assert_eq!(alice.say(&bob_public, b"back").await, SendStatus::Forwarded);
    assert_eq!(again.hear().await, b"back");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_connection_takes_over_an_identity_and_the_old_one_is_told() {
    let relay = Loop::start(Limits::DEFAULT).await;
    let mut bob = Client::connect(&relay, 2).await;
    let first = Client::connect(&relay, 1).await;
    let mut second = Client::connect(&relay, 1).await;

    // The first connection of that identity learns why it ended.
    let ended = timeout(WAIT, first.transport.recv()).await.unwrap();
    assert_eq!(
        ended,
        Err(ClientError::Closed {
            code: close_code::REPLACED,
            reason: "replaced by a newer connection".to_owned(),
        })
    );
    relay.settled(2).await;

    // A packet for the identity reaches the new connection only.
    assert_eq!(
        bob.say(second.identity.public(), b"new alice").await,
        SendStatus::Forwarded
    );
    assert_eq!(second.hear().await, b"new alice");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_sends_faster_than_the_limit_is_told_congested() {
    let mut limits = Limits::DEFAULT;
    limits.send_rate.per_second = 0;
    let relay = Loop::start(limits).await;
    let mut alice = Client::connect(&relay, 1).await;
    let bob = Client::connect(&relay, 2).await;
    let bob_public = bob.identity.public().clone();
    relay.settled(2).await;
    let packets: Vec<Vec<u8>> = (0..12u8).map(|i| alice.sealed(&bob_public, &[i])).collect();
    // Drain the burst while Alice sends. Start after sealing so that slow
    // crypto on a shared runner cannot exhaust the receive timeout.
    let reader = tokio::spawn(async move {
        for _ in 0..10 {
            timeout(WAIT, bob.transport.recv()).await.unwrap().unwrap();
        }
    });

    let mut statuses = Vec::new();
    for packet in &packets {
        statuses.push(alice.post(&bob_public, packet).await);
    }
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == SendStatus::Forwarded)
            .count(),
        10,
        "{statuses:?}"
    );
    assert!(
        statuses
            .iter()
            .skip(10)
            .all(|status| *status == SendStatus::Congested),
        "{statuses:?}"
    );
    reader.await.unwrap();
}

// ------------------------------------------------------------------ the refusals

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_sends_before_authenticating_is_closed() {
    let relay = Loop::start(Limits::DEFAULT).await;
    let (alice, bob) = (identity(1), identity(2));
    let bob_client = Client::connect(&relay, 2).await;

    let mut raw = Raw::connect(&relay).await;
    raw.send(Frame::Send {
        request_id: 0,
        packet: &a_packet(1, &alice, bob.public()),
    })
    .await;
    assert_eq!(
        raw.next().await,
        Seen::Closed(close_code::MALFORMED, "malformed frame".to_owned())
    );
    // Nothing reached Bob, and the stranger is gone.
    let quiet = timeout(Duration::from_millis(300), bob_client.transport.recv()).await;
    assert!(quiet.is_err(), "bob received {quiet:?}");
    relay.settled(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_from_another_identity_is_refused() {
    let relay = Loop::start(Limits::DEFAULT).await;
    let (alice, mallory) = (identity(1), identity(2));

    // HELLO claims Alice; the proof is Mallory's.
    let mut raw = Raw::connect(&relay).await;
    let nonce = raw.hello(&alice).await;
    raw.send(Frame::Auth(proof(&mallory, &relay.endpoint, nonce)))
        .await;
    assert_eq!(
        raw.next().await,
        Seen::Closed(close_code::BAD_AUTH, "authentication failed".to_owned())
    );
    relay.settled(0).await;

    // No route was made for Alice.
    let mut bob = Client::connect(&relay, 3).await;
    assert_eq!(
        bob.say(alice.public(), b"alice?").await,
        SendStatus::Unreachable
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_for_another_relay_is_refused() {
    // Alice's own key, a nonce that is right, and an endpoint that is not
    // this relay's: a proof meant for somewhere else.
    let relay = Loop::start(Limits::DEFAULT).await;
    let alice = identity(1);
    let elsewhere = RelayEndpoint::parse("wss://evil.example/v1/ws").unwrap();

    let mut raw = Raw::connect(&relay).await;
    let nonce = raw.hello(&alice).await;
    raw.send(Frame::Auth(proof(&alice, &elsewhere, nonce)))
        .await;
    assert_eq!(
        raw.next().await,
        Seen::Closed(close_code::BAD_AUTH, "authentication failed".to_owned())
    );
    relay.settled(0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_proof_is_refused_on_a_new_connection() {
    let relay = Loop::start(Limits::DEFAULT).await;
    let alice = identity(1);

    let mut first = Raw::connect(&relay).await;
    let nonce = first.hello(&alice).await;
    let captured = proof(&alice, &relay.endpoint, nonce);
    first.send(Frame::Auth(captured)).await;
    assert_eq!(first.next().await, Seen::AuthOk);

    // The same proof on a new connection. The relay asks a new question
    // there, so the old answer is wrong.
    let mut second = Raw::connect(&relay).await;
    let fresh = second.hello(&alice).await;
    assert_ne!(fresh, nonce);
    second.send(Frame::Auth(captured)).await;
    assert_eq!(
        second.next().await,
        Seen::Closed(close_code::BAD_AUTH, "authentication failed".to_owned())
    );

    // The first connection still owns the route, and AUTH cannot be repeated.
    first.send(Frame::Auth(captured)).await;
    assert_eq!(
        first.next().await,
        Seen::Closed(close_code::MALFORMED, "malformed frame".to_owned())
    );
    relay.settled(0).await;
    assert_eq!(relay.authenticated(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silent_client_is_closed_when_the_authentication_timeout_is_up() {
    let limits = Limits {
        auth_timeout_millis: 300,
        ..Limits::DEFAULT
    };
    let relay = Loop::start(limits).await;
    let mut raw = Raw::connect(&relay).await;
    let started = Instant::now();
    assert_eq!(
        raw.next().await,
        Seen::Closed(
            close_code::AUTH_TIMEOUT,
            "authentication timed out".to_owned()
        )
    );
    assert!(started.elapsed() >= Duration::from_millis(300));
    relay.settled(0).await;

    // HELLO without AUTH gets the same answer.
    let mut raw = Raw::connect(&relay).await;
    let _ = raw.hello(&identity(1)).await;
    assert_eq!(
        raw.next().await,
        Seen::Closed(
            close_code::AUTH_TIMEOUT,
            "authentication timed out".to_owned()
        )
    );
    relay.settled(0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_message_ends_an_authenticated_connection() {
    let relay = Loop::start(Limits::DEFAULT).await;
    let mut raw = Raw::connect(&relay).await;
    raw.authenticate(&identity(1), &relay.endpoint).await;
    relay.settled(1).await;

    raw.sink.send(Message::Text("hello".into())).await.unwrap();
    assert_eq!(
        raw.next().await,
        Seen::Closed(close_code::MALFORMED, "malformed frame".to_owned())
    );
    relay.settled(0).await;
    assert_eq!(relay.authenticated(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_oversized_frame_never_reaches_the_relay() {
    // The platform's frame limit comes first: the router would refuse the
    // frame too, but it is never handed one this size.
    let relay = Loop::start(Limits::DEFAULT).await;
    let mut raw = Raw::connect(&relay).await;
    raw.sink
        .send(Message::Binary(vec![0x12; MAX_FRAME_LEN + 1].into()))
        .await
        .unwrap();
    // 1009 is WebSocket's own "message too big".
    assert_eq!(
        raw.next().await,
        Seen::Closed(1009, "message too big".to_owned())
    );
    relay.settled(0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_relay_refuses_a_connection_once_it_is_full() {
    let limits = Limits {
        max_connections: 2,
        ..Limits::DEFAULT
    };
    let relay = Loop::start(limits).await;
    let _alice = Client::connect(&relay, 1).await;
    let _bob = Client::connect(&relay, 2).await;
    relay.settled(2).await;

    // The third connection is closed as soon as it is registered.
    let mut raw = Raw::connect(&relay).await;
    assert_eq!(
        raw.next().await,
        Seen::Closed(close_code::FULL, "relay at capacity".to_owned())
    );
    relay.settled(2).await;
}
