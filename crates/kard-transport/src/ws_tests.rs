//! Tests for [`crate::ws`], against a relay under the test's control.
//!
//! The relay here follows the protocol but verifies nothing: this crate builds
//! `kard-core` without the `secret` feature, so the proofs are arbitrary
//! bytes. What is tested is the client's own behaviour: what it puts on the
//! wire, what it hands to the signer, and what it does when the relay
//! misbehaves. A relay that really verifies is in `kard-relay`'s tests.

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::collections::VecDeque;
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use kard_core::{
    DUAL_SIGNATURE_LEN, IdentityId, MAX_CIPHERTEXT_LEN, MAX_PACKET_LEN, PACKET_HEADER_LEN,
    PUBLIC_IDENTITY_LEN, RelayEndpoint,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::sleep;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse, Request as Upgrade, Response as UpgradeResponse,
};
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::{CloseCode, Data, OpCode};
use tokio_tungstenite::tungstenite::protocol::frame::{CloseFrame, Frame as WsFrame};

use super::*;
use crate::frame::close_code;
use crate::proxy::{Login, ProxyKind};
use crate::test_support::{XorShift64, destination, identity, packet};

/// Long enough for a loaded machine, short enough not to hide a hang.
const WAIT: Duration = Duration::from_secs(5);
/// Where the test's packets go. Not this client's own identity: the scripted
/// relay routes nothing.
const DESTINATION: u64 = 0xde57_4e47;

/// Options for tests: a short send timeout, so that the timeout paths finish
/// quickly. Everything else is what production uses.
fn options() -> ConnectOptions {
    ConnectOptions {
        access_token: None,
        proxy: None,
        connect_timeout: Duration::from_secs(5),
        auth_timeout: Duration::from_secs(5),
        send_timeout: Duration::from_millis(150),
        keepalive_idle: KEEPALIVE_IDLE,
        keepalive_wait: KEEPALIVE_WAIT,
    }
}

/// Options with a keep-alive that runs within a test: it asks after `idle`
/// of silence and gives up `wait` after that.
fn with_keepalive(idle: Duration, wait: Duration) -> ConnectOptions {
    ConnectOptions {
        keepalive_idle: idle,
        keepalive_wait: wait,
        ..options()
    }
}

/// A signer that accepts any challenge and returns a fixed proof.
fn accepting() -> impl FnOnce(&BindChallenge) -> Result<BindProof, kard_core::Error> {
    |_: &BindChallenge| Ok(BindProof::from_bytes(&[0xab; DUAL_SIGNATURE_LEN]).unwrap())
}

fn id() -> IdentityId {
    IdentityId::from_bytes(destination(DESTINATION))
}

/// A well-formed packet with `ciphertext_len` bytes of ciphertext.
fn body(ciphertext_len: usize) -> Vec<u8> {
    packet(&destination(DESTINATION), ciphertext_len)
}

fn data_frame(body: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x12];
    frame.extend_from_slice(body);
    frame
}

fn status_frame(request_id: u64, status: StatusCode) -> Vec<u8> {
    let mut frame = Vec::new();
    Frame::Status { request_id, status }.encode(&mut frame);
    frame
}

/// Polls `send` until the relay has received the SEND frame it puts on the
/// wire. A `send` future does nothing until it is polled, so a test that
/// waits for the relay must keep polling it meanwhile.
async fn until_sent<F>(send: Pin<&mut F>, relay: &mut ScriptedRelay) -> Vec<u8>
where
    F: Future<Output = Result<SendStatus, Error>>,
{
    tokio::select! {
        frame = relay.client_frames.recv() => frame.expect("the relay saw the SEND"),
        _ = send => panic!("the send finished before the relay saw it"),
    }
}

/// Everything the scripted relay saw on one connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Observed {
    path: String,
    subprotocols: Vec<String>,
    authorization: Option<String>,
    /// The nonce it sent in CHALLENGE.
    nonce: [u8; CHALLENGE_NONCE_LEN],
    /// Whether the client sent a WebSocket close frame before the socket closed.
    saw_close_frame: bool,
    /// Whether the client answered the relay's ping.
    saw_pong: bool,
    /// How many pings the client sent, which is what its keep-alive asks with.
    client_pings: u32,
}

/// What the test tells the relay to do once the handshake is over.
enum RelayCommand {
    Binary(Vec<u8>),
    /// One binary message, delivered as a chain of small WebSocket fragments.
    Fragmented(Vec<u8>),
    Text,
    Ping,
    Close(u16, &'static str),
    /// Drop the TCP connection without a close frame.
    Drop,
    /// Read and write nothing more, with the connection left open: what a
    /// path that died without a word looks like from this end.
    Silence,
}

/// What the scripted relay answers while the client is authenticating.
/// One entry per client frame, consumed in order.
#[derive(Clone)]
enum Reply {
    /// The protocol's answer: CHALLENGE to HELLO, AUTH_OK to AUTH.
    Expected,
    /// A raw binary message instead.
    Binary(Vec<u8>),
    Text,
    Close(u16, &'static str),
    /// Drop the connection.
    Drop,
    /// Nothing at all.
    Stall,
}

/// What the scripted relay does with a SEND once the handshake is over.
#[derive(Clone, Copy)]
enum OnSend {
    Status(StatusCode),
    Ignore,
}

/// Which subprotocol the scripted relay selects in its 101 response.
#[derive(Clone, Copy)]
enum Selected {
    None,
    Kard,
    Other,
}

/// A relay under the test's control, listening on loopback for one connection.
struct ScriptedRelay {
    endpoint: RelayEndpoint,
    observed: Arc<Mutex<Observed>>,
    commands: Option<mpsc::Sender<RelayCommand>>,
    client_frames: mpsc::Receiver<Vec<u8>>,
    task: Option<JoinHandle<()>>,
}

impl ScriptedRelay {
    async fn start(replies: &[Reply], on_send: OnSend, selected: Selected) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = RelayEndpoint::parse(&format!("ws://127.0.0.1:{port}/v1/ws")).unwrap();
        let observed = Arc::new(Mutex::new(Observed::default()));
        let (commands, command_queue) = mpsc::channel(64);
        let (client_frames_tx, client_frames) = mpsc::channel(1024);
        let task = tokio::spawn(relay(
            listener,
            replies.iter().cloned().collect(),
            on_send,
            selected,
            Arc::clone(&observed),
            command_queue,
            client_frames_tx,
        ));
        Self {
            endpoint,
            observed,
            commands: Some(commands),
            client_frames,
            task: Some(task),
        }
    }

    async fn connect<F>(
        &self,
        options: ConnectOptions,
        signer: F,
    ) -> Result<WebSocketTransport, Error>
    where
        F: FnOnce(&BindChallenge) -> Result<BindProof, kard_core::Error>,
    {
        WebSocketTransport::connect(&self.endpoint, &identity(1), signer, options).await
    }

    async fn connect_error<F>(&self, options: ConnectOptions, signer: F) -> Error
    where
        F: FnOnce(&BindChallenge) -> Result<BindProof, kard_core::Error>,
    {
        self.connect(options, signer)
            .await
            .err()
            .expect("the connection must be refused")
    }

    /// Connects a client whose signer accepts and records the challenge it
    /// was given.
    async fn accept_client(
        &self,
        options: ConnectOptions,
    ) -> (WebSocketTransport, Arc<Mutex<Vec<BindChallenge>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let transport = {
            let seen = Arc::clone(&seen);
            self.connect(options, move |challenge: &BindChallenge| {
                seen.lock().unwrap().push(challenge.clone());
                Ok(BindProof::from_bytes(&[0xab; DUAL_SIGNATURE_LEN]).unwrap())
            })
            .await
            .unwrap()
        };
        (transport, seen)
    }

    /// Starts a relay that follows the protocol, connects a client to it, and
    /// takes the handshake frames off the relay's queue. Whatever the relay
    /// reports afterwards happened after the handshake.
    async fn accepted(
        options: ConnectOptions,
        on_send: OnSend,
    ) -> (Self, WebSocketTransport, Arc<Mutex<Vec<BindChallenge>>>) {
        let mut relay =
            Self::start(&[Reply::Expected, Reply::Expected], on_send, Selected::Kard).await;
        let (transport, seen) = relay.accept_client(options).await;
        assert_eq!(relay.next_client_frame().await[0], 0x01);
        assert_eq!(relay.next_client_frame().await[0], 0x03);
        (relay, transport, seen)
    }

    fn observed(&self) -> Observed {
        self.observed.lock().unwrap().clone()
    }

    async fn tell(&self, command: RelayCommand) {
        self.commands.as_ref().unwrap().send(command).await.unwrap();
    }

    async fn send_binary(&self, bytes: Vec<u8>) {
        self.tell(RelayCommand::Binary(bytes)).await;
    }

    /// Waits for the next binary message the client sent.
    async fn next_client_frame(&mut self) -> Vec<u8> {
        tokio::time::timeout(WAIT, self.client_frames.recv())
            .await
            .expect("the client sent another frame")
            .expect("the relay is still running")
    }

    /// Waits until the relay has seen its only connection close. The order
    /// channel stays open meanwhile: ended by a closed channel, the relay
    /// might leave a close frame on its socket unread.
    async fn wait_closed(mut self) -> Observed {
        let task = self.task.take().unwrap();
        let observed = Arc::clone(&self.observed);
        tokio::time::timeout(WAIT, task)
            .await
            .expect("the client closed the connection")
            .unwrap();
        observed.lock().unwrap().clone()
    }

    /// Waits for the relay to end, for one that was told to be silent: it
    /// reads nothing, so it cannot see its connection close, and it ends on
    /// being left without orders instead.
    async fn wait_ended(mut self) -> Observed {
        drop(self.commands.take());
        self.wait_closed().await
    }
}

/// The scripted relay's connection handler.
async fn relay(
    listener: TcpListener,
    mut replies: VecDeque<Reply>,
    on_send: OnSend,
    selected: Selected,
    observed: Arc<Mutex<Observed>>,
    mut commands: mpsc::Receiver<RelayCommand>,
    client_frames: mpsc::Sender<Vec<u8>>,
) {
    let (stream, _) = listener.accept().await.unwrap();
    let on_upgrade = |request: &Upgrade,
                      mut response: UpgradeResponse|
     -> Result<UpgradeResponse, ErrorResponse> {
        let mut observed = observed.lock().unwrap();
        observed.path = request.uri().path().to_string();
        observed.subprotocols = request
            .headers()
            .get_all("Sec-WebSocket-Protocol")
            .iter()
            .map(|value| value.to_str().unwrap().to_string())
            .collect();
        observed.authorization = request
            .headers()
            .get("Authorization")
            .map(|value| value.to_str().unwrap().to_string());
        let value = match selected {
            Selected::None => None,
            Selected::Kard => Some(HeaderValue::from_static(SUBPROTOCOL)),
            Selected::Other => Some(HeaderValue::from_static("other.v9")),
        };
        if let Some(value) = value {
            response
                .headers_mut()
                .insert("Sec-WebSocket-Protocol", value);
        }
        Ok(response)
    };
    let Ok(mut ws) = accept_hdr_async_with_config(stream, on_upgrade, None).await else {
        return;
    };

    let mut nonce = [0u8; CHALLENGE_NONCE_LEN];
    XorShift64::new(0x006e_6f6e_6365).fill(&mut nonce);
    observed.lock().unwrap().nonce = nonce;
    // Until AUTH has been answered, each client frame consumes one reply.
    let mut handshaking = true;
    // While silent, the socket is not read, so a ping goes unanswered.
    let mut silent = false;
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                // The test is done with this relay.
                None | Some(RelayCommand::Drop) => break,
                Some(RelayCommand::Silence) => silent = true,
                Some(command) => {
                    if !follow(&mut ws, command).await {
                        break;
                    }
                }
            },
            message = ws.next(), if !silent => match message {
                Some(Ok(Message::Binary(bytes))) => {
                    let _ = client_frames.send(bytes.to_vec()).await;
                    let kind = bytes.first().copied();
                    if handshaking {
                        handshaking = kind != Some(0x03);
                        let reply = replies.pop_front().unwrap_or(Reply::Stall);
                        let to_hello = kind == Some(0x01);
                        if !answer(&mut ws, reply, to_hello, &nonce).await {
                            break;
                        }
                    } else if kind == Some(0x10)
                        && let OnSend::Status(status) = on_send
                    {
                        let mut frame = vec![0x11];
                        frame.extend_from_slice(&bytes[1..9]);
                        frame.push(status as u8);
                        let _ = ws.send(Message::Binary(frame.into())).await;
                    }
                }
                Some(Ok(Message::Close(_))) => {
                    observed.lock().unwrap().saw_close_frame = true;
                    break;
                }
                Some(Ok(Message::Pong(_))) => {
                    observed.lock().unwrap().saw_pong = true;
                }
                // The WebSocket layer has already answered it.
                Some(Ok(Message::Ping(_))) => {
                    observed.lock().unwrap().client_pings += 1;
                }
                Some(Ok(_)) => {}
                Some(Err(_)) | None => break,
            },
        }
    }
}

/// Sends what the test asked for. `false` when the relay must drop the connection.
async fn follow(ws: &mut WebSocketStream<TcpStream>, command: RelayCommand) -> bool {
    match command {
        RelayCommand::Drop => return false,
        // Dealt with before this, by leaving the socket alone.
        RelayCommand::Silence => {}
        RelayCommand::Binary(bytes) => {
            let _ = ws.send(Message::Binary(bytes.into())).await;
        }
        RelayCommand::Text => {
            let _ = ws.send(Message::Text("hello".into())).await;
        }
        RelayCommand::Ping => {
            let _ = ws.send(Message::Ping(Vec::new().into())).await;
        }
        RelayCommand::Close(code, reason) => {
            let frame = CloseFrame {
                code: CloseCode::Library(code),
                reason: reason.into(),
            };
            let _ = ws.send(Message::Close(Some(frame))).await;
        }
        // 4 KiB fragments: small frames, a message as large as the test wants.
        RelayCommand::Fragmented(message) => {
            let mut offset = 0;
            while offset < message.len() {
                let end = (offset + 4096).min(message.len());
                let opcode = if offset == 0 {
                    OpCode::Data(Data::Binary)
                } else {
                    OpCode::Data(Data::Continue)
                };
                let last = end == message.len();
                let frame = WsFrame::message(message[offset..end].to_vec(), opcode, last);
                if ws.send(Message::Frame(frame)).await.is_err() {
                    return true;
                }
                offset = end;
            }
        }
    }
    true
}

/// Sends the scripted reply to a handshake frame. `false` when the relay must
/// drop the connection.
async fn answer(
    ws: &mut WebSocketStream<TcpStream>,
    reply: Reply,
    to_hello: bool,
    nonce: &[u8; CHALLENGE_NONCE_LEN],
) -> bool {
    match reply {
        Reply::Expected => {
            let mut bytes = vec![if to_hello { 0x02 } else { 0x04 }];
            if to_hello {
                bytes.extend_from_slice(nonce);
            }
            let _ = ws.send(Message::Binary(bytes.into())).await;
        }
        Reply::Binary(bytes) => {
            let _ = ws.send(Message::Binary(bytes.into())).await;
        }
        Reply::Text => {
            let _ = ws.send(Message::Text("hello".into())).await;
        }
        Reply::Close(code, reason) => {
            let frame = CloseFrame {
                code: CloseCode::Library(code),
                reason: reason.into(),
            };
            let _ = ws.send(Message::Close(Some(frame))).await;
        }
        Reply::Drop => return false,
        Reply::Stall => {}
    }
    true
}

// --------------------------------------------------------------- handshake

#[tokio::test]
async fn the_handshake_puts_the_documented_frames_on_the_wire() {
    let mut relay = ScriptedRelay::start(
        &[Reply::Expected, Reply::Expected],
        OnSend::Ignore,
        Selected::Kard,
    )
    .await;
    let (_transport, seen) = relay.accept_client(options()).await;

    let observed = relay.observed();
    assert_eq!(observed.path, "/v1/ws");
    assert_eq!(observed.subprotocols, ["kard-relay.v1"]);
    assert_eq!(observed.authorization, None);

    // HELLO: the type byte, then the canonical identity.
    let hello = relay.next_client_frame().await;
    assert_eq!(hello.len(), 1 + PUBLIC_IDENTITY_LEN);
    assert_eq!(hello[0], 0x01);
    assert_eq!(&hello[1..], identity(1).as_bytes());

    // AUTH: exactly what the signer returned.
    let mut expected = vec![0x03];
    expected.extend_from_slice(&[0xab; DUAL_SIGNATURE_LEN]);
    assert_eq!(relay.next_client_frame().await, expected);

    // The signer was called once, with this connection's nonce and the
    // endpoint the client configured. That is all a relay can influence.
    let challenges = seen.lock().unwrap().clone();
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].nonce(), &observed.nonce);
    assert_eq!(challenges[0].endpoint().as_str(), relay.endpoint.as_str());
}

#[tokio::test]
async fn a_relay_that_does_not_select_the_kard_subprotocol_is_refused() {
    // No subprotocol at all, and one that is not kard's.
    for selected in [Selected::None, Selected::Other] {
        let relay = ScriptedRelay::start(
            &[Reply::Expected, Reply::Expected],
            OnSend::Ignore,
            selected,
        )
        .await;
        let error = relay.connect_error(options(), accepting()).await;
        assert!(matches!(error, Error::Connect { .. }), "got {error}");
    }
}

#[tokio::test]
async fn anything_but_challenge_after_hello_is_refused() {
    let oversized = vec![0x02; MAX_FRAME_LEN + 1];
    let replies = [
        Reply::Binary(vec![0x04]),       // AUTH_OK
        Reply::Binary(vec![0x02; 31]),   // a truncated nonce
        Reply::Binary(vec![0x02; 34]),   // a nonce with a trailing byte
        Reply::Binary(vec![0x12, 0x00]), // DATA that is not a packet
        Reply::Binary(vec![0x00]),       // an unknown type
        Reply::Binary(Vec::new()),       // nothing at all
        Reply::Text,
        Reply::Binary(oversized),
    ];
    for reply in replies {
        let relay = ScriptedRelay::start(&[reply], OnSend::Ignore, Selected::Kard).await;
        let error = relay.connect_error(options(), accepting()).await;
        assert!(matches!(error, Error::Protocol(_)), "got {error}");
    }
}

#[tokio::test]
async fn an_oversized_message_is_cut_off_by_the_frame_limit_during_the_handshake() {
    let reply = Reply::Binary(vec![0x02; MAX_FRAME_LEN + 1]);
    let relay = ScriptedRelay::start(&[reply], OnSend::Ignore, Selected::Kard).await;
    assert_eq!(
        relay.connect_error(options(), accepting()).await,
        Error::Protocol("frame too large")
    );
}

#[tokio::test]
async fn anything_but_auth_ok_after_auth_is_refused() {
    let mut hello = vec![0x01];
    hello.extend_from_slice(identity(2).as_bytes());
    let replies = [
        Reply::Binary(vec![0x02; CHALLENGE_NONCE_LEN]), // a second CHALLENGE
        Reply::Binary(status_frame(0, StatusCode::Forwarded)), // STATUS
        Reply::Binary(hello),                           // HELLO
        Reply::Binary(data_frame(&body(64))),           // DATA
        Reply::Text,
    ];
    for reply in replies {
        let relay =
            ScriptedRelay::start(&[Reply::Expected, reply], OnSend::Ignore, Selected::Kard).await;
        let error = relay.connect_error(options(), accepting()).await;
        assert!(matches!(error, Error::Protocol(_)), "got {error}");
    }
}

#[tokio::test]
async fn a_relay_that_closes_during_the_handshake_is_reported_with_its_reason() {
    // The relay's answer to AUTH is no.
    let relay = ScriptedRelay::start(
        &[
            Reply::Expected,
            Reply::Close(close_code::BAD_AUTH, "authentication failed"),
        ],
        OnSend::Ignore,
        Selected::Kard,
    )
    .await;
    assert_eq!(
        relay.connect_error(options(), accepting()).await,
        Error::Closed {
            code: close_code::BAD_AUTH,
            reason: "authentication failed".to_owned(),
        }
    );

    // Closed right after HELLO.
    let relay = ScriptedRelay::start(
        &[Reply::Close(1001, "going away")],
        OnSend::Ignore,
        Selected::Kard,
    )
    .await;
    assert_eq!(
        relay.connect_error(options(), accepting()).await,
        Error::Closed {
            code: 1001,
            reason: "going away".to_owned(),
        }
    );

    // No close frame at all, before the challenge and after it.
    for replies in [vec![Reply::Drop], vec![Reply::Expected, Reply::Drop]] {
        let relay = ScriptedRelay::start(&replies, OnSend::Ignore, Selected::Kard).await;
        assert_eq!(
            relay.connect_error(options(), accepting()).await,
            Error::Disconnected
        );
    }
}

#[tokio::test]
async fn a_relay_that_never_finishes_the_handshake_makes_the_client_time_out() {
    let mut options = options();
    options.auth_timeout = Duration::from_millis(250);
    // No CHALLENGE after HELLO; no AUTH_OK after AUTH.
    for replies in [vec![Reply::Stall], vec![Reply::Expected, Reply::Stall]] {
        let relay = ScriptedRelay::start(&replies, OnSend::Ignore, Selected::Kard).await;
        let started = Instant::now();
        assert_eq!(
            relay.connect_error(options.clone(), accepting()).await,
            Error::Timeout
        );
        assert!(started.elapsed() >= Duration::from_millis(250));
    }
}

#[tokio::test]
async fn a_signer_that_refuses_never_sends_auth() {
    let relay = ScriptedRelay::start(
        &[Reply::Expected, Reply::Expected],
        OnSend::Ignore,
        Selected::Kard,
    )
    .await;
    let error = relay
        .connect_error(options(), |_: &BindChallenge| {
            Err(kard_core::Error::Randomness)
        })
        .await;
    assert_eq!(error, Error::Auth(kard_core::Error::Randomness));

    let mut relay = relay;
    assert_eq!(relay.next_client_frame().await[0], 0x01);
    // Nothing follows: the relay sees the socket close, without a close
    // frame, instead of an AUTH.
    let next = tokio::time::timeout(WAIT, relay.client_frames.recv())
        .await
        .unwrap();
    assert!(next.is_none(), "no AUTH may be sent, got {next:?}");
    assert!(!relay.wait_closed().await.saw_close_frame);
}

#[tokio::test]
async fn a_relay_that_is_not_there_is_a_connect_error() {
    // Bind, then release, a port: nothing listens on it any more.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let endpoint = RelayEndpoint::parse(&format!("ws://127.0.0.1:{port}/v1/ws")).unwrap();
    let error = WebSocketTransport::connect(&endpoint, &identity(1), accepting(), options())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&error, Error::Connect { what, status: None } if what.contains("refused")),
        "got {error}"
    );
}

#[tokio::test]
async fn the_access_token_travels_in_the_authorization_header_and_nowhere_else() {
    let token = "0123456789abcdef0123456789abcdef";
    let options = options().with_access_token(token.to_owned());
    let (relay, _transport, _) = ScriptedRelay::accepted(options, OnSend::Ignore).await;
    let observed = relay.observed();
    assert_eq!(
        observed.authorization.as_deref(),
        Some("Bearer 0123456789abcdef0123456789abcdef")
    );
    // Not in the path, and not squeezed into the subprotocol list.
    assert_eq!(observed.path, "/v1/ws");
    assert_eq!(observed.subprotocols, ["kard-relay.v1"]);
}

#[tokio::test]
async fn a_token_that_cannot_be_a_secret_is_refused_before_dialing() {
    let relay = ScriptedRelay::start(
        &[Reply::Expected, Reply::Expected],
        OnSend::Ignore,
        Selected::Kard,
    )
    .await;
    let refused = Error::Protocol("access token must be 32 to 512 visible ASCII characters");
    let tokens = [
        String::new(),
        "too short".to_owned(),
        "has a space in it, which a bearer token cannot".to_owned(),
        format!("tab\t{}", "x".repeat(40)),
        format!("{}\u{1b}", "y".repeat(40)),
        "é".repeat(40),
        "z".repeat(513),
    ];
    for token in tokens {
        let options = options().with_access_token(token.clone());
        let error = relay.connect_error(options, accepting()).await;
        assert_eq!(error, refused, "{token:?}");
    }
    // The relay never saw a connection.
    assert_eq!(relay.observed().path, "");
}

// ------------------------------------------------------------ after connect

#[tokio::test]
async fn send_reports_the_relay_status_of_the_same_request() {
    let cases = [
        (StatusCode::Forwarded, SendStatus::Forwarded),
        (StatusCode::Unreachable, SendStatus::Unreachable),
        (StatusCode::Congested, SendStatus::Congested),
    ];
    for (status, expected) in cases {
        let (mut relay, transport, _) =
            ScriptedRelay::accepted(options(), OnSend::Status(status)).await;
        let body = body(200);
        assert_eq!(transport.send(id(), &body).await, Ok(expected));

        // On the wire: the type, the request id, then the packet byte for byte.
        let frame = relay.next_client_frame().await;
        let mut wire = vec![0x10, 0, 0, 0, 0, 0, 0, 0, 0];
        wire.extend_from_slice(&body);
        assert_eq!(frame, wire);
    }
}

#[tokio::test]
async fn request_ids_are_sequential_and_never_reused() {
    let (mut relay, transport, _) =
        ScriptedRelay::accepted(options(), OnSend::Status(StatusCode::Forwarded)).await;
    let body = body(16);
    let mut ids = Vec::new();
    for _ in 0..5 {
        transport.send(id(), &body).await.unwrap();
        let frame = relay.next_client_frame().await;
        ids.push(u64::from_be_bytes(frame[1..9].try_into().unwrap()));
    }
    assert_eq!(ids, [0, 1, 2, 3, 4]);
}

#[tokio::test]
async fn a_packet_that_cannot_be_sent_is_refused_without_leaving_the_client() {
    let (mut relay, transport, _) =
        ScriptedRelay::accepted(options(), OnSend::Status(StatusCode::Forwarded)).await;
    let body = body(100);
    let malformed = Error::Core(kard_core::Error::Malformed);

    // The address given is not the one inside the packet.
    let other = IdentityId::from_bytes(destination(1));
    assert_eq!(transport.send(other, &body).await, Err(malformed.clone()));
    // Truncated.
    assert_eq!(
        transport.send(id(), &body[..100]).await,
        Err(malformed.clone())
    );
    // Another version.
    let mut reversioned = body.clone();
    reversioned[0] = 0;
    assert_eq!(
        transport.send(id(), &reversioned).await,
        Err(malformed.clone())
    );
    // One byte past the largest packet kard can seal...
    let over = packet(&destination(DESTINATION), MAX_CIPHERTEXT_LEN + 1);
    assert_eq!(transport.send(id(), &over).await, Err(malformed.clone()));
    // ...and past the 16 KiB packet limit outright.
    let huge = packet(
        &destination(DESTINATION),
        MAX_PACKET_LEN - PACKET_HEADER_LEN + 1,
    );
    assert_eq!(
        transport.send(id(), &huge).await,
        Err(Error::Core(kard_core::Error::TooLarge))
    );

    // None of them was put on the wire.
    let next = tokio::time::timeout(Duration::from_millis(200), relay.client_frames.recv()).await;
    assert!(
        next.is_err(),
        "an invalid packet must never be sent, got {next:?}"
    );
}

#[tokio::test]
async fn a_send_the_relay_never_answers_is_unknown() {
    let (mut relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
    let started = Instant::now();
    assert_eq!(
        transport.send(id(), &body(100)).await,
        Ok(SendStatus::Unknown)
    );
    assert!(started.elapsed() >= Duration::from_millis(150));
    // It did reach the relay, which is exactly why the answer is "unknown"
    // and not "not sent".
    assert_eq!(relay.next_client_frame().await[0], 0x10);
}

#[tokio::test]
async fn at_most_sixteen_sends_are_outstanding_at_once() {
    let mut options = options();
    options.send_timeout = Duration::from_secs(1);
    let (mut relay, transport, _) = ScriptedRelay::accepted(options, OnSend::Ignore).await;
    let transport = Arc::new(transport);
    let mut sends = Vec::new();
    for _ in 0..MAX_PENDING {
        let transport = Arc::clone(&transport);
        sends.push(tokio::spawn(async move {
            let body = body(100);
            transport.send(id(), &body).await
        }));
    }
    // Once the relay holds sixteen SENDs, all sixteen are registered.
    for _ in 0..MAX_PENDING {
        assert_eq!(relay.next_client_frame().await[0], 0x10);
    }
    // The seventeenth is refused at once, without waiting for any timeout.
    let started = Instant::now();
    let body = body(100);
    assert_eq!(transport.send(id(), &body).await, Err(Error::Busy));
    assert!(started.elapsed() < Duration::from_millis(500));

    // The sixteen end as Unknown once their timeouts pass...
    for send in sends {
        assert_eq!(send.await.unwrap(), Ok(SendStatus::Unknown));
    }
    // ...and their places are free again.
    assert_eq!(transport.send(id(), &body).await, Ok(SendStatus::Unknown));
}

#[tokio::test]
async fn a_late_or_repeated_status_is_ignored_and_the_connection_stays_up() {
    let (mut relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
    let body = body(100);

    // A request that times out...
    assert_eq!(transport.send(id(), &body).await, Ok(SendStatus::Unknown));
    let _ = relay.next_client_frame().await;
    // ...and is answered afterwards.
    relay
        .send_binary(status_frame(0, StatusCode::Forwarded))
        .await;

    // The connection survived, and the next request is answered normally.
    let second = transport.send(id(), &body);
    tokio::pin!(second);
    let _ = until_sent(Pin::as_mut(&mut second), &mut relay).await;
    relay
        .send_binary(status_frame(1, StatusCode::Forwarded))
        .await;
    assert_eq!(second.await, Ok(SendStatus::Forwarded));

    // A relay may repeat itself without ending the connection.
    relay
        .send_binary(status_frame(1, StatusCode::Unreachable))
        .await;
    let third = transport.send(id(), &body);
    tokio::pin!(third);
    let _ = until_sent(Pin::as_mut(&mut third), &mut relay).await;
    relay
        .send_binary(status_frame(2, StatusCode::Unreachable))
        .await;
    assert_eq!(third.await, Ok(SendStatus::Unreachable));
}

#[tokio::test]
async fn a_status_for_a_request_this_client_never_made_ends_the_connection() {
    let (mut relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
    let body = body(100);
    let outcome = transport.send(id(), &body);
    tokio::pin!(outcome);
    // Request 0 is the one outstanding. The relay answers request 1.
    let _ = until_sent(Pin::as_mut(&mut outcome), &mut relay).await;
    relay
        .send_binary(status_frame(1, StatusCode::Forwarded))
        .await;

    let violation = Error::Protocol("status for an unknown request");
    assert_eq!(outcome.await, Err(violation.clone()));
    assert_eq!(transport.send(id(), &body).await, Err(violation.clone()));
    assert_eq!(transport.recv().await, Err(violation));
}

#[tokio::test]
async fn data_frames_arrive_as_packets_in_order() {
    let (relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
    let largest = packet(&destination(DESTINATION), MAX_CIPHERTEXT_LEN);
    let packets = [
        packet(&destination(DESTINATION), 16),
        body(1000),
        largest,
        packet(&destination(DESTINATION), 16),
    ];
    for body in &packets {
        relay.send_binary(data_frame(body)).await;
    }
    for body in &packets {
        assert_eq!(transport.recv().await, Ok(body.clone()));
    }
}

#[tokio::test]
async fn a_fragmented_data_message_is_one_packet() {
    // The same DATA frame, delivered as a chain of WebSocket fragments.
    let (relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
    let body = body(10_000);
    relay
        .tell(RelayCommand::Fragmented(data_frame(&body)))
        .await;
    assert_eq!(transport.recv().await, Ok(body));
}

#[tokio::test]
async fn frames_the_relay_must_not_send_end_the_connection() {
    let mut hello = vec![0x01];
    hello.extend_from_slice(identity(3).as_bytes());
    let mut auth = vec![0x03];
    auth.extend_from_slice(&[0xab; DUAL_SIGNATURE_LEN]);
    let mut oversized = vec![0x12];
    oversized.extend_from_slice(&packet(&destination(DESTINATION), MAX_CIPHERTEXT_LEN));
    oversized.push(0);

    let bad_frames = [
        (vec![0x13, 0xff], "an unknown type"),
        (Vec::new(), "an empty message"),
        (vec![0x12, 0x00], "DATA that is not a packet"),
        (
            vec![0x11, 0, 0, 0, 0, 0, 0, 0, 0, 3],
            "STATUS with an unknown code",
        ),
        (
            vec![0x11, 0, 0, 0, 0, 0, 0, 0, 1, 0],
            "STATUS for a request never made",
        ),
        (hello, "HELLO"),
        (auth, "AUTH"),
        (vec![0x10; 40], "SEND"),
        (
            vec![0x02; CHALLENGE_NONCE_LEN],
            "CHALLENGE after the handshake",
        ),
        (vec![0x04], "AUTH_OK a second time"),
        (oversized, "DATA one byte past the largest packet"),
    ];
    for (frame, what) in bad_frames {
        let (relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
        relay.send_binary(frame).await;
        let error = tokio::time::timeout(WAIT, transport.recv())
            .await
            .expect("the client must notice")
            .unwrap_err();
        assert!(matches!(error, Error::Protocol(_)), "{what}: got {error}");
        // The transport knows that the connection is over.
        assert_eq!(transport.send(id(), &body(16)).await, Err(error));
    }
}

#[tokio::test]
async fn text_and_oversized_websocket_messages_end_the_connection() {
    // A text message is never part of the protocol.
    let (relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
    relay.tell(RelayCommand::Text).await;
    assert_eq!(
        tokio::time::timeout(WAIT, transport.recv()).await.unwrap(),
        Err(Error::Protocol("unexpected WebSocket message"))
    );

    // One oversized message, and the same size reached through many small
    // fragments: the limit applies to the reassembled message, not the frame.
    let commands = [
        RelayCommand::Binary(vec![0x12; MAX_FRAME_LEN + 1]),
        RelayCommand::Fragmented(vec![0x12; MAX_FRAME_LEN * 2]),
    ];
    for command in commands {
        let (relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
        relay.tell(command).await;
        assert_eq!(
            tokio::time::timeout(WAIT, transport.recv()).await.unwrap(),
            Err(Error::Protocol("frame too large"))
        );
    }
}

#[tokio::test]
async fn a_close_frame_is_reported_with_its_code() {
    let (relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
    relay
        .tell(RelayCommand::Close(
            close_code::REPLACED,
            close_code::reason(close_code::REPLACED),
        ))
        .await;
    assert_eq!(
        transport.recv().await,
        Err(Error::Closed {
            code: close_code::REPLACED,
            reason: "replaced by a newer connection".to_owned(),
        })
    );
}

#[tokio::test]
async fn a_close_reason_cannot_carry_control_sequences_or_grow_without_limit() {
    // Escape sequences, BEL, newlines, DEL, non-ASCII: whatever the relay
    // writes becomes question marks, and 64 characters is the most kept.
    let hostile = "\u{1b}[2J\u{1b}]0;pwned\u{7}\r\n\u{7f} é end";
    let expected: String = hostile
        .chars()
        .map(|character| {
            if character.is_ascii_graphic() || character == ' ' {
                character
            } else {
                '?'
            }
        })
        .collect();
    assert!(expected.contains('?'));
    let (relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
    relay.tell(RelayCommand::Close(4000, hostile)).await;
    assert_eq!(
        transport.recv().await,
        Err(Error::Closed {
            code: 4000,
            reason: expected,
        })
    );

    // WebSocket itself caps a close reason at 123 bytes, so 100 is "long".
    let long: &'static str = Box::leak("x".repeat(100).into_boxed_str());
    let (relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
    relay.tell(RelayCommand::Close(4000, long)).await;
    let Error::Closed { reason, .. } = transport.recv().await.unwrap_err() else {
        panic!("expected a close frame");
    };
    assert_eq!(reason.len(), 64);
}

#[tokio::test]
async fn a_relay_that_drops_the_connection_fails_the_outstanding_send() {
    let mut options = options();
    options.send_timeout = Duration::from_secs(5);
    let (mut relay, transport, _) = ScriptedRelay::accepted(options, OnSend::Ignore).await;
    let body = body(100);
    let outcome = transport.send(id(), &body);
    tokio::pin!(outcome);
    // Only once the relay holds the SEND does it go away.
    let _ = until_sent(Pin::as_mut(&mut outcome), &mut relay).await;
    relay.tell(RelayCommand::Drop).await;

    assert_eq!(
        tokio::time::timeout(WAIT, outcome).await.unwrap(),
        Err(Error::Disconnected)
    );
    assert_eq!(transport.recv().await, Err(Error::Disconnected));
}

#[tokio::test]
async fn sending_and_receiving_work_at_the_same_time() {
    // From one task, on one connection: a SEND waits for its status while a
    // packet for this client arrives.
    let (mut relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
    let sent = body(100);
    let received = body(500);
    let outcome = transport.send(id(), &sent);
    tokio::pin!(outcome);
    let _ = until_sent(Pin::as_mut(&mut outcome), &mut relay).await;
    relay.send_binary(data_frame(&received)).await;
    assert_eq!(transport.recv().await, Ok(received));
    relay
        .send_binary(status_frame(0, StatusCode::Forwarded))
        .await;
    assert_eq!(outcome.await, Ok(SendStatus::Forwarded));
}

#[tokio::test]
async fn the_transport_can_be_shared_between_tasks() {
    fn assert_send_and_sync<T: Send + Sync>() {}
    assert_send_and_sync::<WebSocketTransport>();

    // One task sends while this one receives, on the same connection.
    let (relay, transport, _) =
        ScriptedRelay::accepted(options(), OnSend::Status(StatusCode::Forwarded)).await;
    let transport = Arc::new(transport);
    let sender = Arc::clone(&transport);
    let sending = tokio::spawn(async move {
        let body = body(100);
        sender.send(id(), &body).await
    });
    let received = body(500);
    relay.send_binary(data_frame(&received)).await;
    assert_eq!(transport.recv().await, Ok(received));
    assert_eq!(sending.await.unwrap(), Ok(SendStatus::Forwarded));
}

#[tokio::test]
async fn websocket_pings_are_answered_by_the_websocket_layer() {
    let (relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
    relay.tell(RelayCommand::Ping).await;
    // A packet sent right behind the ping is still delivered, and the ping
    // is not mistaken for a frame.
    relay.send_binary(data_frame(&body(16))).await;
    assert_eq!(transport.recv().await, Ok(body(16)));
    drop(transport);
    assert!(relay.wait_closed().await.saw_pong, "the client must answer");
}

#[tokio::test]
async fn the_inbound_queue_holds_sixteen_packets_and_no_more() {
    let (relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
    let largest = packet(&destination(DESTINATION), MAX_CIPHERTEXT_LEN);
    let total = INBOUND_QUEUE + 8;
    for _ in 0..total {
        relay.send_binary(data_frame(&largest)).await;
    }
    // Time for the relay to write everything the client is willing to read.
    sleep(Duration::from_millis(500)).await;
    assert_eq!(transport.inbound.lock().await.len(), INBOUND_QUEUE);

    // Everything arrives, in order, once the application drains the queue.
    for _ in 0..total {
        assert_eq!(transport.recv().await, Ok(largest.clone()));
    }
    // And nothing was queued behind it.
    assert_eq!(transport.inbound.lock().await.len(), 0);
    let next = tokio::time::timeout(Duration::from_millis(200), transport.recv()).await;
    assert!(
        next.is_err(),
        "no more than {total} were sent, got {next:?}"
    );
}

#[tokio::test]
async fn close_ends_the_connection_and_every_later_call_fails() {
    let (mut relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
    let transport = Arc::new(transport);
    // A send is under way when the application closes.
    let sending = {
        let transport = Arc::clone(&transport);
        tokio::spawn(async move {
            let body = body(100);
            transport.send(id(), &body).await
        })
    };
    assert_eq!(relay.next_client_frame().await[0], 0x10);
    transport.close().await.unwrap();
    assert_eq!(sending.await.unwrap(), Err(Error::Disconnected));

    let body = body(100);
    assert_eq!(transport.send(id(), &body).await, Err(Error::Disconnected));
    assert_eq!(transport.recv().await, Err(Error::Disconnected));
    // Closing twice is allowed.
    transport.close().await.unwrap();

    // The relay saw a WebSocket close frame, not a socket that vanished.
    let observed = relay.wait_closed().await;
    assert!(observed.saw_close_frame, "close() must be polite");
}

#[tokio::test]
async fn dropping_the_transport_closes_the_socket() {
    let (relay, transport, _) = ScriptedRelay::accepted(options(), OnSend::Ignore).await;
    drop(transport);
    let observed = relay.wait_closed().await;
    assert!(!observed.saw_close_frame, "dropping is not a polite close");
}

// --------------------------------------------------------------- keep-alive

/// A keep-alive that runs within a test: the client asks after this much
/// silence, and gives up this much after asking.
const ASK_AFTER: Duration = Duration::from_millis(80);
const ANSWER_WITHIN: Duration = Duration::from_millis(250);

#[tokio::test]
async fn an_idle_connection_asks_whether_the_relay_is_still_there() {
    let (relay, transport, _) =
        ScriptedRelay::accepted(with_keepalive(ASK_AFTER, ANSWER_WITHIN), OnSend::Ignore).await;
    // Several times past the idle time, with nothing to say either way.
    sleep(ASK_AFTER * 5).await;
    let seen = relay.observed();
    assert!(seen.client_pings >= 3, "the client asked {seen:?}");
    // Every question was answered, so the connection is as good as before.
    relay.send_binary(data_frame(&body(16))).await;
    assert_eq!(transport.recv().await, Ok(body(16)));
    drop(transport);
    relay.wait_closed().await;
}

#[tokio::test]
async fn a_relay_that_never_answers_ends_the_connection() {
    let (relay, transport, _) =
        ScriptedRelay::accepted(with_keepalive(ASK_AFTER, ANSWER_WITHIN), OnSend::Ignore).await;
    relay.tell(RelayCommand::Silence).await;
    let began = Instant::now();
    let error = tokio::time::timeout(WAIT, transport.recv())
        .await
        .expect("the silence must end the connection")
        .expect_err("the connection must be over");
    assert_eq!(error, Error::Silent);
    // Only once the question was asked and had a whole `ANSWER_WITHIN` to be
    // answered in.
    let took = began.elapsed();
    assert!(took >= ASK_AFTER, "ended after {took:?}");
    assert!(
        took < ASK_AFTER + ANSWER_WITHIN + Duration::from_secs(1),
        "ended after {took:?}"
    );
    drop(transport);
    relay.wait_ended().await;
}

#[tokio::test]
async fn a_send_without_an_answer_asks_at_once() {
    // Left to its idle time, the keep-alive would not ask for half a minute.
    let (relay, transport, _) = ScriptedRelay::accepted(
        with_keepalive(Duration::from_secs(30), ANSWER_WITHIN),
        OnSend::Ignore,
    )
    .await;
    relay.tell(RelayCommand::Silence).await;
    assert_eq!(
        transport.send(id(), &body(16)).await,
        Ok(SendStatus::Unknown)
    );
    let began = Instant::now();
    let error = tokio::time::timeout(WAIT, transport.recv())
        .await
        .expect("the unanswered question must end the connection")
        .expect_err("the connection must be over");
    assert_eq!(error, Error::Silent);
    assert!(
        began.elapsed() < Duration::from_secs(4),
        "asked at once, not at the idle time: ended after {:?}",
        began.elapsed()
    );
    drop(transport);
    relay.wait_ended().await;
}

#[tokio::test]
async fn a_relay_that_answers_after_an_unanswered_send_keeps_the_connection() {
    let (relay, transport, _) = ScriptedRelay::accepted(
        with_keepalive(Duration::from_secs(30), ANSWER_WITHIN),
        OnSend::Ignore,
    )
    .await;
    assert_eq!(
        transport.send(id(), &body(16)).await,
        Ok(SendStatus::Unknown)
    );
    // The question was asked at once, and it was answered.
    sleep(ANSWER_WITHIN * 2).await;
    assert!(
        relay.observed().client_pings >= 1,
        "the client must ask whether the relay is there"
    );
    relay.send_binary(data_frame(&body(16))).await;
    assert_eq!(transport.recv().await, Ok(body(16)));
    drop(transport);
    relay.wait_closed().await;
}

#[tokio::test]
async fn the_silence_is_said_in_words() {
    assert_eq!(Error::Silent.to_string(), "the relay stopped answering");
}

// ----------------------------------------------------------- through a proxy

/// The login the proxies below may insist on.
const USER: &str = "alice";
const SECRET: &str = "hunter2";

/// The port of the test relay.
fn port_of(relay: &ScriptedRelay) -> u16 {
    relay
        .endpoint
        .as_str()
        .rsplit_once(':')
        .unwrap()
        .1
        .split('/')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

/// The same relay under another name, for a test that wants the client to
/// hand a proxy a name to resolve.
fn named(relay: &ScriptedRelay, host: &str) -> RelayEndpoint {
    RelayEndpoint::parse(&format!("ws://{host}:{}/v1/ws", port_of(relay))).unwrap()
}

/// A relay that follows the handshake and then ignores SENDs.
async fn a_relay() -> ScriptedRelay {
    a_relay_sending(OnSend::Ignore).await
}

/// A relay that follows the handshake and answers SENDs as `on_send` says.
async fn a_relay_sending(on_send: OnSend) -> ScriptedRelay {
    ScriptedRelay::start(&[Reply::Expected, Reply::Expected], on_send, Selected::Kard).await
}

/// A proxy under the test's control, on loopback: SOCKS5 or HTTP CONNECT, a
/// username and password when it insists on one, and after that a pipe to
/// wherever it was asked to go. What it was asked, and what it was shown by
/// way of a login, is kept for the test.
struct FakeProxy {
    kind: ProxyKind,
    port: u16,
    asked: Arc<Mutex<Vec<(String, u16)>>>,
    shown: Arc<Mutex<Vec<(String, String)>>>,
    /// A SOCKS5 reply to give instead of connecting (SOCKS5 only).
    reply: Arc<Mutex<Option<u8>>>,
    task: Option<JoinHandle<()>>,
}

impl FakeProxy {
    async fn start(kind: ProxyKind, insists_on: Option<(&str, &str)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let shown = Arc::new(Mutex::new(Vec::new()));
        let reply = Arc::new(Mutex::new(None));
        let insist = insists_on.map(|(user, password)| (user.to_owned(), password.to_owned()));
        let task = tokio::spawn({
            let asked = Arc::clone(&asked);
            let shown = Arc::clone(&shown);
            let reply = Arc::clone(&reply);
            async move {
                loop {
                    let Ok((mut client, _)) = listener.accept().await else {
                        return;
                    };
                    let to = match kind {
                        ProxyKind::Socks5 => {
                            socks5_proxy(&mut client, insist.as_ref(), &asked, &shown, &reply).await
                        }
                        ProxyKind::Http => {
                            http_proxy(&mut client, insist.as_ref(), &asked, &shown).await
                        }
                    };
                    if let Ok(mut relay) = to {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut relay).await;
                    }
                }
            }
        });
        Self {
            kind,
            port,
            asked,
            shown,
            reply,
            task: Some(task),
        }
    }

    /// The proxy as the client is told of it, with `login` when it has one.
    fn as_told(&self, login: Option<Login>) -> Proxy {
        Proxy::new(self.kind, "127.0.0.1", self.port, login).unwrap()
    }

    /// Answer every SOCKS5 request with `code` instead of connecting.
    async fn refusing(&self, code: u8) {
        *self.reply.lock().unwrap() = Some(code);
    }

    fn asked(&self) -> Vec<(String, u16)> {
        self.asked.lock().unwrap().clone()
    }

    fn shown(&self) -> Vec<(String, String)> {
        self.shown.lock().unwrap().clone()
    }
}

impl Drop for FakeProxy {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Reads `width` bytes off a socket, or gives up.
async fn take(client: &mut TcpStream, width: usize) -> Result<Vec<u8>, ()> {
    let mut bytes = vec![0u8; width];
    client
        .read_exact(&mut bytes)
        .await
        .map(|_| bytes)
        .map_err(|_| ())
}

/// The proxy's side of SOCKS5 (RFC 1928, with RFC 1929), as far as this
/// client's handshake goes.
async fn socks5_proxy(
    client: &mut TcpStream,
    insist: Option<&(String, String)>,
    asked: &Mutex<Vec<(String, u16)>>,
    shown: &Mutex<Vec<(String, String)>>,
    reply: &Mutex<Option<u8>>,
) -> Result<TcpStream, ()> {
    const VERSION: u8 = 0x05;
    const NO_LOGIN: u8 = 0x00;
    const PASSWORD: u8 = 0x02;
    const NONE: u8 = 0xff;
    const CONNECT: u8 = 0x01;
    const NAME: u8 = 0x03;

    let head = take(client, 2).await?;
    // No further than the version is read from what is not a SOCKS5 greeting.
    if head[0] != VERSION {
        return Err(());
    }
    let ways = take(client, usize::from(head[1])).await?;
    let way = if insist.is_some() { PASSWORD } else { NO_LOGIN };
    let offered = ways.contains(&way);
    client
        .write_all(&[VERSION, if offered { way } else { NONE }])
        .await
        .map_err(|_| ())?;
    if insist.is_some() && offered {
        let head = take(client, 2).await?;
        let user = take(client, usize::from(head[1])).await?;
        let len = take(client, 1).await?;
        let password = take(client, usize::from(len[0])).await?;
        let pair = (
            String::from_utf8_lossy(&user).into_owned(),
            String::from_utf8_lossy(&password).into_owned(),
        );
        shown.lock().unwrap().push(pair.clone());
        let good = insist.is_some_and(|wanted| wanted == &pair);
        client
            .write_all(&[0x01, u8::from(!good)])
            .await
            .map_err(|_| ())?;
        if !good {
            return Err(());
        }
    }

    let head = take(client, 4).await?;
    let [version, command, _reserved, kind] = [head[0], head[1], head[2], head[3]];
    if version != VERSION || command != CONNECT {
        return Err(());
    }
    let host = match kind {
        0x01 => {
            let bytes = take(client, 4).await?;
            let octets: [u8; 4] = bytes.try_into().unwrap();
            Ipv4Addr::from(octets).to_string()
        }
        NAME => {
            let len = take(client, 1).await?;
            let name = take(client, usize::from(len[0])).await?;
            String::from_utf8(name).map_err(|_| ())?
        }
        _ => return Err(()),
    };
    let port = take(client, 2).await?;
    let port = u16::from_be_bytes([port[0], port[1]]);
    asked.lock().unwrap().push((host.clone(), port));
    let refusing = *reply.lock().unwrap();
    if let Some(code) = refusing {
        // A bound address of the kind that has a length of its own, which the
        // client has to read past to be ready for the tunnel.
        let name = b"nowhere.example";
        let mut answer = vec![VERSION, code, 0x00, NAME, name.len() as u8];
        answer.extend_from_slice(name);
        answer.extend_from_slice(&port.to_be_bytes());
        client.write_all(&answer).await.map_err(|_| ())?;
        return Err(());
    }
    let relay = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|_| ())?;
    // Where the proxy connected from is nothing to this test.
    client
        .write_all(&[VERSION, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|_| ())?;
    Ok(relay)
}

/// The proxy's side of HTTP's CONNECT method (RFC 9110, section 9.3.6).
async fn http_proxy(
    client: &mut TcpStream,
    insist: Option<&(String, String)>,
    asked: &Mutex<Vec<(String, u16)>>,
    shown: &Mutex<Vec<(String, String)>>,
) -> Result<TcpStream, ()> {
    let mut head = Vec::new();
    let mut one = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut one).await.map_err(|_| ())?;
        head.push(one[0]);
        if head.len() > 16 * 1024 {
            return Err(());
        }
    }
    let head = String::from_utf8(head).map_err(|_| ())?;
    let mut lines = head.split("\r\n");
    let first = lines.next().ok_or(())?;
    let mut words = first.split(' ');
    if words.next() != Some("CONNECT") {
        return Err(());
    }
    let authority = words.next().ok_or(())?;
    let (host, port) = authority.rsplit_once(':').ok_or(())?;
    let port = port.parse::<u16>().map_err(|_| ())?;
    let host = host.trim_matches(['[', ']']).to_owned();
    asked.lock().unwrap().push((host.clone(), port));

    let offered = lines
        .find_map(|line| line.strip_prefix("Proxy-Authorization: Basic "))
        .map(unbase64);
    if let Some(pair) = &offered {
        shown.lock().unwrap().push(pair.clone());
    }
    match (&insist, &offered) {
        (Some(wanted), Some(given)) if *wanted == given => {}
        (Some(_), _) => {
            client
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await
                .map_err(|_| ())?;
            return Err(());
        }
        (None, _) => {}
    }
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .map_err(|_| ())?;
    TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|_| ())
}

/// What the client put in a Basic header, back to the username and password.
fn unbase64(code: &str) -> (String, String) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let values: Vec<u8> = code
        .bytes()
        .filter_map(|byte| {
            ALPHABET
                .iter()
                .position(|unit| *unit == byte)
                .map(|at| at as u8)
        })
        .collect();
    let mut bytes = Vec::new();
    for four in values.chunks(4) {
        let at = |index: usize| four.get(index).copied().unwrap_or(0);
        bytes.push((at(0) << 2) | (at(1) >> 4));
        if four.len() > 2 {
            bytes.push((at(1) << 4) | (at(2) >> 2));
        }
        if four.len() > 3 {
            bytes.push((at(2) << 6) | at(3));
        }
    }
    let text = String::from_utf8(bytes).unwrap();
    let (user, password) = text.split_once(':').unwrap();
    (user.to_owned(), password.to_owned())
}

#[tokio::test]
async fn a_socks5_proxy_is_asked_for_the_relay_by_name_and_carries_the_session() {
    let relay = a_relay_sending(OnSend::Status(StatusCode::Forwarded)).await;
    let proxy = FakeProxy::start(ProxyKind::Socks5, None).await;
    let token = "0123456789abcdef0123456789abcdef";
    let options = options()
        .with_access_token(token.to_owned())
        .with_proxy(proxy.as_told(None));
    let transport = WebSocketTransport::connect(
        &named(&relay, "localhost"),
        &identity(1),
        accepting(),
        options,
    )
    .await
    .unwrap();

    // The relay by its name, which it is the proxy's part to resolve, and
    // nothing by way of a login.
    assert_eq!(
        proxy.asked(),
        vec![("localhost".to_owned(), port_of(&relay))]
    );
    assert!(proxy.shown().is_empty());

    // What the proxy carries is what would have gone to the relay: the token
    // is in the relay's request, and nowhere else.
    assert_eq!(
        relay.observed().authorization.as_deref(),
        Some("Bearer 0123456789abcdef0123456789abcdef")
    );
    assert_eq!(
        transport.send(id(), &body(16)).await,
        Ok(SendStatus::Forwarded)
    );
    relay.send_binary(data_frame(&body(32))).await;
    assert_eq!(transport.recv().await, Ok(body(32)));
    drop(transport);
    relay.wait_closed().await;
}

#[tokio::test]
async fn a_socks5_proxy_that_needs_a_login_is_given_it() {
    let proxy = FakeProxy::start(ProxyKind::Socks5, Some((USER, SECRET))).await;
    let login = Login::new(USER, SECRET).unwrap();
    let (relay, transport, _) = ScriptedRelay::accepted(
        options().with_proxy(proxy.as_told(Some(login))),
        OnSend::Ignore,
    )
    .await;
    assert_eq!(proxy.shown(), vec![(USER.to_owned(), SECRET.to_owned())]);
    assert_eq!(
        proxy.asked(),
        vec![("127.0.0.1".to_owned(), port_of(&relay))]
    );
    // The relay's request has nothing of the login in it.
    assert_eq!(relay.observed().authorization, None);
    drop(transport);
    relay.wait_closed().await;
}

#[tokio::test]
async fn an_http_proxy_is_asked_with_connect_and_shown_the_login_as_basic() {
    let proxy = FakeProxy::start(ProxyKind::Http, Some((USER, SECRET))).await;
    let login = Login::new(USER, SECRET).unwrap();
    let (relay, transport, _) = ScriptedRelay::accepted(
        options().with_proxy(proxy.as_told(Some(login))),
        OnSend::Ignore,
    )
    .await;
    assert_eq!(
        proxy.asked(),
        vec![("127.0.0.1".to_owned(), port_of(&relay))]
    );
    assert_eq!(proxy.shown(), vec![(USER.to_owned(), SECRET.to_owned())]);
    assert_eq!(relay.observed().authorization, None);
    drop(transport);
    relay.wait_closed().await;
}

#[tokio::test]
async fn a_proxy_that_refuses_the_login_is_a_matter_of_settings() {
    let refused = "the proxy refused the username and password";
    for kind in [ProxyKind::Socks5, ProxyKind::Http] {
        let proxy = FakeProxy::start(kind, Some((USER, SECRET))).await;
        let relay = a_relay().await;
        let wrong = Login::new(USER, "not-it").unwrap();
        let error = relay
            .connect_error(
                options().with_proxy(proxy.as_told(Some(wrong))),
                accepting(),
            )
            .await;
        assert_eq!(
            error,
            Error::Proxy {
                what: refused.to_owned(),
                refused: true
            },
            "{kind:?}"
        );
        assert_eq!(error.to_string(), format!("could not connect: {refused}"));
        // The proxy was shown the wrong one; the relay saw nothing at all.
        assert_eq!(proxy.shown(), vec![(USER.to_owned(), "not-it".to_owned())]);
        assert_eq!(relay.observed().path, "");
    }
}

#[tokio::test]
async fn a_proxy_that_asks_for_a_login_none_was_given_is_a_matter_of_settings() {
    let wanted = "the proxy asked for a username and password";
    for kind in [ProxyKind::Socks5, ProxyKind::Http] {
        let proxy = FakeProxy::start(kind, Some((USER, SECRET))).await;
        let relay = a_relay().await;
        let error = relay
            .connect_error(options().with_proxy(proxy.as_told(None)), accepting())
            .await;
        assert_eq!(
            error,
            Error::Proxy {
                what: wanted.to_owned(),
                refused: true
            },
            "{kind:?}"
        );
        assert!(proxy.shown().is_empty());
        assert_eq!(relay.observed().path, "");
    }
}

#[tokio::test]
async fn a_proxy_that_cannot_reach_the_relay_says_so_and_that_may_change() {
    // The proxy is allowed to say no to this relay: RFC 1928's "connection refused".
    let proxy = FakeProxy::start(ProxyKind::Socks5, None).await;
    proxy.refusing(0x05).await;
    let relay = a_relay().await;
    let error = relay
        .connect_error(options().with_proxy(proxy.as_told(None)), accepting())
        .await;
    assert_eq!(
        error,
        Error::Proxy {
            what: "the relay refused the proxy's connection".to_owned(),
            refused: false
        }
    );
    // It was asked properly first.
    assert_eq!(
        proxy.asked(),
        vec![("127.0.0.1".to_owned(), port_of(&relay))]
    );
    assert_eq!(relay.observed().path, "");
}

#[tokio::test]
async fn a_proxy_whose_rules_forbid_the_relay_is_a_matter_of_settings() {
    let proxy = FakeProxy::start(ProxyKind::Socks5, None).await;
    proxy.refusing(0x02).await;
    let relay = a_relay().await;
    let error = relay
        .connect_error(options().with_proxy(proxy.as_told(None)), accepting())
        .await;
    assert_eq!(
        error,
        Error::Proxy {
            what: "the proxy's rules do not allow connecting to the relay".to_owned(),
            refused: true
        }
    );
}

#[tokio::test]
async fn a_proxy_that_is_not_there_cannot_be_reached_and_that_may_change() {
    // Bind, then release, a port: nothing listens on it any more.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let relay = a_relay().await;
    let nowhere = Proxy::new(ProxyKind::Socks5, "127.0.0.1", port, None).unwrap();
    let error = relay
        .connect_error(options().with_proxy(nowhere), accepting())
        .await;
    assert!(
        matches!(
            &error,
            Error::Proxy { what, refused: false }
                if what.contains("cannot be reached") && what.contains(&format!("socks5://127.0.0.1:{port}"))
        ),
        "got {error}"
    );
    assert_eq!(relay.observed().path, "");
}

#[tokio::test]
async fn a_proxy_that_never_answers_is_given_up_on_in_time() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    // A port that accepts, and then says nothing.
    let held = tokio::spawn(async move {
        let (_taken, _) = silent.accept().await.unwrap();
        std::future::pending::<()>().await;
    });
    let relay = a_relay().await;
    let proxy = Proxy::new(ProxyKind::Socks5, "127.0.0.1", port, None).unwrap();
    let options = ConnectOptions {
        connect_timeout: Duration::from_millis(300),
        ..options().with_proxy(proxy)
    };
    assert_eq!(
        relay.connect_error(options, accepting()).await,
        Error::Timeout
    );
    held.abort();
}

#[tokio::test]
async fn something_that_is_not_a_socks5_proxy_is_a_matter_of_settings() {
    // Answers an HTTP error line to whatever it is given, which is what an
    // HTTP proxy does with a SOCKS greeting.
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = other.local_addr().unwrap().port();
    let said = tokio::spawn(async move {
        let (mut said, _) = other.accept().await.unwrap();
        let _ = take(&mut said, 3).await;
        let _ = said.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
    });
    let relay = a_relay().await;
    let proxy = Proxy::new(ProxyKind::Socks5, "127.0.0.1", port, None).unwrap();
    let error = relay
        .connect_error(options().with_proxy(proxy), accepting())
        .await;
    assert_eq!(
        error,
        Error::Proxy {
            what: "the proxy does not speak SOCKS5".to_owned(),
            refused: true
        }
    );
    said.await.unwrap();
}

#[tokio::test]
async fn a_socks5_proxy_that_is_told_of_as_http_goes_silent_and_that_may_change() {
    let proxy = FakeProxy::start(ProxyKind::Socks5, None).await;
    let told = Proxy::new(ProxyKind::Http, "127.0.0.1", proxy.port, None).unwrap();
    let relay = a_relay().await;
    let error = relay
        .connect_error(options().with_proxy(told), accepting())
        .await;
    let silent = "the proxy stopped answering while the tunnel was being set up";
    assert_eq!(
        error,
        Error::Proxy {
            what: silent.to_owned(),
            refused: false
        }
    );
    assert_eq!(error.to_string(), format!("could not connect: {silent}"));
}
