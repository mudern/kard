//! The WebSocket client, the only [`Transport`] implementation.
//!
//! One connection, two tasks. The writer drains a bounded queue of frames onto
//! the socket. The reader matches STATUS frames to outstanding SENDs and puts
//! DATA frames into a bounded queue for the application; when that queue is
//! full it stops reading, which is the only backpressure the transport has.
//! Both tasks end together: whichever notices that the connection is over
//! records why, and every caller waiting on the connection sees that reason.
//!
//! Every method takes `&self`. A connection is normally receiving while sends
//! are waiting for their status, and exclusive borrows would not allow both.
//!
//! A third task asks whether the relay is still there whenever the connection
//! has been silent for a while, and ends it when the answer does not come: an
//! open connection proves nothing on its own.
//!
//! The transport never holds a private key. It hands the relay's nonce, tied to
//! the endpoint the caller configured, to a signing callback and sends back
//! whatever proof that callback returns.
//!
//! The socket the WebSocket runs on is reached straight, or through a
//! [`Proxy`]: then the proxy is asked for a tunnel by the relay's name, and
//! TLS and everything above it are no different from a direct connection.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use kard_core::{
    BIND_SIGNATURE_LEN, BindChallenge, BindProof, CHALLENGE_NONCE_LEN, IdentityId,
    PUBLIC_IDENTITY_LEN, PublicIdentity, RelayEndpoint, parse_packet,
};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::{Error as SocketError, ProtocolError};
use tokio_tungstenite::tungstenite::http::{HeaderValue, Request};
use tokio_tungstenite::tungstenite::protocol::frame::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, client_async_tls_with_config};
use zeroize::Zeroizing;

use crate::access::check_access_token;
use crate::error::Error;
use crate::frame::{Frame, MAX_FRAME_LEN, SUBPROTOCOL, StatusCode};
use crate::proxy::{Proxy, tunnel};
use crate::transport::{SendStatus, Transport};

/// Outstanding SENDs on one connection ("客户端未完成 SEND").
const MAX_PENDING: usize = 16;
/// Packets buffered for the application ("客户端入站队列"). Each is at most
/// one 16 KiB packet, so the queue holds at most 16 frames: 256 KiB and 16
/// bytes of frame headers.
const INBOUND_QUEUE: usize = 16;
/// How long [`Transport::close`] waits for the close frame to be written.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
/// Silence that makes the client ask whether the relay is still there, and
/// how long that question may go unanswered. An open connection proves
/// nothing on its own: a path can drop without a word, and nothing but an
/// answer from the far end says otherwise.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const KEEPALIVE_WAIT: Duration = Duration::from_secs(10);
/// Longest part of a relay's close reason that is ever kept.
const MAX_REASON_LEN: usize = 64;

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
type Reader = SplitStream<Socket>;
type Writer = SplitSink<Socket, Message>;

/// Timeouts of one connection, how it is kept honest, and the proxy it goes
/// through. The timeouts are the relay's own limits.
#[derive(Clone)]
pub struct ConnectOptions {
    access_token: Option<Zeroizing<String>>,
    proxy: Option<Proxy>,
    connect_timeout: Duration,
    auth_timeout: Duration,
    send_timeout: Duration,
    keepalive_idle: Duration,
    keepalive_wait: Duration,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            access_token: None,
            proxy: None,
            // TCP and TLS must be established within the authentication
            // timeout, because the relay's clock starts when it accepts.
            connect_timeout: Duration::from_secs(5),
            // The relay closes a connection that has not authenticated after
            // 5 s. The client gives it the same time. Its budget starts no
            // earlier than the relay's, so a slow relay is normally reported
            // with the relay's own close reason instead of a local timeout.
            auth_timeout: Duration::from_secs(5),
            send_timeout: Duration::from_secs(5),
            keepalive_idle: KEEPALIVE_IDLE,
            keepalive_wait: KEEPALIVE_WAIT,
        }
    }
}

impl ConnectOptions {
    /// Presents `token` in the `Authorization` header of the upgrade request,
    /// for a relay configured to require one. See [`crate::access`].
    pub fn with_access_token(self, token: String) -> Self {
        Self {
            access_token: Some(Zeroizing::new(token)),
            ..self
        }
    }

    /// Runs the connection through `proxy` ([`crate::proxy`]). The relay is
    /// handed to the proxy by name and resolved there; TLS still runs from
    /// this client to the relay.
    pub fn with_proxy(self, proxy: Proxy) -> Self {
        Self {
            proxy: Some(proxy),
            ..self
        }
    }
}

/// What the writer task is asked to put on the socket.
enum Command {
    Frame(Vec<u8>),
    /// The keep-alive's question. The WebSocket layer alone deals with the
    /// answer.
    Ping,
    Close,
}

/// A frame the relay may send, with its payload copied out of the WebSocket
/// buffer. Frames only a client may send are refused by [`next_from_relay`].
enum FromRelay {
    Challenge([u8; CHALLENGE_NONCE_LEN]),
    AuthOk,
    Status { request_id: u64, status: StatusCode },
    Packet(Vec<u8>),
}

/// State shared by the transport handle and its three tasks.
struct Shared {
    state: Mutex<Connection>,
    /// Set to `true` once, when the connection is over for any reason.
    ended: watch::Sender<bool>,
    /// When the relay was last heard from. Anything it sends counts.
    heard: watch::Sender<Instant>,
    /// How many SENDs have gone without a status in time. The keep-alive asks
    /// at once whenever it changes.
    unanswered: watch::Sender<u64>,
}

struct Connection {
    end: Option<Error>,
    next_request_id: u64,
    pending: HashMap<u64, oneshot::Sender<StatusCode>>,
}

impl Shared {
    fn new() -> Self {
        Self {
            state: Mutex::new(Connection {
                end: None,
                next_request_id: 0,
                pending: HashMap::with_capacity(MAX_PENDING),
            }),
            ended: watch::Sender::new(false),
            heard: watch::Sender::new(Instant::now()),
            unanswered: watch::Sender::new(0),
        }
    }

    /// The relay said something, so it is still there.
    fn heard(&self) {
        self.heard.send_replace(Instant::now());
    }

    /// A SEND got no status in time. Whether the relay is still there is
    /// then worth asking at once.
    fn unanswered(&self) {
        self.unanswered.send_modify(|count| *count += 1);
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        // The lock is only ever held for a few statements that cannot fail.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn subscribe(&self) -> watch::Receiver<bool> {
        self.ended.subscribe()
    }

    fn is_ended(&self) -> bool {
        self.lock().end.is_some()
    }

    fn end_reason(&self) -> Error {
        self.lock().end.clone().unwrap_or(Error::Disconnected)
    }

    /// Records why the connection is over. The first reason wins; later
    /// callers have only noticed the same event from another task.
    fn end(&self, error: Error) {
        let mut connection = self.lock();
        if connection.end.is_some() {
            return;
        }
        connection.end = Some(error);
        // Dropping the senders wakes every outstanding send with an error.
        connection.pending.clear();
        drop(connection);
        let _ = self.ended.send(true);
    }

    /// Reserves a request id for a new SEND and files `sender` as the place
    /// its STATUS goes.
    fn register(&self, sender: oneshot::Sender<StatusCode>) -> Result<u64, Error> {
        let mut connection = self.lock();
        if let Some(end) = &connection.end {
            return Err(end.clone());
        }
        let request_id = connection.next_request_id;
        // Ids are never reused on a connection; the last one retires it.
        let Some(next) = request_id.checked_add(1) else {
            drop(connection);
            self.end(Error::Disconnected);
            return Err(Error::Disconnected);
        };
        connection.next_request_id = next;
        connection.pending.insert(request_id, sender);
        Ok(request_id)
    }

    /// Delivers a STATUS. `false` means the relay answered a request this
    /// client never made.
    fn resolve(&self, request_id: u64, status: StatusCode) -> bool {
        let mut connection = self.lock();
        if connection.end.is_some() || request_id >= connection.next_request_id {
            return false;
        }
        // An id that already got its status, or timed out, is simply not
        // filed any more; a late or repeated answer is ignored.
        if let Some(sender) = connection.pending.remove(&request_id) {
            let _ = sender.send(status);
        }
        true
    }

    fn cancel(&self, request_id: u64) {
        self.lock().pending.remove(&request_id);
    }
}

/// Removes its entry from the pending map when dropped, so that a `send`
/// future the caller abandons cannot leave an entry behind.
struct Pending {
    shared: Arc<Shared>,
    request_id: Option<u64>,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(request_id) = self.request_id.take() {
            self.shared.cancel(request_id);
        }
    }
}

/// A connection to one relay. `Send` and `Sync`, so it may be shared between
/// tasks; every method takes `&self`.
pub struct WebSocketTransport {
    outbound: mpsc::Sender<Command>,
    inbound: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    pending: Arc<Semaphore>,
    shared: Arc<Shared>,
    send_timeout: Duration,
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
    keeper: JoinHandle<()>,
}

impl WebSocketTransport {
    /// Connects to `endpoint` and authenticates as `public`.
    ///
    /// The handshake is `HELLO → CHALLENGE → AUTH → AUTH_OK`. The transport
    /// builds the challenge from the relay's nonce and `endpoint` and passes it
    /// to `signer`; nothing else the relay sends reaches the callback. If
    /// `signer` fails, AUTH is never sent and the connection is dropped.
    ///
    /// Needs a tokio runtime with IO and time enabled.
    pub async fn connect(
        endpoint: &RelayEndpoint,
        public: &PublicIdentity,
        signer: impl FnOnce(&BindChallenge) -> Result<BindProof, kard_core::Error>,
        options: ConnectOptions,
    ) -> Result<Self, Error> {
        let access_token = options.access_token.as_ref().map(|token| token.as_str());
        if let Some(token) = access_token {
            check_access_token(token)?;
        }
        let request = build_request(endpoint, access_token)?;
        let (host, port) = target(&request)?;
        // Nothing larger than the largest legal frame is ever read or written.
        let limits = WebSocketConfig::default()
            .max_message_size(Some(MAX_FRAME_LEN))
            .max_frame_size(Some(MAX_FRAME_LEN));
        let proxy = options.proxy.clone();
        // One budget for reaching the relay, or a proxy with a tunnel to it,
        // and for TLS and the upgrade on top of that.
        let (socket, response) = timeout(options.connect_timeout, async move {
            let socket = match &proxy {
                Some(proxy) => tunnel(proxy, &host, port).await?,
                None => TcpStream::connect((host.as_str(), port))
                    .await
                    .map_err(|error| connect_error(SocketError::Io(error)))?,
            };
            client_async_tls_with_config(request, socket, Some(limits), None)
                .await
                .map_err(connect_error)
        })
        .await
        .map_err(|_| Error::Timeout)??;
        // The WebSocket library already refuses a relay that answers with a
        // different or no subprotocol. The check is repeated because the
        // subprotocol is what says "this speaks kard".
        let selected = response
            .headers()
            .get("Sec-WebSocket-Protocol")
            .and_then(|value| value.to_str().ok());
        if selected != Some(SUBPROTOCOL) {
            return Err(Error::Protocol(
                "relay did not select subprotocol kard-relay.v1",
            ));
        }

        let (mut writer, mut reader) = socket.split();
        let handshake = authenticate(&mut writer, &mut reader, endpoint, public, signer);
        timeout(options.auth_timeout, handshake)
            .await
            .map_err(|_| Error::Timeout)??;

        // The queue has one slot per outstanding SEND, plus one that stays
        // free for the Close command: a SEND occupies a slot only while it is
        // outstanding, and at most `MAX_PENDING` are.
        let (outbound, queue) = mpsc::channel(MAX_PENDING + 1);
        let (inbound, packets) = mpsc::channel(INBOUND_QUEUE);
        let shared = Arc::new(Shared::new());
        let reader = tokio::spawn(read_loop(reader, Arc::clone(&shared), inbound));
        let writer = tokio::spawn(write_loop(writer, queue, Arc::clone(&shared)));
        let keeper = tokio::spawn(keepalive_loop(
            Arc::clone(&shared),
            outbound.clone(),
            options.keepalive_idle,
            options.keepalive_wait,
        ));
        Ok(Self {
            outbound,
            inbound: AsyncMutex::new(packets),
            pending: Arc::new(Semaphore::new(MAX_PENDING)),
            shared,
            send_timeout: options.send_timeout,
            reader,
            writer,
            keeper,
        })
    }
}

impl Transport for WebSocketTransport {
    async fn send(&self, destination: IdentityId, packet: &[u8]) -> Result<SendStatus, Error> {
        let parsed = parse_packet(packet).map_err(Error::Core)?;
        if parsed.destination != destination.as_bytes() {
            // The relay routes by the packet's own destination. A second,
            // different address could only be a caller's mistake.
            return Err(Error::Core(kard_core::Error::Malformed));
        }
        let permit = self
            .pending
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Busy)?;
        let (sender, receiver) = oneshot::channel();
        let request_id = self.shared.register(sender)?;
        let pending = Pending {
            shared: Arc::clone(&self.shared),
            request_id: Some(request_id),
        };

        let mut frame = Vec::with_capacity(1 + 8 + packet.len());
        Frame::Send { request_id, packet }.encode(&mut frame);
        if let Err(error) = self.outbound.try_send(Command::Frame(frame)) {
            drop(pending);
            return Err(match error {
                mpsc::error::TrySendError::Full(_) => Error::Busy,
                mpsc::error::TrySendError::Closed(_) => self.shared.end_reason(),
            });
        }

        let outcome = timeout(self.send_timeout, receiver).await;
        drop(pending);
        drop(permit);
        match outcome {
            Ok(Ok(status)) => Ok(status.into()),
            // The connection ended while this SEND was outstanding.
            Ok(Err(_)) => Err(self.shared.end_reason()),
            // No status within the timeout. The relay may still have
            // forwarded the packet, so the honest answer is "unknown". Whether
            // it is still there at all is asked at once.
            Err(_) => {
                self.shared.unanswered();
                Ok(SendStatus::Unknown)
            }
        }
    }

    async fn recv(&self) -> Result<Vec<u8>, Error> {
        // The lock only keeps two `recv` calls from racing each other.
        self.inbound
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| self.shared.end_reason())
    }

    async fn close(&self) -> Result<(), Error> {
        // Subscribe first, so that the writer finishing cannot be missed.
        let mut ended = self.shared.subscribe();
        if !self.shared.is_ended() {
            // Best effort. If the queue is full the writer is stuck on a relay
            // that stopped reading, and dropping the socket is as good.
            let _ = self.outbound.try_send(Command::Close);
            let _ = timeout(CLOSE_TIMEOUT, ended.changed()).await;
            self.reader.abort();
            self.shared.end(Error::Disconnected);
        }
        Ok(())
    }
}

impl Drop for WebSocketTransport {
    fn drop(&mut self) {
        // Dropping the handle closes the socket: the tasks own its two halves.
        // The keep-alive holds no half, so it is stopped here.
        self.reader.abort();
        self.writer.abort();
        self.keeper.abort();
    }
}

async fn authenticate(
    writer: &mut Writer,
    reader: &mut Reader,
    endpoint: &RelayEndpoint,
    public: &PublicIdentity,
    signer: impl FnOnce(&BindChallenge) -> Result<BindProof, kard_core::Error>,
) -> Result<(), Error> {
    let mut frame = Vec::with_capacity(1 + PUBLIC_IDENTITY_LEN);
    Frame::Hello(public.clone()).encode(&mut frame);
    writer
        .send(Message::Binary(frame.into()))
        .await
        .map_err(socket_error)?;

    let nonce = match next_from_relay(reader).await? {
        FromRelay::Challenge(nonce) => nonce,
        _ => return Err(Error::Protocol("expected CHALLENGE")),
    };
    // The endpoint is the caller's configuration. The relay's CHALLENGE
    // carries nothing but the nonce, and that is all it can influence.
    let challenge = BindChallenge::new(endpoint.clone(), nonce);
    let proof = signer(&challenge).map_err(Error::Auth)?;
    let mut frame = Vec::with_capacity(1 + BIND_SIGNATURE_LEN);
    Frame::Auth(proof).encode(&mut frame);
    writer
        .send(Message::Binary(frame.into()))
        .await
        .map_err(socket_error)?;

    match next_from_relay(reader).await? {
        FromRelay::AuthOk => Ok(()),
        _ => Err(Error::Protocol("expected AUTH_OK")),
    }
}

/// Reads the next WebSocket message. `Ok(None)` is a Ping or a Pong: the
/// WebSocket layer answers the one, and the other says no more than that the
/// relay is still there. Anything but a binary message or a close is an error.
async fn next_message(reader: &mut Reader) -> Result<Option<Vec<u8>>, Error> {
    match reader
        .next()
        .await
        .ok_or(Error::Disconnected)?
        .map_err(socket_error)?
    {
        Message::Binary(bytes) => Ok(Some(bytes.to_vec())),
        Message::Close(frame) => Err(close_error(frame.as_ref())),
        Message::Ping(_) | Message::Pong(_) => Ok(None),
        Message::Text(_) | Message::Frame(_) => {
            Err(Error::Protocol("unexpected WebSocket message"))
        }
    }
}

/// Turns a data message into a frame the relay may legitimately send.
fn relay_frame(bytes: Vec<u8>) -> Result<FromRelay, Error> {
    match Frame::decode(&bytes) {
        Ok(Frame::Challenge(nonce)) => Ok(FromRelay::Challenge(nonce)),
        Ok(Frame::AuthOk) => Ok(FromRelay::AuthOk),
        Ok(Frame::Status { request_id, status }) => Ok(FromRelay::Status { request_id, status }),
        Ok(Frame::Data(packet)) => Ok(FromRelay::Packet(packet.to_vec())),
        // HELLO, AUTH and SEND are client-to-relay frames.
        Ok(_) => Err(Error::Protocol("unexpected frame")),
        Err(error) => Err(error),
    }
}

/// The next data message from the relay, as such a frame. For the handshake,
/// where a Ping or a Pong is of no interest.
async fn next_from_relay(reader: &mut Reader) -> Result<FromRelay, Error> {
    loop {
        if let Some(bytes) = next_message(reader).await? {
            return relay_frame(bytes);
        }
    }
}

/// The reader task. Runs until the connection is over.
async fn read_loop(mut reader: Reader, shared: Arc<Shared>, inbound: mpsc::Sender<Vec<u8>>) {
    let mut ended = shared.subscribe();
    // A packet that is decoded but has no room in the application's queue
    // yet. While it waits, the socket is not read.
    let mut waiting: Option<Vec<u8>> = None;
    while !shared.is_ended() {
        tokio::select! {
            biased;
            _ = ended.changed() => break,
            slot = inbound.reserve(), if waiting.is_some() => match slot {
                Ok(slot) => {
                    if let Some(packet) = waiting.take() {
                        slot.send(packet);
                    }
                }
                // The transport handle is gone.
                Err(_) => break,
            },
            received = next_message(&mut reader), if waiting.is_none() => match received {
                Ok(message) => {
                    // Anything at all says the relay is still there.
                    shared.heard();
                    match message.map(relay_frame) {
                        Some(Ok(FromRelay::Status {
                            request_id,
                            status,
                        })) => {
                            if !shared.resolve(request_id, status) {
                                shared.end(Error::Protocol("status for an unknown request"));
                                break;
                            }
                        }
                        Some(Ok(FromRelay::Packet(packet))) => waiting = Some(packet),
                        Some(Ok(_)) => {
                            shared.end(Error::Protocol("unexpected frame"));
                            break;
                        }
                        None => {}
                        Some(Err(error)) => {
                            shared.end(error);
                            break;
                        }
                    }
                }
                Err(error) => {
                    shared.end(error);
                    break;
                }
            },
        }
    }
}

/// The writer task. Runs until the connection is over or a Close is queued.
async fn write_loop(mut writer: Writer, mut queue: mpsc::Receiver<Command>, shared: Arc<Shared>) {
    let mut ended = shared.subscribe();
    while !shared.is_ended() {
        tokio::select! {
            biased;
            _ = ended.changed() => break,
            command = queue.recv() => match command {
                Some(Command::Frame(bytes)) => {
                    // `send` flushes, so at most one frame is ever buffered
                    // here and a slow relay stops this task instead of
                    // growing a buffer.
                    if let Err(error) = writer.send(Message::Binary(bytes.into())).await {
                        shared.end(socket_error(error));
                        break;
                    }
                }
                Some(Command::Ping) => {
                    if let Err(error) = writer.send(Message::Ping(Vec::new().into())).await {
                        shared.end(socket_error(error));
                        break;
                    }
                }
                Some(Command::Close) => {
                    // A normal closure. The relay's own close frame is not
                    // waited for.
                    let _ = writer.send(Message::Close(None)).await;
                    let _ = writer.close().await;
                    shared.end(Error::Disconnected);
                    break;
                }
                // The transport handle is gone.
                None => break,
            },
        }
    }
}

/// Asks whether the relay is still there once nothing has come from it for
/// `idle`, and ends the connection when `wait` then passes in silence. A SEND
/// that got no status has the same question asked at once.
///
/// The question is a WebSocket Ping, answered below the relay's application.
/// Anything else the relay says answers it just as well. While the reader is
/// holding a packet for an application that does not `recv`, nothing is read,
/// and that silence counts too.
async fn keepalive_loop(
    shared: Arc<Shared>,
    outbound: mpsc::Sender<Command>,
    idle: Duration,
    wait: Duration,
) {
    let mut heard = shared.heard.subscribe();
    let mut unanswered = shared.unanswered.subscribe();
    let mut ended = shared.subscribe();
    // While a question is out: when it was asked.
    let mut asked_at: Option<Instant> = None;
    let ask = || outbound.try_send(Command::Ping).is_ok();
    loop {
        let last_heard = *heard.borrow_and_update();
        let until = asked_at.map_or(last_heard + idle, |at| at + wait);
        tokio::select! {
            biased;
            _ = ended.changed() => return,
            // Whatever it said, the relay is there.
            _ = heard.changed() => asked_at = None,
            _ = unanswered.changed() => {
                if asked_at.is_none() {
                    // The writer is gone, or busy closing: nothing left to ask.
                    if !ask() {
                        return;
                    }
                    asked_at = Some(Instant::now());
                }
            }
            _ = tokio::time::sleep_until(until) => {
                if asked_at.is_some() {
                    shared.end(Error::Silent);
                    return;
                }
                if !ask() {
                    return;
                }
                asked_at = Some(Instant::now());
            }
        }
    }
}

fn build_request(
    endpoint: &RelayEndpoint,
    access_token: Option<&str>,
) -> Result<Request<()>, Error> {
    let mut request = endpoint
        .as_str()
        .into_client_request()
        .map_err(connect_error)?;
    let headers = request.headers_mut();
    headers.insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    if let Some(token) = access_token {
        let value = Zeroizing::new(format!("Bearer {token}"));
        // `check_access_token` has already limited the token to characters
        // that a header value accepts.
        let header =
            HeaderValue::from_str(&value).map_err(|_| Error::Protocol("invalid access token"))?;
        headers.insert("Authorization", header);
    }
    Ok(request)
}

/// Where the relay is, as its address says: a name or an IP address without
/// brackets, and a port. Both are what a proxy is asked to connect to.
fn target(request: &Request<()>) -> Result<(String, u16), Error> {
    let uri = request.uri();
    let host = uri.host().unwrap_or("");
    let port = uri.port_u16().or_else(|| match uri.scheme_str() {
        Some("wss") => Some(443),
        Some("ws") => Some(80),
        _ => None,
    });
    match port {
        Some(port) if !host.is_empty() => Ok((host.trim_matches(['[', ']']).to_owned(), port)),
        _ => Err(Error::Connect {
            what: "the relay's address has no host or port".to_owned(),
            status: None,
        }),
    }
}

/// Why a connect attempt failed.
///
/// Unlike the errors after the handshake, this one keeps the library's text,
/// because the user has to act on it: unknown host, untrusted certificate,
/// HTTP 401. No WebSocket library error carries request headers, so the
/// access token cannot come out through it. What is kept is still reduced to
/// printable ASCII.
fn connect_error(error: SocketError) -> Error {
    let (what, status) = match &error {
        SocketError::Http(response) => (
            format!("HTTP {}", response.status()),
            Some(response.status().as_u16()),
        ),
        _ => (printable(&error.to_string(), 160), None),
    };
    Error::Connect { what, status }
}

/// Why an established connection failed. Nothing here is shown to anyone, so
/// the library's text is not kept.
fn socket_error(error: SocketError) -> Error {
    match error {
        SocketError::Capacity(_) => Error::Protocol("frame too large"),
        // The usual way a connection ends from afar: the socket closes and
        // no close frame ever comes.
        SocketError::Protocol(ProtocolError::ResetWithoutClosingHandshake) => Error::Disconnected,
        SocketError::Protocol(_) | SocketError::AttackAttempt | SocketError::Utf8(_) => {
            Error::Protocol("WebSocket protocol error")
        }
        SocketError::ConnectionClosed
        | SocketError::AlreadyClosed
        | SocketError::Io(_)
        | SocketError::Tls(_)
        | SocketError::WriteBufferFull(_)
        | SocketError::Url(_)
        | SocketError::Http(_)
        | SocketError::HttpFormat(_) => Error::Disconnected,
    }
}

/// Reduces text that came from a peer to something safe to relay to a user:
/// at most `max_len` characters, each printable ASCII.
pub(crate) fn printable(text: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max_len));
    for character in text.chars() {
        if out.len() == max_len {
            break;
        }
        out.push(if (' '..='~').contains(&character) {
            character
        } else {
            '?'
        });
    }
    out
}

fn close_error(frame: Option<&CloseFrame>) -> Error {
    match frame {
        // A close frame without a status code. 1005 is the value reserved for
        // exactly that case.
        None => Error::Closed {
            code: 1005,
            reason: String::new(),
        },
        Some(frame) => Error::Closed {
            code: u16::from(frame.code),
            // The reason is the relay's text. It is cut and reduced to
            // printable ASCII before any terminal sees it.
            reason: printable(frame.reason.as_str(), MAX_REASON_LEN),
        },
    }
}

#[cfg(test)]
#[path = "ws_tests.rs"]
mod tests;
