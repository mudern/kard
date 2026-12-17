//! The Cloudflare Worker and its Durable Object.
//!
//! This is the whole platform layer: it turns what happens on a connection
//! into router calls and nothing else. Everything it does is synchronous
//! inside an event, so no borrow is ever held across an `await`.
//!
//! Nothing here logs. The relay never writes a message, a ciphertext, a
//! public key or an access token anywhere, not even on failure.

use std::cell::RefCell;
use std::rc::{Rc, Weak};
use std::time::Duration;

use kard_core::{CHALLENGE_NONCE_LEN, RelayEndpoint};
use kard_transport::frame::{MAX_FRAME_LEN, SUBPROTOCOL, close_code};
// `wasm_bindgen` is named by the code that `#[durable_object]` expands to,
// so it has to be in scope here.
use worker::js_sys::{ArrayBuffer, Uint8Array};
use worker::wasm_bindgen::JsCast;
use worker::wasm_bindgen::closure::Closure;
use worker::wasm_bindgen::convert::FromWasmAbi;
use worker::web_sys::{BinaryType, CloseEvent, ErrorEvent, Event, EventTarget, MessageEvent};
use worker::{
    Context, Date, Delay, DurableObject, Env, ObjectNamespace, Request, Response, Result, State,
    WebSocket, WebSocketPair, durable_object, event, wasm_bindgen,
};

use crate::admission;
use crate::router::{Delivery, Link, Router};
use crate::{Limits, Millis, OBJECT_NAME};

/// The environment variable holding the endpoint the relay is reachable at.
/// Every client must have configured exactly this value.
const ENDPOINT_VAR: &str = "KARD_ENDPOINT";
/// The access token, for a private relay. Absent on an open one.
const TOKEN_NAME: &str = "KARD_ACCESS_TOKEN";
/// The Durable Object binding.
const OBJECT_BINDING: &str = "RELAY";

/// The relay stops putting more on a connection while the platform still
/// holds this many bytes for it. It is what stands in for the backpressure
/// the platform does not report otherwise.
const BUFFERED_LIMIT: u32 = 256 * 1024;

fn now() -> Millis {
    Millis(Date::now().as_millis())
}

/// The Worker's entry point: cheap admission, then the one Durable Object.
#[event(fetch)]
async fn main(request: Request, env: Env, _context: Context) -> Result<Response> {
    // Read for every upgrade, compared, and never written anywhere.
    let token = read_token(&env);
    let admitted = {
        let method = request.method();
        let path = request.path();
        let headers = request.headers();
        let header = |name: &str| headers.get(name).ok().flatten();
        let bearer = header("Authorization");
        let upgrade = admission::Upgrade {
            method: method.as_ref(),
            path: path.split('?').next().unwrap_or(""),
            websocket: header("Upgrade")
                .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
                && header("Connection")
                    .is_some_and(|value| value.to_ascii_lowercase().contains("upgrade")),
            subprotocols: header("Sec-WebSocket-Protocol")
                .map(|value| {
                    value
                        .split(',')
                        .map(|offered| offered.trim().to_owned())
                        .collect()
                })
                .unwrap_or_default(),
            authorization: bearer.as_deref(),
        };
        admission::admit(&upgrade, token.as_deref())
    };
    if let Err(refusal) = admitted {
        return Response::error(refusal.body(), refusal.status());
    }

    let namespace: ObjectNamespace = env.durable_object(OBJECT_BINDING)?;
    let stub = namespace.id_from_name(OBJECT_NAME)?.get_stub()?;
    stub.fetch_with_request(request).await
}

/// The relay's access token: a secret, or failing that a plain variable.
/// `None` on an open relay.
fn read_token(env: &Env) -> Option<String> {
    env.secret(TOKEN_NAME)
        .or_else(|_| env.var(TOKEN_NAME))
        .ok()
        .map(|binding| binding.to_string())
}

/// What the platform does for the router on a Worker.
struct WorkerLink;

impl Link for WorkerLink {
    type Socket = WebSocket;

    fn send(&mut self, socket: &WebSocket, frame: &[u8]) -> Delivery {
        // `bufferedAmount` is what the platform has taken but not yet put on
        // the wire. Once it passes the limit, the connection is reading too
        // slowly and the relay stops adding to it.
        let raw: &worker::web_sys::WebSocket = socket.as_ref();
        if raw.buffered_amount() > BUFFERED_LIMIT {
            return Delivery::Congested;
        }
        match socket.send_with_bytes(frame) {
            Ok(()) => Delivery::Sent,
            Err(_) => Delivery::Failed,
        }
    }

    fn close(&mut self, socket: &WebSocket, code: u16) {
        let _ = socket.close(Some(code), Some(close_code::reason(code)));
    }

    fn nonce(&mut self) -> Option<[u8; CHALLENGE_NONCE_LEN]> {
        let mut nonce = [0u8; CHALLENGE_NONCE_LEN];
        getrandom::fill(&mut nonce).ok().map(|()| nonce)
    }
}

/// What the Durable Object's events share.
struct Shared {
    /// `None` when the deployment is misconfigured, that is without a usable
    /// `KARD_ENDPOINT`. Nothing is accepted then: a relay that cannot check
    /// proofs must not take connections.
    router: Option<Router<WebSocket>>,
    link: WorkerLink,
}

impl Shared {
    /// A message from `socket`. Only a binary one within the frame limit is
    /// copied out for the router; anything else, text included, is what the
    /// router refuses as a frame it did not expect.
    ///
    /// A binary message is an `ArrayBuffer` because [`Relay::fetch`] says so
    /// before the socket is accepted. Left at its default the platform hands
    /// over a `Blob`, which can only be read through a promise.
    fn on_message(&mut self, socket: &WebSocket, event: &MessageEvent) {
        let bytes = event
            .data()
            .dyn_ref::<ArrayBuffer>()
            .filter(|buffer| buffer.byte_length() as usize <= MAX_FRAME_LEN)
            .map(|buffer| Uint8Array::new(buffer.as_ref()).to_vec());
        let Shared { router, link } = self;
        let Some(router) = router.as_mut() else {
            return;
        };
        let Some(id) = router.id_of(|other| other == socket) else {
            return;
        };
        if let Some(bytes) = bytes {
            router.on_frame(id, &bytes, now(), link);
        } else {
            router.on_text(id, link);
        }
    }

    /// The connection is over, however it ended.
    fn forget(&mut self, socket: &WebSocket) {
        if let Some(router) = self.router.as_mut() {
            let gone = router.id_of(|other| other == socket);
            if let Some(id) = gone {
                router.on_closed(id);
            }
        }
    }
}

/// The one Durable Object: every connection, every route, every limit.
#[durable_object]
pub struct Relay {
    state: State,
    shared: Rc<RefCell<Shared>>,
    /// One set for every connection. They reach the object through a weak
    /// reference, so they do not keep it alive.
    listeners: Listeners,
}

impl DurableObject for Relay {
    fn new(state: State, env: Env) -> Self {
        let endpoint = env
            .var(ENDPOINT_VAR)
            .ok()
            .and_then(|binding| RelayEndpoint::parse(&binding.to_string()).ok());
        let router = endpoint.map(|endpoint| Router::new(endpoint, Limits::DEFAULT, now()));
        let shared = Rc::new(RefCell::new(Shared {
            router,
            link: WorkerLink,
        }));
        Self {
            state,
            listeners: Listeners::for_object(Rc::downgrade(&shared)),
            shared,
        }
    }

    /// The request has passed admission. Make the WebSocket, or refuse cheaply.
    async fn fetch(&self, _request: Request) -> Result<Response> {
        let refusal = match &self.shared.borrow().router {
            None => Some("service unavailable"),
            Some(router) if router.is_full() => Some("service unavailable"),
            Some(_) => None,
        };
        if let Some(body) = refusal {
            return Response::error(body, 503);
        }

        let pair = WebSocketPair::new()?;
        // Binary frames as an `ArrayBuffer`, to be copied out where they
        // arrive. The platform's default is a `Blob`.
        pair.server
            .as_ref()
            .set_binary_type(BinaryType::Arraybuffer);
        // Before anything can arrive on the socket.
        self.listeners.attach(pair.server.as_ref())?;
        // The standard WebSocket API, not `State::accept_web_socket`. That one
        // lets the platform put this object out of memory while its
        // connections stay open, and every route lives only in memory: woken
        // for the next frame, a fresh object would know none of them and would
        // ignore it, with the client none the wiser. Accepted this way a
        // connection keeps the object in memory until the platform resets it,
        // which closes the connection, and that is what makes the client
        // connect again. A reset comes with new code, after at most the
        // platform's deferral of it.
        pair.server.accept()?;
        let opened = {
            let mut guard = self.shared.borrow_mut();
            let Shared { router, link } = &mut *guard;
            router
                .as_mut()
                .is_some_and(|router| router.open(pair.server.clone(), now(), link).is_some())
        };
        if opened {
            self.arm_timeout();
        }
        let mut response = Response::from_websocket(pair.client)?;
        response
            .headers_mut()
            .set("Sec-WebSocket-Protocol", SUBPROTOCOL)?;
        Ok(response)
    }
}

impl Relay {
    /// Closes whatever has not authenticated by the time the timeout is up.
    fn arm_timeout(&self) {
        let shared = Rc::clone(&self.shared);
        self.state.wait_until(async move {
            // A little past the deadline, never a little before it.
            let wait = Limits::DEFAULT.auth_timeout_millis + 250;
            Delay::from(Duration::from_millis(wait)).await;
            let mut guard = shared.borrow_mut();
            let Shared { router, link } = &mut *guard;
            if let Some(router) = router {
                router.expire(now(), link);
            }
        });
    }
}

/// How a connection reports what happens on it, in the standard WebSocket
/// API: listeners on the socket. One set is made per object and attached to
/// every socket.
struct Listeners {
    message: Closure<dyn FnMut(MessageEvent)>,
    close: Closure<dyn FnMut(CloseEvent)>,
    error: Closure<dyn FnMut(ErrorEvent)>,
}

impl Listeners {
    fn for_object(shared: Weak<RefCell<Shared>>) -> Self {
        Self {
            message: listen(&shared, Shared::on_message),
            close: listen(&shared, Self::on_close),
            error: listen(&shared, Self::on_error),
        }
    }

    /// Attaches them to `socket`, where they stay for the connection's life.
    fn attach(&self, socket: &worker::web_sys::WebSocket) -> Result<()> {
        let target: &EventTarget = socket.unchecked_ref();
        target
            .add_event_listener_with_callback("message", self.message.as_ref().unchecked_ref())?;
        target.add_event_listener_with_callback("close", self.close.as_ref().unchecked_ref())?;
        target.add_event_listener_with_callback("error", self.error.as_ref().unchecked_ref())?;
        Ok(())
    }

    fn on_close(shared: &mut Shared, socket: &WebSocket, _event: &CloseEvent) {
        shared.forget(socket);
    }

    fn on_error(shared: &mut Shared, socket: &WebSocket, _event: &ErrorEvent) {
        shared.forget(socket);
    }
}

/// One listener: it hands the event to `handle` on the object, if the object
/// still lives. Nothing is queued on the way.
fn listen<E: FromWasmAbi + JsCast + 'static>(
    shared: &Weak<RefCell<Shared>>,
    handle: fn(&mut Shared, &WebSocket, &E),
) -> Closure<dyn FnMut(E)> {
    let shared = Weak::clone(shared);
    Closure::wrap(Box::new(move |event: E| {
        let Some(shared) = shared.upgrade() else {
            return;
        };
        // Each event is delivered on its own to this one thread, and each is
        // handled to the end before the listener returns, so nothing else
        // holds the object meanwhile.
        let happened_on: &Event = event.unchecked_ref();
        let Some(socket) = socket_of(happened_on) else {
            return;
        };
        handle(&mut shared.borrow_mut(), &socket, &event);
    }))
}

/// The socket an event happened on: the listener was attached to that one.
fn socket_of(event: &Event) -> Option<WebSocket> {
    event
        .current_target()?
        .dyn_into::<worker::web_sys::WebSocket>()
        .ok()
        .map(WebSocket::from)
}
