//! kard-transport: the transport interface, the relay wire protocol, and the
//! WebSocket client.
//!
//! A transport provides reachability and nothing else. It carries opaque
//! packets to a relay that routes them by [`kard_core::IdentityId`]; it never
//! sees a private key, never opens a packet, and is told about the relay's
//! challenge only through a signing callback the caller supplies.
//!
//! # Layout
//!
//! - [`frame`] is the wire protocol: pure encoding and decoding, with no I/O.
//!   The relay builds it too, so it must stay free of sockets, TLS and async
//!   runtimes. So are [`access`] and [`transport`].
//! - [`ws`] is the only implementation, behind the default `ws` feature. It
//!   brings in tokio, tokio-tungstenite and rustls. A relay that depends on
//!   this crate with `default-features = false` compiles none of them.
//! - [`proxy`] is behind the same feature: a relay in front of the relay, which
//!   the WebSocket client runs its connection through. It adds no dependency.
//!
//! # Trust
//!
//! The relay is untrusted, and so is any proxy in front of it: the relay's name
//! is all a proxy is told, and TLS runs from this client to the relay over the
//! proxy's tunnel. Every frame the relay sends is length-checked before it is
//! parsed, anything unexpected ends the connection, and a `Forwarded` status is
//! only a claim.

#![deny(missing_docs)]

pub mod access;
mod error;
pub mod frame;
#[cfg(feature = "ws")]
pub mod proxy;
#[cfg(test)]
#[path = "test_support.rs"]
mod test_support;
mod transport;
#[cfg(feature = "ws")]
mod ws;

pub use error::Error;
#[cfg(feature = "ws")]
pub use proxy::{Login, Proxy, ProxyKind};
pub use transport::{SendStatus, Transport};
#[cfg(feature = "ws")]
pub use ws::{ConnectOptions, WebSocketTransport};
