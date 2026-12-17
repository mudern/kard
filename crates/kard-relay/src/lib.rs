//! kard-relay: the relay that sits between kard clients.
//!
//! The relay does three things and nothing else. It checks that a connection
//! controls the identity it claims, it keeps a table of who is online, and it
//! forwards opaque packets to the connection routed as the packet's
//! destination. It never opens a packet, never signs, never stores anything,
//! and never learns a private key.
//!
//! # Layout
//!
//! - [`router`] is everything the relay decides: the handshake, the routes,
//!   the limits. It has no platform code. All the platform gives it is a
//!   small trait, [`router::Link`], so the whole relay is tested natively.
//! - `worker` (WebAssembly only) is the Cloudflare Worker and its Durable
//!   Object: a thin layer that turns platform events into router calls.
//! - [`admission`] decides, before a WebSocket exists, whether an upgrade
//!   request is worth a connection. It has no platform code either.
//!
//! # Trust
//!
//! Clients are untrusted and so is the network. Every frame is length-checked
//! and matched against the connection's state before anything expensive is
//! done; every queue and table is bounded; a connection that misbehaves is
//! closed, never negotiated with.

#![deny(missing_docs)]

pub mod admission;
pub mod bucket;
pub mod router;
pub mod time;
#[cfg(target_arch = "wasm32")]
mod worker_entry;

pub use admission::{Refusal, Upgrade};
pub use router::{ConnectionId, Delivery, Limits, Link, Rate, Router};
pub use time::Millis;

/// The name every deployment gives its one Durable Object.
pub const OBJECT_NAME: &str = "relay-v1";
