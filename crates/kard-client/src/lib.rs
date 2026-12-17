//! kard-client: what every kard client needs, written once.
//!
//! One identity's session over one relay ([`session`]): when to connect again,
//! which packets are opened and which are repeats, what each outcome of a send
//! means, and which failures mean that trying again cannot help. Around it, the
//! files an identity lives in ([`keyfile`]) and what of a message may reach a
//! screen ([`display`]).
//!
//! It says nothing about how any of that looks. The command line client and the
//! terminal client both stand on it, and neither is known to it. Nothing here
//! holds a history: what a client shows is the client's screen and nowhere else.
//!
//! # Trust
//!
//! The relay is untrusted, and so is everyone who can reach it. A packet is
//! shown only if it opens for this identity, and only the first time it arrives.
//! Packets are opened at a bounded rate, so that a relay that floods one
//! connection costs it no more than a fixed amount of work. A `Forwarded`
//! outcome is the relay's claim, never proof that anyone read the message.

#![deny(missing_docs)]

pub mod backoff;
pub mod dedup;
pub mod dial;
pub mod display;
pub mod keyfile;
pub mod limiter;
pub mod session;
#[cfg(test)]
#[path = "test_support.rs"]
mod test_support;

pub use dial::RelayDial;
pub use getrandom::SysRng;
pub use kard_transport::{Error, Login, Proxy, ProxyKind, Transport};
pub use session::{Again, Command, Event, Finish, NotSent, Outcome, Policy, Session};
