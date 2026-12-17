//! Deciding whether an upgrade request gets a connection at all.
//!
//! These checks run before any WebSocket exists, because they are cheap and
//! everything they refuse would otherwise cost a Durable Object wakeup.

use kard_transport::access::{access_token_matches, check_access_token};
use kard_transport::frame::{RELAY_PATH, SUBPROTOCOL};

/// What an upgrade request says, reduced to what the relay looks at.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Upgrade<'a> {
    /// The HTTP method.
    pub method: &'a str,
    /// The path, without a query string.
    pub path: &'a str,
    /// Whether the request asks to switch to WebSocket: the `Connection` and
    /// `Upgrade` headers say so.
    pub websocket: bool,
    /// The subprotocols offered.
    pub subprotocols: Vec<String>,
    /// The `Authorization` header.
    pub authorization: Option<&'a str>,
}

/// Why an upgrade request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not the relay's path, not a WebSocket upgrade, or not kard's
    /// subprotocol. Answered as if there were nothing here.
    NotFound,
    /// A token is required and the right one was not presented. Also the
    /// answer when the relay's own token is unusable: a misconfigured private
    /// relay stays closed.
    Unauthorized,
}

impl Refusal {
    /// The HTTP status to answer with.
    pub const fn status(self) -> u16 {
        match self {
            Self::NotFound => 404,
            Self::Unauthorized => 401,
        }
    }

    /// The response body. Static text: nothing about the request is echoed.
    pub const fn body(self) -> &'static str {
        match self {
            Self::NotFound => "not found",
            Self::Unauthorized => "unauthorized",
        }
    }
}

/// Decides whether an upgrade request may get a WebSocket.
///
/// `token` is the relay's access token, if it requires one. A request without
/// a path, an upgrade or a subprotocol that is exactly kard's is treated as a
/// stranger. With a token configured, the request must carry it as a bearer
/// token.
pub fn admit(upgrade: &Upgrade<'_>, token: Option<&str>) -> Result<(), Refusal> {
    let is_kard = upgrade.method == "GET"
        && upgrade.websocket
        && upgrade.path == RELAY_PATH
        && upgrade
            .subprotocols
            .iter()
            .any(|offered| offered == SUBPROTOCOL);
    if !is_kard {
        return Err(Refusal::NotFound);
    }
    match (token, upgrade.authorization) {
        // An open relay.
        (None, _) => Ok(()),
        // Fail closed: a token that cannot be a secret protects nothing.
        (Some(expected), _) if check_access_token(expected).is_err() => Err(Refusal::Unauthorized),
        (Some(expected), Some(presented)) => presented
            .strip_prefix("Bearer ")
            .filter(|claimed| access_token_matches(claimed, expected))
            .map(|_| ())
            .ok_or(Refusal::Unauthorized),
        (Some(_), None) => Err(Refusal::Unauthorized),
    }
}

#[cfg(test)]
#[path = "admission_tests.rs"]
mod tests;
