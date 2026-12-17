//! Errors of the transport layer.

use core::fmt;

/// What a transport call can fail with.
#[derive(Clone, PartialEq, Eq)]
pub enum Error {
    /// The peer sent something the protocol does not allow.
    Protocol(&'static str),
    /// The connection ended. `code` and `reason` come from the peer and are
    /// not trusted: the reason is cut to 64 printable ASCII characters.
    Closed {
        /// The WebSocket close code. 1005 when the peer sent none.
        code: u16,
        /// The peer's close reason, or the empty string.
        reason: String,
    },
    /// A handshake step, or the connection attempt, did not finish in time.
    Timeout,
    /// A whole keep-alive went by without a word from the relay, after a Ping
    /// asked whether it was still there. The connection is over.
    Silent,
    /// The connection is gone, and nothing of the failed call was sent.
    Disconnected,
    /// A connection could not be established: DNS, TCP, TLS or the upgrade.
    Connect {
        /// What failed, cut to printable ASCII. It never carries the access
        /// token.
        what: String,
        /// The status of the upgrade response, when the attempt got as far as
        /// an HTTP answer. It lets a caller tell a refused token (401) from a
        /// relay that is merely down.
        status: Option<u16>,
    },
    /// A proxy in front of the relay gave no tunnel ([`crate::Proxy`]). The
    /// password it may have been shown is in no error.
    Proxy {
        /// What failed, in words that carry no password.
        what: String,
        /// The proxy cannot be used as it is set up: it refused what it was
        /// asked for, or does not speak what was asked of it. Trying the relay
        /// again cannot help until the proxy's settings change.
        refused: bool,
    },
    /// Too many SENDs are already waiting for their status.
    Busy,
    /// The signing callback refused to prove the identity.
    Auth(kard_core::Error),
    /// The packet, or its destination, is not valid for sending.
    Core(kard_core::Error),
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(what) => write!(f, "protocol violation: {what}"),
            Self::Closed { code, reason } => {
                write!(f, "connection closed by the relay ({code}")?;
                if reason.is_empty() {
                    f.write_str(")")
                } else {
                    write!(f, ", {reason})")
                }
            }
            Self::Timeout => f.write_str("timed out"),
            Self::Silent => f.write_str("the relay stopped answering"),
            Self::Disconnected => f.write_str("not connected"),
            Self::Connect { what, .. } | Self::Proxy { what, .. } => {
                write!(f, "could not connect: {what}")
            }
            Self::Busy => f.write_str("too many sends waiting for the relay"),
            Self::Auth(error) => write!(f, "could not prove identity: {error}"),
            Self::Core(error) => write!(f, "invalid packet: {error}"),
        }
    }
}

impl std::error::Error for Error {}
