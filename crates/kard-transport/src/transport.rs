//! What the application layer sees of a transport.

use core::future::Future;

use kard_core::IdentityId;

use crate::error::Error;

/// What became of a packet handed to [`Transport::send`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendStatus {
    /// The relay reports that it handed the packet to the connection routed
    /// as the destination. This is the relay's claim, not a delivery
    /// confirmation and not proof that anyone decrypted anything.
    Forwarded,
    /// No connection is authenticated as the destination. The packet was
    /// dropped; nothing is queued for when the destination comes online.
    Unreachable,
    /// A limit was reached, on the sending side or at the destination. The
    /// packet was not forwarded.
    Congested,
    /// The outcome is not known: the relay did not answer in time, or the
    /// connection failed while the request was outstanding. The packet may
    /// have been delivered. It is a local result, never a relay status code.
    Unknown,
}

impl From<crate::frame::StatusCode> for SendStatus {
    fn from(status: crate::frame::StatusCode) -> Self {
        match status {
            crate::frame::StatusCode::Forwarded => Self::Forwarded,
            crate::frame::StatusCode::Unreachable => Self::Unreachable,
            crate::frame::StatusCode::Congested => Self::Congested,
        }
    }
}

/// Carries sealed packets to a relay and back. It knows nothing about what is
/// inside them.
///
/// Every method takes `&self`. A connection is normally receiving while sends
/// are waiting for their status, so the futures must be allowed to be alive at
/// the same time. The futures are `Send` too, so an application may drive one
/// connection from more than one task.
///
/// There is one implementation, [`crate::WebSocketTransport`].
pub trait Transport {
    /// Sends one sealed packet, addressed to `destination`.
    ///
    /// `destination` must equal the destination inside the packet; a mismatch
    /// is an error and nothing is sent. At most a bounded number of sends may
    /// be outstanding at once ([`Error::Busy`] beyond that), and each one waits
    /// a bounded time for the relay's status before reporting
    /// [`SendStatus::Unknown`].
    fn send(
        &self,
        destination: IdentityId,
        packet: &[u8],
    ) -> impl Future<Output = Result<SendStatus, Error>> + Send;

    /// Waits for the next packet addressed to this connection.
    ///
    /// Incoming packets are queued in a bounded queue; while the application
    /// does not call this, the queue fills and the connection stops reading.
    fn recv(&self) -> impl Future<Output = Result<Vec<u8>, Error>> + Send;

    /// Closes the connection. After this every call fails with
    /// [`Error::Disconnected`], or with the reason the connection had already
    /// ended for. Calling it more than once is allowed.
    fn close(&self) -> impl Future<Output = Result<(), Error>> + Send;
}
