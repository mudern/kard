//! The relay wire protocol.
//!
//! Every application message is one WebSocket binary message: a type byte,
//! then fixed fields, all integers big-endian. WebSocket itself provides the
//! framing, so there is no further envelope. A text message, an unknown type,
//! a wrong length, or a frame at the wrong moment is a protocol violation that
//! ends the connection; there is no error-message protocol on top.

use kard_core::{
    BindProof, CHALLENGE_NONCE_LEN, MAX_PACKET_LEN, PUBLIC_IDENTITY_LEN, PublicIdentity,
    parse_packet,
};

use crate::error::Error;

/// The one WebSocket subprotocol kard speaks. The client asks for it and
/// refuses a relay that does not echo it back.
pub const SUBPROTOCOL: &str = "kard-relay.v1";
/// The one path a kard relay serves.
pub const RELAY_PATH: &str = "/v1/ws";
const REQUEST_ID_LEN: usize = 8;
/// The largest legal frame: a SEND header followed by a maximum packet.
pub const MAX_FRAME_LEN: usize = 1 + REQUEST_ID_LEN + MAX_PACKET_LEN;

/// Application close codes. The 4000–4999 range is free for protocols to
/// define; each reason here is a short ASCII string, never a secret.
pub mod close_code {
    /// A frame that is not part of the protocol, or one sent at the wrong moment.
    pub const MALFORMED: u16 = 4001;
    /// The connection kept exceeding its limits.
    pub const ABUSING: u16 = 4002;
    /// The relay is at its connection limit.
    pub const FULL: u16 = 4003;
    /// HELLO, or a valid AUTH, did not arrive within the authentication timeout.
    pub const AUTH_TIMEOUT: u16 = 4004;
    /// Another connection authenticated as the same identity.
    pub const REPLACED: u16 = 4005;
    /// AUTH did not verify.
    pub const BAD_AUTH: u16 = 4006;
    /// The relay could not put anything more on this connection.
    pub const UNUSABLE: u16 = 4007;
    /// The relay has no room to authenticate right now. Retrying later is fine.
    pub const UNAVAILABLE: u16 = 4008;

    /// The reason string that goes with a code.
    pub const fn reason(code: u16) -> &'static str {
        match code {
            MALFORMED => "malformed frame",
            ABUSING => "rate limit exceeded",
            FULL => "relay at capacity",
            AUTH_TIMEOUT => "authentication timed out",
            REPLACED => "replaced by a newer connection",
            BAD_AUTH => "authentication failed",
            UNUSABLE => "connection unusable",
            UNAVAILABLE => "relay busy, try again",
            _ => "",
        }
    }
}

/// The first byte of every frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    /// Client to relay: its canonical public identity.
    Hello = 0x01,
    /// Relay to client: a fresh nonce.
    Challenge = 0x02,
    /// Client to relay: the binding proof for that nonce.
    Auth = 0x03,
    /// Relay to client: the route is bound.
    AuthOk = 0x04,
    /// Client to relay: a packet to forward.
    Send = 0x10,
    /// Relay to client: what became of a SEND.
    Status = 0x11,
    /// Relay to client: a packet addressed to this connection.
    Data = 0x12,
}

impl FrameType {
    const fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0x01 => Self::Hello,
            0x02 => Self::Challenge,
            0x03 => Self::Auth,
            0x04 => Self::AuthOk,
            0x10 => Self::Send,
            0x11 => Self::Status,
            0x12 => Self::Data,
            _ => return None,
        })
    }
}

/// What the relay reports for a SEND. "Unknown" is a client-side outcome and
/// deliberately has no code: the relay never sends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StatusCode {
    /// Handed to the destination connection. Not a delivery confirmation.
    Forwarded = 0,
    /// No connection is authenticated as the destination.
    Unreachable = 1,
    /// A limit was reached, for the sender or for the destination.
    Congested = 2,
}

impl StatusCode {
    const fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Self::Forwarded,
            1 => Self::Unreachable,
            2 => Self::Congested,
            _ => return None,
        })
    }
}

/// One frame, decoded. Packets are borrowed from the message they arrived in.
// The identity and the proof make this several kilobytes. They are moved a
// handful of times per connection and never on the forwarding path, where the
// SEND and DATA variants are two-word slices, so boxing them would only add
// an allocation.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    /// The client's canonical public identity.
    Hello(PublicIdentity),
    /// The relay's one-time nonce for this connection.
    Challenge([u8; CHALLENGE_NONCE_LEN]),
    /// The client's proof for that nonce.
    Auth(BindProof),
    /// The relay has bound the route to this connection.
    AuthOk,
    /// A packet to forward, with the id its STATUS will carry.
    Send {
        /// Unique on the connection; matches the STATUS to this SEND.
        request_id: u64,
        /// The sealed packet, forwarded byte for byte.
        packet: &'a [u8],
    },
    /// What became of a SEND.
    Status {
        /// The id of the SEND this answers.
        request_id: u64,
        /// The relay's report.
        status: StatusCode,
    },
    /// A packet addressed to this connection.
    Data(&'a [u8]),
}

impl Frame<'_> {
    /// Parses one binary WebSocket message.
    ///
    /// Every length is exact and every packet is checked as far as its header
    /// allows, so no later stage sees a frame this did not already accept.
    /// Nothing here distinguishes the failure reasons to the peer.
    pub fn decode(bytes: &[u8]) -> Result<Frame<'_>, Error> {
        if bytes.len() > MAX_FRAME_LEN {
            return Err(Error::Protocol("frame too large"));
        }
        let (&kind, body) = bytes.split_first().ok_or(Error::Protocol("empty frame"))?;
        let malformed = || Error::Protocol("malformed frame");
        match FrameType::from_byte(kind).ok_or(Error::Protocol("unknown frame type"))? {
            FrameType::Hello => {
                if body.len() != PUBLIC_IDENTITY_LEN {
                    return Err(malformed());
                }
                Ok(Frame::Hello(
                    PublicIdentity::from_bytes(body).map_err(|_| malformed())?,
                ))
            }
            FrameType::Challenge => {
                let nonce: [u8; CHALLENGE_NONCE_LEN] = body.try_into().map_err(|_| malformed())?;
                Ok(Frame::Challenge(nonce))
            }
            FrameType::Auth => Ok(Frame::Auth(
                BindProof::from_bytes(body).map_err(|_| malformed())?,
            )),
            FrameType::AuthOk => {
                if body.is_empty() {
                    Ok(Frame::AuthOk)
                } else {
                    Err(malformed())
                }
            }
            FrameType::Send => {
                let (request_id, packet) = body
                    .split_first_chunk::<REQUEST_ID_LEN>()
                    .ok_or_else(malformed)?;
                check_packet(packet)?;
                Ok(Frame::Send {
                    request_id: u64::from_be_bytes(*request_id),
                    packet,
                })
            }
            FrameType::Status => {
                let (request_id, status) = body
                    .split_first_chunk::<REQUEST_ID_LEN>()
                    .ok_or_else(malformed)?;
                let (&status, rest) = status.split_first().ok_or_else(malformed)?;
                if !rest.is_empty() {
                    return Err(malformed());
                }
                Ok(Frame::Status {
                    request_id: u64::from_be_bytes(*request_id),
                    status: StatusCode::from_byte(status)
                        .ok_or(Error::Protocol("unknown status code"))?,
                })
            }
            FrameType::Data => {
                check_packet(body)?;
                Ok(Frame::Data(body))
            }
        }
    }

    /// Appends the wire form of this frame to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Frame::Hello(public) => {
                out.push(FrameType::Hello as u8);
                out.extend_from_slice(public.as_bytes());
            }
            Frame::Challenge(nonce) => {
                out.push(FrameType::Challenge as u8);
                out.extend_from_slice(nonce);
            }
            Frame::Auth(proof) => {
                out.push(FrameType::Auth as u8);
                out.extend_from_slice(&proof.to_bytes());
            }
            Frame::AuthOk => out.push(FrameType::AuthOk as u8),
            Frame::Send { request_id, packet } => {
                out.push(FrameType::Send as u8);
                out.extend_from_slice(&request_id.to_be_bytes());
                out.extend_from_slice(packet);
            }
            Frame::Status { request_id, status } => {
                out.push(FrameType::Status as u8);
                out.extend_from_slice(&request_id.to_be_bytes());
                out.push(*status as u8);
            }
            Frame::Data(packet) => {
                out.push(FrameType::Data as u8);
                out.extend_from_slice(packet);
            }
        }
    }
}

/// The packet field of a SEND or DATA frame must be a packet the relay could
/// route: right version, right sizes. Its contents stay opaque.
fn check_packet(packet: &[u8]) -> Result<(), Error> {
    parse_packet(packet)
        .map(|_| ())
        .map_err(|_| Error::Protocol("malformed packet"))
}

#[cfg(test)]
#[path = "frame_tests.rs"]
mod tests;
