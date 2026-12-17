//! Routing, authentication and limits, with no platform code in them.
//!
//! The [`Router`] runs identically on the Worker and in native tests. All the
//! platform provides is a [`Link`]: a way to put a frame on a socket, to close
//! a socket, and to draw a nonce. The relay never looks inside a packet. It
//! reads the destination in the header, applies its limits, and forwards the
//! rest untouched.
//!
//! Every method takes the current time, and nothing here waits, sleeps or
//! allocates a queue of its own, so a frame is either forwarded or answered
//! before `on_frame` returns.

use std::collections::HashMap;

use kard_core::{
    BindChallenge, BindProof, CHALLENGE_NONCE_LEN, IdentityId, MAX_PACKET_LEN, PublicIdentity,
    RelayEndpoint, identity_id, parse_packet, verify_binding,
};
use kard_transport::frame::{Frame, StatusCode, close_code};

use crate::bucket::TokenBucket;
use crate::time::Millis;

/// A rate with a burst: `per_second` units every second, of which up to
/// `burst` may be taken at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    /// Units added per second.
    pub per_second: u64,
    /// Units that may be taken at once, and the most that ever accumulate.
    pub burst: u64,
}

impl Rate {
    const fn new(per_second: u64, burst: u64) -> Self {
        Self { per_second, burst }
    }
}

/// The relay's resource limits. [`Limits::DEFAULT`] holds the specification's
/// initial values. They are development defaults: they have not been load
/// tested.
///
/// The byte rates sit under the packet rates. A kard packet is never smaller
/// than about 7.8 KiB, so once the byte burst has been spent, 64 KiB per
/// second is at most about eight packets a second in each direction; the
/// packet rates are what decide a burst.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// How long a connection may stay unauthenticated, in milliseconds.
    pub auth_timeout_millis: u64,
    /// Authenticated and unauthenticated connections together.
    pub max_connections: usize,
    /// Connections that have not authenticated yet.
    pub max_unauthenticated: usize,
    /// AUTH frames verified per second across the whole relay. Verification
    /// is the expensive part of a handshake, so it has its own budget.
    pub auth_rate: Rate,
    /// SENDs accepted from one connection.
    pub send_rate: Rate,
    /// Bytes accepted from one connection. The burst is ten maximum packets,
    /// so that a burst of SENDs is limited by the packet rate, not by this.
    pub send_byte_rate: Rate,
    /// Packets forwarded to one connection, whoever sends them.
    pub receive_rate: Rate,
    /// Bytes sent to one connection. The burst is forty maximum packets, so
    /// that a burst towards a destination is likewise limited by packets.
    pub receive_byte_rate: Rate,
    /// SENDs in a row that a connection may have refused for a limit before
    /// it is closed for abuse. An honest client backs off long before.
    pub abuse_strikes: u32,
    /// How long, in milliseconds, a connection may be too backed up to
    /// receive anything before it is closed.
    pub slow_after_millis: u64,
}

impl Limits {
    /// The specification's initial values.
    pub const DEFAULT: Self = Self {
        auth_timeout_millis: 5_000,
        max_connections: 100,
        max_unauthenticated: 16,
        auth_rate: Rate::new(20, 40),
        send_rate: Rate::new(5, 10),
        send_byte_rate: Rate::new(64 * 1024, 10 * MAX_PACKET_LEN as u64),
        receive_rate: Rate::new(20, 40),
        receive_byte_rate: Rate::new(64 * 1024, 40 * MAX_PACKET_LEN as u64),
        abuse_strikes: 32,
        slow_after_millis: 5_000,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// What the platform reports about putting a frame on a socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// The frame was handed to the connection.
    Sent,
    /// The connection is alive but too backed up to take the frame. Nothing
    /// was sent.
    Congested,
    /// The connection is unusable. The router drops it.
    Failed,
}

/// What the platform does for the router. It is the only place where the
/// router touches a socket.
pub trait Link {
    /// What one connection is on this platform.
    type Socket;

    /// Puts a frame on the socket. The call must not block and must not queue
    /// the frame beyond what the platform buffers for the connection itself;
    /// report [`Delivery::Congested`] when that buffer is too full.
    fn send(&mut self, socket: &Self::Socket, frame: &[u8]) -> Delivery;

    /// Closes the socket with an application close code.
    fn close(&mut self, socket: &Self::Socket, code: u16);

    /// A fresh 256-bit nonce for an authentication challenge, or `None` if
    /// the random source failed. The relay then closes the connection rather
    /// than issue a nonce it cannot trust.
    fn nonce(&mut self) -> Option<[u8; CHALLENGE_NONCE_LEN]>;
}

/// Identifies one connection for as long as it lives.
///
/// A slot is reused once its connection is gone, and its generation is bumped
/// then. An event that arrives late for a closed connection therefore never
/// lands on the one that took its place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConnectionId {
    slot: u32,
    generation: u32,
}

/// One place a connection can occupy. A slot exists forever once created;
/// its connection is what comes and goes.
struct Slot<S> {
    /// Bumped every time the slot's connection is replaced, so that an old
    /// [`ConnectionId`] stops matching it.
    generation: u32,
    connection: Option<Connection<S>>,
}

/// Where a connection is:
/// `Connected → AwaitHello → AwaitProof → Ready → Closed`.
// The claimed identity makes this several kilobytes. It is moved a couple of
// times per handshake and never on the forwarding path.
#[allow(clippy::large_enum_variant)]
enum Phase {
    /// No HELLO yet.
    AwaitHello,
    /// Challenged; waiting for the proof.
    AwaitProof {
        nonce: [u8; CHALLENGE_NONCE_LEN],
        public: PublicIdentity,
    },
    /// Authenticated, and routed under its identity if nothing older holds it.
    Ready,
}

struct Connection<S> {
    socket: S,
    phase: Phase,
    /// The identity claimed in HELLO. A route is made for it after AUTH.
    identity: Option<IdentityId>,
    /// When the connection is closed if it has not authenticated by then.
    deadline: Millis,
    send_packets: TokenBucket,
    send_bytes: TokenBucket,
    receive_packets: TokenBucket,
    receive_bytes: TokenBucket,
    /// SENDs in a row refused for a limit.
    strikes: u32,
    /// Since when the connection has been too backed up to receive anything.
    congested_since: Option<Millis>,
}

impl<S> Connection<S> {
    fn new(socket: S, deadline: Millis, limits: &Limits, now: Millis) -> Self {
        let bucket = |rate: Rate| TokenBucket::new(rate.per_second, rate.burst, now);
        Self {
            socket,
            phase: Phase::AwaitHello,
            identity: None,
            deadline,
            send_packets: bucket(limits.send_rate),
            send_bytes: bucket(limits.send_byte_rate),
            receive_packets: bucket(limits.receive_rate),
            receive_bytes: bucket(limits.receive_byte_rate),
            strikes: 0,
            congested_since: None,
        }
    }

    fn is_authenticated(&self) -> bool {
        matches!(self.phase, Phase::Ready)
    }
}

/// The relay: who is connected, who is routed where, and what each of them
/// may still do.
///
/// `S` is the platform's socket (see [`Link::Socket`]).
pub struct Router<S> {
    endpoint: RelayEndpoint,
    limits: Limits,
    slots: Vec<Slot<S>>,
    /// Slots whose connection is gone and that the next connection reuses.
    free: Vec<u32>,
    routes: HashMap<IdentityId, ConnectionId>,
    /// AUTH verifications, across every connection.
    auth_budget: TokenBucket,
    online: usize,
    unauthenticated: usize,
}

impl<S> Router<S> {
    /// A relay that authenticates connections against `endpoint`: the one its
    /// own deployment is reachable at, which every client must have configured.
    pub fn new(endpoint: RelayEndpoint, limits: Limits, now: Millis) -> Self {
        Self {
            endpoint,
            limits,
            slots: Vec::with_capacity(limits.max_connections),
            free: Vec::new(),
            routes: HashMap::with_capacity(limits.max_connections),
            auth_budget: TokenBucket::new(limits.auth_rate.per_second, limits.auth_rate.burst, now),
            online: 0,
            unauthenticated: 0,
        }
    }

    /// The limits in force.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Whether the next connection would be refused.
    pub fn is_full(&self) -> bool {
        self.online >= self.limits.max_connections
    }

    /// Every connection, authenticated or not.
    pub fn online(&self) -> usize {
        self.online
    }

    /// Connections that have not authenticated yet.
    pub fn unauthenticated(&self) -> usize {
        self.unauthenticated
    }

    /// Authenticated connections.
    pub fn authenticated(&self) -> usize {
        self.online - self.unauthenticated
    }

    /// How many identities have a connection right now.
    pub fn routes(&self) -> usize {
        self.routes.len()
    }

    /// The connection currently routed as `identity`, if any.
    pub fn route_of(&self, identity: &IdentityId) -> Option<ConnectionId> {
        self.routes.get(identity).copied()
    }

    /// Whether `id` still names a live connection.
    pub fn is_live(&self, id: ConnectionId) -> bool {
        self.connection(id).is_some()
    }

    /// The connection whose socket satisfies `matches`.
    pub fn id_of(&self, matches: impl Fn(&S) -> bool) -> Option<ConnectionId> {
        self.slots
            .iter()
            .enumerate()
            .find(|(_, slot)| {
                slot.connection
                    .as_ref()
                    .is_some_and(|connection| matches(&connection.socket))
            })
            .map(|(slot, slot_state)| ConnectionId {
                // There are never more slots than the connection limit allows.
                slot: slot as u32,
                generation: slot_state.generation,
            })
    }

    /// Registers a WebSocket that has just been accepted.
    ///
    /// It counts as unauthenticated until it proves an identity, against both
    /// the total and the unauthenticated limit. If either is exhausted the
    /// socket is closed at once with [`close_code::FULL`] and nothing is kept.
    pub fn open<L: Link<Socket = S>>(
        &mut self,
        socket: S,
        now: Millis,
        link: &mut L,
    ) -> Option<ConnectionId> {
        if self.is_full() || self.unauthenticated >= self.limits.max_unauthenticated {
            link.close(&socket, close_code::FULL);
            return None;
        }
        // A free slot is reused; only when there is none does a new one
        // appear, so the number of slots never exceeds the connection limit.
        let slot = match self.free.pop() {
            Some(slot) => slot as usize,
            None => {
                self.slots.push(Slot {
                    generation: 0,
                    connection: None,
                });
                self.slots.len() - 1
            }
        };
        let Some(slot_state) = self.slots.get_mut(slot) else {
            // Cannot happen: a slot is only ever addressed once it exists.
            link.close(&socket, close_code::FULL);
            return None;
        };
        let id = ConnectionId {
            slot: slot as u32,
            generation: slot_state.generation,
        };
        slot_state.connection = Some(Connection::new(
            socket,
            now.plus(self.limits.auth_timeout_millis),
            &self.limits,
            now,
        ));
        self.online += 1;
        self.unauthenticated += 1;
        Some(id)
    }

    /// A binary message from a connection.
    ///
    /// Which frames are allowed depends on where the connection is: HELLO,
    /// then AUTH, then nothing but SEND. Length, type and packet header are
    /// checked first, and the expensive part, verifying a proof, only for an
    /// AUTH that is expected. Anything else closes the connection with
    /// [`close_code::MALFORMED`].
    pub fn on_frame<L: Link<Socket = S>>(
        &mut self,
        from: ConnectionId,
        bytes: &[u8],
        now: Millis,
        link: &mut L,
    ) {
        let frame = match Frame::decode(bytes) {
            Ok(frame) => frame,
            Err(_) => return self.retire(from, close_code::MALFORMED, link),
        };
        enum Step {
            Hello,
            Auth,
            Send,
        }
        let step = match self.connection(from) {
            Some(connection) => match (&connection.phase, &frame) {
                (Phase::AwaitHello, Frame::Hello(_)) => Some(Step::Hello),
                (Phase::AwaitProof { .. }, Frame::Auth(_)) => Some(Step::Auth),
                (Phase::Ready, Frame::Send { .. }) => Some(Step::Send),
                // A frame from the wrong side, in the wrong order, or repeated.
                _ => None,
            },
            // A late event for a connection that is already gone.
            None => return,
        };
        let Some(step) = step else {
            return self.retire(from, close_code::MALFORMED, link);
        };
        match (step, &frame) {
            (Step::Hello, Frame::Hello(public)) => {
                if self.past_deadline(from, now) {
                    return self.retire(from, close_code::AUTH_TIMEOUT, link);
                }
                self.hello(from, public, link)
            }
            (Step::Auth, Frame::Auth(proof)) => {
                if self.past_deadline(from, now) {
                    return self.retire(from, close_code::AUTH_TIMEOUT, link);
                }
                self.auth(from, proof, now, link)
            }
            (Step::Send, Frame::Send { request_id, packet }) => {
                self.send(from, *request_id, packet, bytes.len(), now, link)
            }
            _ => self.retire(from, close_code::MALFORMED, link),
        }
    }

    /// A text message from a connection. The protocol has none.
    pub fn on_text<L: Link<Socket = S>>(&mut self, from: ConnectionId, link: &mut L) {
        self.retire(from, close_code::MALFORMED, link);
    }

    /// The connection is gone, however it ended. Its route goes with it,
    /// unless a newer connection has taken the identity over meanwhile.
    pub fn on_closed(&mut self, from: ConnectionId) {
        self.remove(from);
    }

    /// Closes every connection that has not authenticated in time. Call it
    /// when the authentication timeout comes up.
    pub fn expire<L: Link<Socket = S>>(&mut self, now: Millis, link: &mut L) {
        let expired: Vec<ConnectionId> = self
            .slots
            .iter()
            .enumerate()
            // The deadline only exists for connections still authenticating.
            .filter(|(_, slot)| {
                slot.connection.as_ref().is_some_and(|connection| {
                    !connection.is_authenticated() && now >= connection.deadline
                })
            })
            .map(|(slot, slot_state)| ConnectionId {
                slot: slot as u32,
                generation: slot_state.generation,
            })
            .collect();
        for id in expired {
            self.retire(id, close_code::AUTH_TIMEOUT, link);
        }
    }

    // ------------------------------------------------------------ handshake

    /// Answers HELLO with a challenge: a fresh nonce, bound to this connection
    /// and to the relay's own endpoint. Nothing is routed yet.
    fn hello<L: Link<Socket = S>>(
        &mut self,
        from: ConnectionId,
        public: &PublicIdentity,
        link: &mut L,
    ) {
        let Some(nonce) = link.nonce() else {
            return self.retire(from, close_code::UNAVAILABLE, link);
        };
        let identity = identity_id(public);
        let Some(connection) = self.connection_mut(from) else {
            return;
        };
        connection.phase = Phase::AwaitProof {
            nonce,
            public: public.clone(),
        };
        connection.identity = Some(identity);
        self.send_to(from, &Frame::Challenge(nonce), link);
    }

    /// Verifies the proof for this connection's nonce. Only a valid proof for
    /// the identity claimed in HELLO makes a route; the previous connection
    /// of that identity, if any, is closed once the new one is in.
    fn auth<L: Link<Socket = S>>(
        &mut self,
        from: ConnectionId,
        proof: &BindProof,
        now: Millis,
        link: &mut L,
    ) {
        // The budget first: it is the cheap check, and what it protects is
        // the two signature verifications below.
        if !self.auth_budget.take(1, now) {
            return self.retire(from, close_code::UNAVAILABLE, link);
        }
        let verified = match self.connection(from) {
            Some(connection) => {
                let Phase::AwaitProof { nonce, public } = &connection.phase else {
                    return self.retire(from, close_code::MALFORMED, link);
                };
                // The endpoint is this relay's own configuration. The client
                // proves that it meant to connect here.
                let challenge = BindChallenge::new(self.endpoint.clone(), *nonce);
                verify_binding(public, &challenge, proof).is_ok()
            }
            None => return,
        };
        let Some(identity) = self
            .connection(from)
            .and_then(|connection| connection.identity)
        else {
            return;
        };
        if !verified {
            return self.retire(from, close_code::BAD_AUTH, link);
        }

        // One connection per identity. This one has authenticated, so it takes
        // the route over; `retire` only removes a route that still belongs to
        // the connection it closes, which keeps the new route intact.
        if let Some(previous) = self.routes.insert(identity, from)
            && previous != from
            && self.is_live(previous)
        {
            self.retire(previous, close_code::REPLACED, link);
        }
        let Some(connection) = self.connection_mut(from) else {
            return;
        };
        connection.phase = Phase::Ready;
        self.unauthenticated -= 1;
        self.send_to(from, &Frame::AuthOk, link);
    }

    // ------------------------------------------------------------ forwarding

    /// Applies the sender's own limits, then forwards.
    fn send<L: Link<Socket = S>>(
        &mut self,
        from: ConnectionId,
        request_id: u64,
        packet: &[u8],
        frame_len: usize,
        now: Millis,
        link: &mut L,
    ) {
        let frame_len = frame_len as u64;
        let allowed = match self.connection_mut(from) {
            Some(connection) => {
                // Both limits are checked before either is charged, so a
                // refused SEND costs the sender nothing.
                let by_packets = connection.send_packets.has(1, now);
                let by_bytes = connection.send_bytes.has(frame_len, now);
                if by_packets && by_bytes {
                    connection.send_packets.take(1, now);
                    connection.send_bytes.take(frame_len, now);
                    connection.strikes = 0;
                    true
                } else {
                    connection.strikes = connection.strikes.saturating_add(1);
                    false
                }
            }
            None => return,
        };
        if !allowed {
            let strikes = self
                .connection(from)
                .map_or(0, |connection| connection.strikes);
            if strikes >= self.limits.abuse_strikes {
                return self.retire(from, close_code::ABUSING, link);
            }
            return self.send_to(
                from,
                &Frame::Status {
                    request_id,
                    status: StatusCode::Congested,
                },
                link,
            );
        }

        // `Frame::decode` has already accepted the packet header.
        let Ok(view) = parse_packet(packet) else {
            return self.retire(from, close_code::MALFORMED, link);
        };
        self.forward(
            from,
            request_id,
            packet,
            IdentityId::from_bytes(*view.destination),
            now,
            link,
        );
    }

    /// Hands a packet to the connection routed as `destination` and answers
    /// the sender. Nothing is ever queued: no route, a limit or a stuck
    /// connection each end the SEND right here.
    fn forward<L: Link<Socket = S>>(
        &mut self,
        from: ConnectionId,
        request_id: u64,
        packet: &[u8],
        destination: IdentityId,
        now: Millis,
        link: &mut L,
    ) {
        let Some(target) = self.routes.get(&destination).copied() else {
            // No route: dropped now. Nothing waits for the destination.
            return self.send_to(
                from,
                &Frame::Status {
                    request_id,
                    status: StatusCode::Unreachable,
                },
                link,
            );
        };
        let Some(mut connection) = self.take_connection(target) else {
            // Should not happen: a route outlives its connection only if a
            // close event was lost. Forget it.
            self.routes.remove(&destination);
            return self.send_to(
                from,
                &Frame::Status {
                    request_id,
                    status: StatusCode::Unreachable,
                },
                link,
            );
        };

        let mut frame = Vec::with_capacity(1 + packet.len());
        Frame::Data(packet).encode(&mut frame);
        let frame_len = frame.len() as u64;
        // The destination's limits: how many packets it may be sent, and how
        // many bytes may be waiting for it.
        let outcome = if !connection.receive_packets.take(1, now)
            || !connection.receive_bytes.take(frame_len, now)
        {
            Outcome::Limited
        } else if connection
            .congested_since
            .is_some_and(|since| now.since(since) >= self.limits.slow_after_millis)
        {
            Outcome::TooSlow
        } else {
            match link.send(&connection.socket, &frame) {
                Delivery::Sent => {
                    connection.congested_since = None;
                    Outcome::Sent
                }
                Delivery::Congested => {
                    // The first moment it was seen backed up is what counts.
                    connection.congested_since.get_or_insert(now);
                    Outcome::Congested
                }
                Delivery::Failed => Outcome::Failed,
            }
        };
        // Back in place before anything else: `from` may be `target`.
        self.put_connection(target, connection);

        let status = match outcome {
            Outcome::Sent => StatusCode::Forwarded,
            Outcome::Limited | Outcome::Congested => StatusCode::Congested,
            // A connection that cannot take a packet is of no use to anyone.
            Outcome::TooSlow | Outcome::Failed => {
                self.retire(target, close_code::UNUSABLE, link);
                StatusCode::Unreachable
            }
        };
        self.send_to(from, &Frame::Status { request_id, status }, link);
    }

    // ------------------------------------------------------------- plumbing

    /// Whether an unauthenticated connection has run out of time.
    fn past_deadline(&self, id: ConnectionId, now: Millis) -> bool {
        self.connection(id)
            .is_some_and(|connection| now >= connection.deadline)
    }

    /// Puts a frame on a live connection. One that cannot take it is closed.
    fn send_to<L: Link<Socket = S>>(&mut self, to: ConnectionId, frame: &Frame<'_>, link: &mut L) {
        let mut bytes = Vec::with_capacity(64);
        frame.encode(&mut bytes);
        let failed = match self.connection_mut(to) {
            Some(connection) => link.send(&connection.socket, &bytes) == Delivery::Failed,
            None => return,
        };
        if failed {
            self.retire(to, close_code::UNUSABLE, link);
        }
    }

    /// Closes the connection and forgets it, with its route if it still owns one.
    fn retire<L: Link<Socket = S>>(&mut self, id: ConnectionId, code: u16, link: &mut L) {
        if let Some(socket) = self.remove(id) {
            link.close(&socket, code);
        }
    }

    fn connection(&self, id: ConnectionId) -> Option<&Connection<S>> {
        self.slot(id).and_then(|slot| slot.connection.as_ref())
    }

    fn connection_mut(&mut self, id: ConnectionId) -> Option<&mut Connection<S>> {
        self.slot_mut(id).and_then(|slot| slot.connection.as_mut())
    }

    /// The slot `id` names, if it still holds the connection `id` was made for.
    fn slot(&self, id: ConnectionId) -> Option<&Slot<S>> {
        let slot = self.slots.get(id.slot as usize)?;
        (slot.generation == id.generation).then_some(slot)
    }

    fn slot_mut(&mut self, id: ConnectionId) -> Option<&mut Slot<S>> {
        let slot = self.slots.get_mut(id.slot as usize)?;
        (slot.generation == id.generation).then_some(slot)
    }

    /// Takes a live connection out for a moment. The slot stays empty, and
    /// keeps its id, until the connection is put back.
    fn take_connection(&mut self, id: ConnectionId) -> Option<Connection<S>> {
        self.slot_mut(id)?.connection.take()
    }

    fn put_connection(&mut self, id: ConnectionId, connection: Connection<S>) {
        if let Some(slot) = self.slot_mut(id) {
            slot.connection = Some(connection);
        }
    }

    /// Removes a live connection and all bookkeeping for it. Its socket is
    /// returned for the caller to close. An id whose connection is already
    /// gone removes nothing and returns `None`.
    fn remove(&mut self, id: ConnectionId) -> Option<S> {
        let slot = self.slot_mut(id)?;
        let connection = slot.connection.take()?;
        slot.generation = slot.generation.wrapping_add(1);

        self.online -= 1;
        if !connection.is_authenticated() {
            self.unauthenticated -= 1;
        }
        // Only the connection that owns the route may remove it. A newer
        // connection of the same identity keeps its route.
        if let Some(identity) = connection.identity
            && self.routes.get(&identity) == Some(&id)
        {
            self.routes.remove(&identity);
        }
        self.free.push(id.slot);
        Some(connection.socket)
    }
}

/// What became of handing a packet to its destination.
enum Outcome {
    Sent,
    /// A limit for the destination was reached.
    Limited,
    /// The destination is backed up.
    Congested,
    /// The destination has been backed up for too long.
    TooSlow,
    Failed,
}

#[cfg(test)]
#[path = "router_tests.rs"]
mod tests;
