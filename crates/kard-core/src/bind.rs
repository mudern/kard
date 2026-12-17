//! Proving ownership of an identity to a relay.
//!
//! The transcript binds the identity, the relay's one-time nonce and the relay
//! endpoint the *client* configured. Nothing the server sends other than the
//! nonce reaches the signature, so a relay cannot obtain a signature over
//! arbitrary bytes.

use core::fmt;

use crate::error::Error;
use crate::identity::{IdentityId, PublicIdentity, identity_id};
#[cfg(feature = "secret")]
use crate::secret::SecretIdentity;
#[cfg(feature = "secret")]
use crate::sig::sign_dual;
use crate::sig::{DUAL_SIGNATURE_LEN, DualSignature, verify_dual};
#[cfg(feature = "secret")]
use rand_core::TryCryptoRng;

/// Domain label prepended to the binding transcript. Distinct from the message
/// label, so a signature over a packet never authenticates a connection.
pub const BIND_DOMAIN: &[u8] = b"kard/relay-bind/v1\0";
/// Size of the relay-issued nonce.
pub const CHALLENGE_NONCE_LEN: usize = 32;
/// The AUTH frame body: both signatures, so [`DUAL_SIGNATURE_LEN`] bytes.
pub const BIND_SIGNATURE_LEN: usize = DUAL_SIGNATURE_LEN;
/// The one path every kard relay serves.
const RELAY_PATH: &str = "/v1/ws";
const DEFAULT_WSS_PORT: u16 = 443;
const DEFAULT_WS_PORT: u16 = 80;
/// RFC 1035 limit on a presentation-format host name.
const MAX_HOST_LEN: usize = 253;

/// A relay endpoint in canonical form: `wss://host[:port]/v1/ws`.
///
/// The canonical string is part of a signed transcript, so it is rebuilt from
/// parsed parts and never echoed from the input. Scheme and host are
/// lowercased, the default port is dropped, and there is no userinfo, query or
/// fragment. Non-ASCII host names must be given as punycode.
///
/// Plain `ws://` is accepted for loopback only, so that two real clients can be
/// run against a local `wrangler dev`. It is refused for every other host.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RelayEndpoint {
    canonical: String,
}

impl RelayEndpoint {
    /// Parses and canonicalizes an endpoint. Anything but `scheme://host[:port]/v1/ws`
    /// is [`Error::Malformed`].
    pub fn parse(input: &str) -> Result<Self, Error> {
        let (scheme, rest) = input.split_once("://").ok_or(Error::Malformed)?;
        let secure = if scheme.eq_ignore_ascii_case("wss") {
            true
        } else if scheme.eq_ignore_ascii_case("ws") {
            false
        } else {
            return Err(Error::Malformed);
        };
        let authority = rest.strip_suffix(RELAY_PATH).ok_or(Error::Malformed)?;
        let (host, port) = split_authority(authority)?;
        let host = host.to_ascii_lowercase();
        if !is_valid_host(&host) || (!secure && !is_loopback(&host)) {
            return Err(Error::Malformed);
        }
        let scheme = if secure { "wss" } else { "ws" };
        let default_port = if secure {
            DEFAULT_WSS_PORT
        } else {
            DEFAULT_WS_PORT
        };
        let port = match port {
            // A port equal to the default is omitted, not kept.
            Some(port) if port != default_port => Some(port),
            _ => None,
        };
        let mut canonical =
            String::with_capacity(scheme.len() + 3 + host.len() + 6 + RELAY_PATH.len());
        canonical.push_str(scheme);
        canonical.push_str("://");
        canonical.push_str(&host);
        if let Some(port) = port {
            canonical.push(':');
            canonical.push_str(&port.to_string());
        }
        canonical.push_str(RELAY_PATH);
        Ok(Self { canonical })
    }

    /// The canonical string that is signed.
    pub fn as_str(&self) -> &str {
        &self.canonical
    }
}

impl fmt::Display for RelayEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl fmt::Debug for RelayEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

/// Splits `host`, `host:port`, `[v6]` or `[v6]:port`. Validation happens after
/// the caller lowercases the host.
fn split_authority(authority: &str) -> Result<(String, Option<u16>), Error> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed.split_once(']').ok_or(Error::Malformed)?;
        let port = match tail {
            "" => None,
            tail => Some(parse_port(tail.strip_prefix(':').ok_or(Error::Malformed)?)?),
        };
        return Ok((format!("[{host}]"), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => Ok((host.to_owned(), Some(parse_port(port)?))),
        None => Ok((authority.to_owned(), None)),
    }
}

fn parse_port(digits: &str) -> Result<u16, Error> {
    let is_digits =
        (1..=5).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit());
    if !is_digits {
        return Err(Error::Malformed);
    }
    // Leading zeros are accepted; the canonical form is written from the value.
    digits
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or(Error::Malformed)
}

/// Lowercase host: a bracketed IPv6 literal, or dot-separated labels.
fn is_valid_host(host: &str) -> bool {
    if let Some(literal) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return !literal.is_empty()
            && literal
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b':' || byte == b'.');
    }
    host.len() <= MAX_HOST_LEN
        && host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// A relay's authentication challenge: its endpoint plus the nonce issued for
/// one connection.
#[derive(Clone, PartialEq, Eq)]
pub struct BindChallenge {
    endpoint: RelayEndpoint,
    nonce: [u8; CHALLENGE_NONCE_LEN],
}

impl BindChallenge {
    /// The endpoint must be the one the client configured locally, never one
    /// taken from the CHALLENGE frame.
    pub fn new(endpoint: RelayEndpoint, nonce: [u8; CHALLENGE_NONCE_LEN]) -> Self {
        Self { endpoint, nonce }
    }

    /// The endpoint bound into the transcript.
    pub fn endpoint(&self) -> &RelayEndpoint {
        &self.endpoint
    }

    /// The relay's one-time nonce.
    pub fn nonce(&self) -> &[u8; CHALLENGE_NONCE_LEN] {
        &self.nonce
    }

    /// `kard/relay-bind/v1\0 | identity id | nonce | endpoint length (u16) | endpoint`
    pub fn transcript(&self, id: &IdentityId) -> Result<Vec<u8>, Error> {
        let endpoint = self.endpoint.as_str();
        let length = u16::try_from(endpoint.len()).map_err(|_| Error::Malformed)?;
        let mut out = Vec::with_capacity(
            BIND_DOMAIN.len() + CHALLENGE_NONCE_LEN + id.as_bytes().len() + 2 + endpoint.len(),
        );
        out.extend_from_slice(BIND_DOMAIN);
        out.extend_from_slice(id.as_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(endpoint.as_bytes());
        Ok(out)
    }
}

impl fmt::Debug for BindChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindChallenge")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

/// Both signatures over the binding transcript: Ed25519, then ML-DSA-65.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BindProof(DualSignature);

impl fmt::Debug for BindProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindProof").finish_non_exhaustive()
    }
}

impl BindProof {
    /// Parses exactly the AUTH frame body.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        DualSignature::from_bytes(bytes).map(Self)
    }

    /// Both signatures over the binding transcript: Ed25519, then ML-DSA-65.
    ///
    /// [`DualSignature::from_parts`] is not used because the AUTH frame body is
    /// exactly this value.
    pub fn to_bytes(&self) -> [u8; DUAL_SIGNATURE_LEN] {
        self.0.to_bytes()
    }
}

/// Signs the binding transcript for `challenge` with `identity`.
///
/// ML-DSA is hedged, hence the random source.
#[cfg(feature = "secret")]
pub fn prove_binding(
    identity: &SecretIdentity,
    challenge: &BindChallenge,
    rng: &mut impl TryCryptoRng,
) -> Result<BindProof, Error> {
    let transcript = challenge.transcript(&identity.id())?;
    sign_dual(identity.ed25519(), identity.ml_dsa_65(), &transcript, rng).map(BindProof)
}

/// Verifies `proof` against `public` and `challenge`. A valid proof proves
/// control of both signing keys of that identity for that nonce and endpoint.
pub fn verify_binding(
    public: &PublicIdentity,
    challenge: &BindChallenge,
    proof: &BindProof,
) -> Result<(), Error> {
    let transcript = challenge.transcript(&identity_id(public))?;
    verify_dual(public, &transcript, &proof.0)
}

#[cfg(test)]
#[path = "bind_tests.rs"]
mod tests;
