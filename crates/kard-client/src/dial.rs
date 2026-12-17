//! Reaching a relay: a WebSocket connection, authenticated as one identity.

use std::path::Path;
use std::sync::Arc;

use getrandom::SysRng;
use kard_core::{RelayEndpoint, SecretIdentity, prove_binding};
use kard_transport::{ConnectOptions, Error, Proxy, WebSocketTransport};

use crate::keyfile;
use crate::session::Dial;

/// One client's way of reaching one relay.
pub struct RelayDial {
    endpoint: RelayEndpoint,
    public: kard_core::PublicIdentity,
    /// Shared so that every attempt can prove the identity. The transport
    /// never sees it: only what it hands back from the proof.
    identity: Arc<SecretIdentity>,
    options: ConnectOptions,
}

impl RelayDial {
    /// Connects to `endpoint` as `identity`, with `options`.
    pub fn new(
        identity: Arc<SecretIdentity>,
        endpoint: RelayEndpoint,
        options: ConnectOptions,
    ) -> Self {
        Self {
            endpoint,
            public: identity.public().clone(),
            identity,
            options,
        }
    }

    /// The same, from what a user configures: the relay's address, the file a
    /// private relay's access token is in, and the proxy to go through.
    ///
    /// The token is read here, once, and held for as long as this is. The
    /// errors are what a user has to act on, so they say which of the two
    /// files or the address was wrong; none of them can carry the token or a
    /// proxy's password.
    pub fn configured(
        identity: Arc<SecretIdentity>,
        endpoint: &str,
        token_file: Option<&Path>,
        proxy: Option<&Proxy>,
    ) -> Result<Self, String> {
        let parsed = RelayEndpoint::parse(endpoint)
            .map_err(|error| format!("{endpoint} is not a kard relay address ({error})"))?;
        let mut options = ConnectOptions::default();
        if let Some(file) = token_file {
            options = options.with_access_token(keyfile::read_token(file)?);
        }
        if let Some(proxy) = proxy {
            options = options.with_proxy(proxy.clone());
        }
        Ok(Self::new(identity, parsed, options))
    }

    /// The relay, as its address says.
    pub fn endpoint(&self) -> &RelayEndpoint {
        &self.endpoint
    }
}

impl Dial for RelayDial {
    type Connection = WebSocketTransport;

    async fn dial(&self) -> Result<WebSocketTransport, Error> {
        WebSocketTransport::connect(
            &self.endpoint,
            &self.public,
            // What the transport passes is built from the relay's nonce and
            // the address it was reached at, and nothing else the relay sent.
            |challenge| prove_binding(&self.identity, challenge, &mut SysRng),
            self.options.clone(),
        )
        .await
    }
}

#[cfg(test)]
#[path = "dial_tests.rs"]
mod tests;
