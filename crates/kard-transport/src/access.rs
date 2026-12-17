//! The optional access token of a private relay.
//!
//! A relay may require a bearer token with the WebSocket upgrade. It is an
//! admission filter for private deployments, nothing more: it protects the
//! relay from open use, and is not an identity and not part of any signed
//! transcript. It travels in the `Authorization` header of the upgrade request,
//! never in the URL, where proxies and logs would keep it.

/// Shortest token accepted. A shorter string cannot be a high-entropy secret.
pub const MIN_ACCESS_TOKEN_LEN: usize = 32;
/// Longest token accepted. Bounds what the relay reads and compares.
pub const MAX_ACCESS_TOKEN_LEN: usize = 512;

/// Checks that `token` can be used as a bearer token: between
/// [`MIN_ACCESS_TOKEN_LEN`] and [`MAX_ACCESS_TOKEN_LEN`] characters, all of
/// them visible ASCII. That makes it a valid header value that needs no
/// escaping and carries no control character.
pub fn check_access_token(token: &str) -> Result<(), crate::error::Error> {
    let valid = (MIN_ACCESS_TOKEN_LEN..=MAX_ACCESS_TOKEN_LEN).contains(&token.len())
        && token.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
    if valid {
        Ok(())
    } else {
        Err(crate::error::Error::Protocol(
            "access token must be 32 to 512 visible ASCII characters",
        ))
    }
}

/// Whether `presented` is `expected`.
///
/// The loop always runs over the longer of the two inputs, so the time depends
/// on their lengths (which a header size exposes anyway) and never on where
/// they differ. It is correct for any two strings, not only checked tokens.
pub fn access_token_matches(presented: &str, expected: &str) -> bool {
    let mut difference = u8::from(presented.len() != expected.len());
    for at in 0..presented.len().max(expected.len()) {
        difference |= byte_at(presented, at) ^ byte_at(expected, at);
    }
    difference == 0
}

/// Token bytes are never NUL, so a missing position reads as a value that
/// differs from every real one.
fn byte_at(token: &str, at: usize) -> u8 {
    token.as_bytes().get(at).copied().unwrap_or(0)
}

#[cfg(test)]
#[path = "access_tests.rs"]
mod tests;
