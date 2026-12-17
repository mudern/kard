#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

//! What `RelayDial::configured` accepts, and what it says about what it does
//! not. No connection is made here.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use kard_transport::Proxy;

use super::*;
use crate::test_support::{identity, scratch};

fn me() -> Arc<SecretIdentity> {
    Arc::new(identity(1))
}

/// A private relay's token file, as a user would have one.
fn token_file(dir: &Path) -> PathBuf {
    let file = dir.join("relay.token");
    fs::write(&file, "0123456789abcdef0123456789abcdef").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    file
}

#[test]
fn an_address_a_token_file_and_a_proxy_make_a_dial() {
    let dir = scratch("dial-configured");
    let token = token_file(&dir);
    let proxy = Proxy::parse("http://alice:hunter2@127.0.0.1:8080").unwrap();
    let dial = RelayDial::configured(
        me(),
        "wss://relay.example/v1/ws",
        Some(&token),
        Some(&proxy),
    )
    .unwrap();
    assert_eq!(dial.endpoint().as_str(), "wss://relay.example/v1/ws");

    // Either of the two may be left out.
    let plain = RelayDial::configured(me(), "wss://relay.example/v1/ws", None, None).unwrap();
    assert_eq!(plain.endpoint, dial.endpoint);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn what_is_wrong_is_said_to_be_wrong_in_the_order_it_is_read() {
    let dir = scratch("dial-wrong");
    let token = dir.join("relay.token");
    let proxy = Proxy::parse("socks5://127.0.0.1:7890").unwrap();

    // The address is read first, then the token; the proxy is whole by the time it is here.
    let error = RelayDial::configured(me(), "wss://relay.example/ws", Some(&token), Some(&proxy))
        .err()
        .unwrap();
    assert_eq!(
        error,
        "wss://relay.example/ws is not a kard relay address (malformed input)"
    );
    let error = RelayDial::configured(
        me(),
        "wss://relay.example/v1/ws",
        Some(&token),
        Some(&proxy),
    )
    .err()
    .unwrap();
    assert!(
        error.starts_with(&format!("{}: could not open", token.display())),
        "{error}"
    );
    let token = token_file(&dir);
    assert!(
        RelayDial::configured(
            me(),
            "wss://relay.example/v1/ws",
            Some(&token),
            Some(&proxy)
        )
        .is_ok()
    );
    fs::remove_dir_all(&dir).unwrap();
}
