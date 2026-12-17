//! Tests for [`crate::admission`].

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use super::*;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn kard() -> Upgrade<'static> {
    Upgrade {
        method: "GET",
        path: "/v1/ws",
        websocket: true,
        subprotocols: vec!["kard-relay.v1".to_owned()],
        authorization: None,
    }
}

#[test]
fn an_open_relay_takes_the_kard_upgrade() {
    admit(&kard(), None).unwrap();
    // A token presented to an open relay is harmless.
    let with_token = Upgrade {
        authorization: Some("Bearer anything"),
        ..kard()
    };
    admit(&with_token, None).unwrap();
}

#[test]
fn anything_that_is_not_the_kard_upgrade_is_not_found() {
    let variants: Vec<Upgrade<'static>> = vec![
        Upgrade {
            method: "POST",
            ..kard()
        },
        Upgrade {
            method: "get",
            ..kard()
        },
        Upgrade {
            path: "/",
            ..kard()
        },
        Upgrade {
            path: "/v1/ws/",
            ..kard()
        },
        Upgrade {
            path: "/v1/WS",
            ..kard()
        },
        Upgrade {
            websocket: false,
            ..kard()
        },
        Upgrade {
            subprotocols: vec![],
            ..kard()
        },
        Upgrade {
            subprotocols: vec!["kard-relay.v2".to_owned()],
            ..kard()
        },
        // The subprotocol name is matched exactly.
        Upgrade {
            subprotocols: vec!["KARD-RELAY.V1".to_owned()],
            ..kard()
        },
        Upgrade {
            subprotocols: vec!["kard-relay.v1x".to_owned()],
            ..kard()
        },
        Upgrade::default(),
    ];
    for upgrade in &variants {
        assert_eq!(admit(upgrade, None), Err(Refusal::NotFound), "{upgrade:?}");
        assert_eq!(
            admit(upgrade, Some(TOKEN)),
            Err(Refusal::NotFound),
            "{upgrade:?}"
        );
    }
    // Among other offers, kard's is enough.
    let among_others = Upgrade {
        subprotocols: vec!["chat.example".to_owned(), "kard-relay.v1".to_owned()],
        ..kard()
    };
    admit(&among_others, None).unwrap();
}

#[test]
fn a_private_relay_takes_only_the_right_bearer_token() {
    let with = |authorization: Option<&'static str>| Upgrade {
        authorization,
        ..kard()
    };
    admit(
        &with(Some("Bearer 0123456789abcdef0123456789abcdef")),
        Some(TOKEN),
    )
    .unwrap();
    for wrong in [
        None,
        Some("Bearer 0123456789abcdef0123456789abcdee"),
        Some("Bearer "),
        Some("Bearer"),
        Some("0123456789abcdef0123456789abcdef"),
        Some("Basic 0123456789abcdef0123456789abcdef"),
        Some("bearer 0123456789abcdef0123456789abcdef"),
        Some("Bearer  0123456789abcdef0123456789abcdef"),
        Some("Bearer 0123456789abcdef0123456789abcdef "),
        Some("Bearer 0123456789abcdef0123456789abcdefx"),
        Some("Bearer x0123456789abcdef0123456789abcdef"),
        Some("Bearer 0123456789abcdef0123456789abcdef\r\nX-Evil: 1"),
    ] {
        assert_eq!(
            admit(&with(wrong), Some(TOKEN)),
            Err(Refusal::Unauthorized),
            "{wrong:?}"
        );
    }
}

#[test]
fn a_relay_with_an_unusable_token_stays_closed() {
    let unusable = ["", "short", "has a space in it .............."]
        .map(String::from)
        .into_iter()
        .chain(["é".repeat(40)]);
    for bad in unusable {
        let right = Upgrade {
            authorization: Some("Bearer 0123456789abcdef0123456789abcdef"),
            ..kard()
        };
        assert_eq!(
            admit(&right, Some(&bad)),
            Err(Refusal::Unauthorized),
            "{bad:?}"
        );
    }
}

#[test]
fn refusals_say_nothing() {
    assert_eq!(Refusal::NotFound.status(), 404);
    assert_eq!(Refusal::Unauthorized.status(), 401);
    assert_eq!(Refusal::NotFound.body(), "not found");
    assert_eq!(Refusal::Unauthorized.body(), "unauthorized");
}
