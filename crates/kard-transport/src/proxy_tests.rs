#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

//! Proxies as they are written, and the one encoding this module needs. The
//! tunnel itself is exercised in `ws_tests.rs`, against proxies under the
//! test's control.

use super::*;

#[test]
fn a_proxy_is_read_off_its_address() {
    let none = Proxy::parse("socks5://127.0.0.1:7890").unwrap();
    assert_eq!(none.kind(), ProxyKind::Socks5);
    assert_eq!(none.host(), "127.0.0.1");
    assert_eq!(none.port(), 7890);
    assert_eq!(none.login(), None);
    assert_eq!(none.to_string(), "socks5://127.0.0.1:7890");

    // The name is always resolved by the proxy, so `socks5h` is the same.
    assert_eq!(
        Proxy::parse("socks5h://proxy.example:1080").unwrap(),
        Proxy::new(ProxyKind::Socks5, "proxy.example", 1080, None).unwrap()
    );
    // The scheme is not case-sensitive, and neither is space around it.
    assert_eq!(Proxy::parse("  SOCKS5://127.0.0.1:7890 ").unwrap(), none);
    assert_eq!(
        Proxy::parse("http://proxy.example:3128").unwrap(),
        Proxy::new(ProxyKind::Http, "proxy.example", 3128, None).unwrap()
    );
}

#[test]
fn an_ipv6_proxy_keeps_its_brackets_when_shown() {
    let proxy = Proxy::parse("socks5://[2001:db8::1]:7890").unwrap();
    assert_eq!(proxy.host(), "2001:db8::1");
    assert_eq!(proxy.to_string(), "socks5://[2001:db8::1]:7890");
    // Brackets are accepted around the host of one built from settings.
    assert_eq!(
        Proxy::new(ProxyKind::Socks5, "[2001:db8::1]", 7890, None).unwrap(),
        proxy
    );
}

#[test]
fn a_login_is_read_and_never_shown() {
    let proxy = Proxy::parse("http://alice:p%40ss%3Aw%25rd@10.0.0.1:8080").unwrap();
    assert_eq!(proxy.kind(), ProxyKind::Http);
    let login = proxy.login().unwrap();
    assert_eq!(login.user(), "alice");
    assert_eq!(login.password(), "p@ss:w%rd");
    // The address is shown; the login is not, by either trait.
    assert_eq!(proxy.to_string(), "http://10.0.0.1:8080");
    assert_eq!(format!("{proxy:?}"), "http://10.0.0.1:8080");
    assert_eq!(format!("{login:?}"), "Login { .. }");

    // The last `@` ends the login, so a password may hold one as it is.
    let raw = Proxy::parse("http://bob:a@b@127.0.0.1:3128").unwrap();
    assert_eq!(raw.login().unwrap().password(), "a@b");
    // A SOCKS5 proxy takes a login as well.
    let socks = Proxy::parse("socks5://bob:secret@127.0.0.1:1080").unwrap();
    assert_eq!(socks.login(), Some(&Login::new("bob", "secret").unwrap()));
}

#[test]
fn what_is_not_a_proxy_is_refused() {
    let cases = [
        ("", "that is not a proxy"),
        ("127.0.0.1:7890", "that is not a proxy"),
        ("ftp://127.0.0.1:21", "ftp is not a kind of proxy"),
        ("127.0.0.1:21", "that is not a proxy"),
        ("socks5://127.0.0.1", "a proxy needs a port"),
        ("socks5://127.0.0.1:", "is not a port"),
        ("socks5://127.0.0.1:7890/", "is not a port"),
        ("socks5://127.0.0.1:0", "may not be 0"),
        ("socks5://127.0.0.1:65536", "not a port from 1 to 65535"),
        ("socks5://[::1", "between [ and ]"),
        ("socks5://[::1]7890", "needs a port"),
        ("socks5://", "needs a port"),
        ("http://:7890", "needs a host"),
        ("socks5://bad host:7890", "is not a host a proxy can be at"),
        ("socks5://[bad]:7890", "between [ and ]"),
        (
            "http://bob@127.0.0.1:8080",
            "username and a password with : between",
        ),
        (
            "http://bo%3Ab:pw@127.0.0.1:8080",
            "username may not contain :",
        ),
        (
            "http://alice:%4@127.0.0.1:8080",
            "not followed by two hexadecimal digits",
        ),
        (
            "http://alice:%zz@127.0.0.1:8080",
            "not followed by two hexadecimal digits",
        ),
        ("http://alice:s3 cret@127.0.0.1:8080", "no spaces"),
    ];
    for (url, expected) in cases {
        let error = Proxy::parse(url).unwrap_err();
        assert!(error.contains(expected), "{url:?}: {error}");
    }
}

#[test]
fn no_error_repeats_what_may_be_a_password() {
    let secret = "s3cret-hunter2";
    let cases = [
        // A scheme that is not known.
        format!("ftp://alice:{secret}@127.0.0.1:21"),
        // No scheme at all.
        format!("alice:{secret}@127.0.0.1:8080"),
        format!("{secret}@127.0.0.1:8080"),
        // A login that is whole, in front of an address that is not.
        format!("http://alice:{secret}@127.0.0.1"),
        format!("http://alice:{secret}@127.0.0.1:0"),
        format!("http://alice:{secret}@[::1"),
        // A login that is not whole.
        format!("http://alice:{secret}%x@127.0.0.1:8080"),
        format!("http://alice:{secret} word@127.0.0.1:8080"),
        format!("http://alice:{secret}%@127.0.0.1:8080"),
        format!("ftp://alice:{secret}@127.0.0.1:8080/"),
    ];
    for url in cases {
        let error = Proxy::parse(&url).unwrap_err();
        for part in ["s3cret", "hunter2", secret] {
            assert!(!error.contains(part), "{url:?}: {error:?}");
        }
    }
}

#[test]
fn a_login_holds_what_a_proxy_can_be_asked_and_nothing_else() {
    assert!(Login::new("alice", "hunter2").is_ok());
    // One byte of either is the least SOCKS5 carries, and 255 the most.
    assert!(Login::new("a", "p").is_ok());
    assert!(Login::new(&"u".repeat(255), &"p".repeat(255)).is_ok());

    let cases = [
        (String::new(), "pw".to_owned(), "username may not be empty"),
        (
            "alice".to_owned(),
            String::new(),
            "password may not be empty",
        ),
        ("u".repeat(256), "pw".to_owned(), "at most 255"),
        ("alice".to_owned(), "p".repeat(256), "at most 255"),
        (
            "a:b".to_owned(),
            "pw".to_owned(),
            "username may not contain :",
        ),
        ("alice bob".to_owned(), "pw".to_owned(), "no spaces"),
        ("alice".to_owned(), "a b".to_owned(), "no spaces"),
        ("alice".to_owned(), "line\nbreak".to_owned(), "no spaces"),
        ("alice".to_owned(), "tab\there".to_owned(), "no spaces"),
        ("alice".to_owned(), "\u{1b}[31m".to_owned(), "no spaces"),
        ("alice".to_owned(), "密码".to_owned(), "no spaces"),
    ];
    for (user, password, expected) in cases {
        let error = Login::new(&user, &password).unwrap_err();
        assert!(error.contains(expected), "{user:?}: {error}");
    }
}

#[test]
fn a_proxy_built_from_settings_is_checked_like_one_that_is_read() {
    assert_eq!(
        Proxy::new(ProxyKind::Http, "", 8080, None).unwrap_err(),
        "a proxy needs a host"
    );
    assert_eq!(
        Proxy::new(ProxyKind::Http, "127.0.0.1", 0, None).unwrap_err(),
        "a proxy's port may not be 0"
    );
    // What is said of a host that is not one is cut, as everything shown is.
    let long = "a".repeat(254);
    let error = Proxy::new(ProxyKind::Http, &long, 8080, None).unwrap_err();
    assert_eq!(
        error,
        format!(
            "{} is not a host a proxy can be at: a name, or an IP address",
            "a".repeat(64)
        )
    );
    assert!(Proxy::new(ProxyKind::Http, &"a".repeat(253), 8080, None).is_ok());
}

#[test]
fn what_a_socks5_proxy_answers_is_sorted_by_whether_trying_again_can_help() {
    // RFC 1928, section 6.
    let cases = [
        (0x01, "the proxy could not connect to the relay", false),
        (
            0x02,
            "the proxy's rules do not allow connecting to the relay",
            true,
        ),
        (
            0x03,
            "from the proxy, the relay's network is unreachable",
            false,
        ),
        (0x04, "from the proxy, the relay is unreachable", false),
        (0x05, "the relay refused the proxy's connection", false),
        (
            0x06,
            "the proxy's attempt to reach the relay ran out of time",
            false,
        ),
        (0x07, "the proxy does not offer the CONNECT command", true),
        (
            0x08,
            "the proxy does not connect to addresses of the relay's kind",
            true,
        ),
        (0x63, "the proxy would not connect to the relay", false),
    ];
    for (code, what, setting) in cases {
        assert_eq!(
            refused_by_socks5(code),
            Refusal {
                what: what.to_owned(),
                setting
            },
            "{code:#04x}"
        );
    }
}

#[test]
fn base64_is_the_alphabet_rfc_4648_gives() {
    // The test vectors of RFC 4648, section 10.
    let cases: [(&[u8], &str); 9] = [
        (b"", ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
        // What a login looks like on the wire.
        (b"alice:hunter2", "YWxpY2U6aHVudGVyMg=="),
        (b"\x00\xff\xfe", "AP/+"),
    ];
    for (bytes, expected) in cases {
        assert_eq!(
            base64(bytes).as_str(),
            expected,
            "{bytes:?}: {}",
            base64(bytes).as_str()
        );
    }
}
