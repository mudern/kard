#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use kard_client::Login;

use super::*;
use crate::test_support::{identity, scratch};

fn words(line: &[&str]) -> Vec<String> {
    line.iter().map(|word| (*word).to_owned()).collect()
}

#[test]
fn every_command_reads_its_arguments() {
    let Command::Keygen { out } =
        Command::parse(&words(&["keygen", "--out", "alice.key"])).unwrap()
    else {
        panic!("keygen");
    };
    assert_eq!(out, PathBuf::from("alice.key"));

    let Command::Export { key, out } = Command::parse(&words(&[
        "export",
        "--key",
        "alice.key",
        "--out",
        "alice.pub",
    ]))
    .unwrap() else {
        panic!("export");
    };
    assert_eq!(
        (key, out),
        (PathBuf::from("alice.key"), PathBuf::from("alice.pub"))
    );

    for line in [
        vec!["id", "--key", "alice.key"],
        vec!["id", "--pub", "bob.pub"],
    ] {
        let Command::Id { key, public } = Command::parse(&words(&line)).unwrap() else {
            panic!("id");
        };
        let named = [key, public].into_iter().flatten().count();
        assert_eq!(named, 1);
    }

    let with_proxy = "socks5://127.0.0.1:7890";
    for line in [
        vec!["connect", "--key", "alice.key", "wss://relay.example/v1/ws"],
        vec!["connect", "wss://relay.example/v1/ws", "--key", "alice.key"],
        vec![
            "connect",
            "--key",
            "alice.key",
            "--token-file",
            "relay.token",
            "wss://relay.example/v1/ws",
        ],
        vec![
            "connect",
            "--key",
            "alice.key",
            "--proxy",
            with_proxy,
            "--token-file",
            "relay.token",
            "wss://relay.example/v1/ws",
        ],
        vec![
            "connect",
            "--key",
            "alice.key",
            "--proxy-file",
            "proxy.address",
            "wss://relay.example/v1/ws",
        ],
    ] {
        let Command::Connect {
            key,
            token_file,
            proxy,
            proxy_file,
            endpoint,
        } = Command::parse(&words(&line)).unwrap()
        else {
            panic!("connect");
        };
        assert_eq!(key, PathBuf::from("alice.key"));
        assert_eq!(endpoint, "wss://relay.example/v1/ws");
        assert_eq!(
            token_file,
            line.contains(&"--token-file")
                .then(|| PathBuf::from("relay.token"))
        );
        // Taken as it is written; whether it is a proxy is for `run` to say.
        assert_eq!(
            proxy,
            line.contains(&"--proxy").then(|| with_proxy.to_owned())
        );
        assert_eq!(
            proxy_file,
            line.contains(&"--proxy-file")
                .then(|| PathBuf::from("proxy.address"))
        );
    }
}

#[test]
fn a_proxy_with_a_login_is_refused_on_the_command_line() {
    let plain = Proxy::parse("socks5://127.0.0.1:7890").unwrap();
    assert_eq!(without_login(plain.clone()).unwrap(), plain);
    let told = Proxy::parse("http://alice:s3cret-hunter2@127.0.0.1:8080").unwrap();
    let error = without_login(told).unwrap_err();
    assert!(
        error.starts_with(
            "the proxy http://127.0.0.1:8080 was given a username and password, which may not be \
             written on a command line"
        ),
        "{error}"
    );
    // Where they go instead.
    assert!(error.ends_with("give that as --proxy-file"), "{error}");
    // The address is said; the login is not.
    for part in ["alice", "s3cret", "hunter2"] {
        assert!(!error.contains(part), "{error}");
    }
    // Said by `connect` too, not only by the helper.
    let error = proxy_of(Some("socks5://alice:s3cret-hunter2@127.0.0.1:1080"), None).unwrap_err();
    assert!(
        !error.contains("s3cret") && !error.contains("hunter2"),
        "{error}"
    );
}

#[test]
fn a_proxy_file_holds_what_a_command_line_may_not() {
    assert_eq!(proxy_of(None, None).unwrap(), None);
    let plain = Proxy::parse("http://proxy.example:8080").unwrap();
    assert_eq!(
        proxy_of(Some("http://proxy.example:8080"), None).unwrap(),
        Some(plain)
    );

    let dir = scratch("proxy-file");
    let file = dir.join("proxy.address");
    let address = "socks5://alice:s3cret-hunter2@127.0.0.1:1080";
    fs::write(&file, format!("{address}\n")).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();

    // Read as `--proxy` would have to refuse it, login and all.
    let read = proxy_of(None, Some(&file)).unwrap().unwrap();
    assert_eq!(read, Proxy::parse(address).unwrap());
    assert_eq!(read.login().map(Login::user), Some("alice"));
    assert_eq!(read.to_string(), "socks5://127.0.0.1:1080");

    // Both at once is not a choice.
    let error = proxy_of(Some("socks5://127.0.0.1:1080"), Some(&file)).unwrap_err();
    assert!(error.contains("one of them"), "{error}");

    #[cfg(unix)]
    {
        // A file others could read is refused, and nothing of it is said.
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let error = proxy_of(None, Some(&file)).unwrap_err();
        assert!(error.contains("0600"), "{error}");
        assert!(
            !error.contains("s3cret") && !error.contains("hunter2"),
            "{error}"
        );
    }

    // Nor when what it holds is not a proxy's address.
    #[cfg(unix)]
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&file, "s3cret-hunter2 and nothing else\n").unwrap();
    let error = proxy_of(None, Some(&file)).unwrap_err();
    assert!(!error.is_empty(), "it must be refused");
    assert!(
        !error.contains("s3cret") && !error.contains("hunter2"),
        "{error}"
    );

    let error = proxy_of(None, Some(&dir.join("missing"))).unwrap_err();
    assert!(error.contains("could not open"), "{error}");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn what_is_not_understood_is_refused() {
    for (line, expected) in [
        (vec![], "no command"),
        (vec!["frobnicate"], "unknown command"),
        (vec!["keygen"], "--out is missing"),
        (vec!["keygen", "--out"], "needs a value"),
        (vec!["keygen", "--out", "--key"], "needs a value"),
        (vec!["keygen", "--out", "a", "--out", "b"], "more than once"),
        (
            vec!["keygen", "--out", "a", "--what", "b"],
            "not understood",
        ),
        (vec!["keygen", "--out", "a", "stray"], "not understood"),
        (vec!["keygen", "alice.key"], "--out is missing"),
        (vec!["export", "--key", "a"], "--out is missing"),
    ] {
        let error = Command::parse(&words(&line)).unwrap_err();
        assert!(error.contains(expected), "{line:?}: {error}");
    }
    // `id` with both, or neither, is for `run` to refuse, not the parser.
    let Command::Id { key, public } =
        Command::parse(&words(&["id", "--key", "a", "--pub", "b"])).unwrap()
    else {
        panic!("id");
    };
    assert!(key.is_some() && public.is_some());
    let Command::Id { key, public } = Command::parse(&words(&["id"])).unwrap() else {
        panic!("id");
    };
    assert!(key.is_none() && public.is_none());
}

#[test]
fn one_word_that_is_a_file_is_the_terminal_client_s_settings() {
    // What is no file is a mistyped command, as before.
    let error = Command::parse(&words(&["no-such-settings.config"])).unwrap_err();
    assert_eq!(error, "unknown command no-such-settings.config");
    // A file is given to kard-tui as it was written, wherever it is.
    let dir = scratch("open");
    let file = dir.join("alice.config");
    fs::write(&file, "").unwrap();
    let written = file.display().to_string();
    let found = Command::parse(&words(&[written.as_str()])).unwrap();
    assert!(
        matches!(&found, Command::Open { file: found } if *found == file),
        "{found:?}"
    );
    let found = Command::parse(&words(&["Cargo.toml"])).unwrap();
    assert!(matches!(found, Command::Open { .. }), "{found:?}");
    // More than that one word is not a file of settings.
    let error = Command::parse(&words(&["Cargo.toml", "too"])).unwrap_err();
    assert_eq!(error, "unknown command Cargo.toml");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_usage_names_the_terminal_client_s_way_in() {
    assert!(USAGE.contains("kard <file>"));
}

#[test]
fn connect_needs_the_relay_address() {
    let error = Command::parse(&words(&["connect", "--key", "alice.key"])).unwrap_err();
    assert!(error.contains("needs the relay's address"), "{error}");
    let error = Command::parse(&words(&[
        "connect",
        "--key",
        "alice.key",
        "wss://a.example/v1/ws",
        "wss://b.example/v1/ws",
    ]))
    .unwrap_err();
    assert!(error.contains("too many arguments"), "{error}");
    // A path or an address may look like anything but a flag.
    let Command::Connect { endpoint, .. } = Command::parse(&words(&[
        "connect",
        "--key",
        "-weird-name.key",
        "ws://127.0.0.1:8787/v1/ws",
    ]))
    .unwrap() else {
        panic!("connect");
    };
    assert_eq!(endpoint, "ws://127.0.0.1:8787/v1/ws");
}

#[test]
fn id_is_the_fingerprint_and_one_ended_line() {
    let identity = identity(7);
    let line = id_line(identity.public());
    assert_eq!(line, format!("{}\n", identity.id().to_hex()));
    // 64 hexadecimal characters, then the newline and nothing after it.
    assert_eq!(line.len(), 65);
    assert!(line.starts_with(|character: char| character.is_ascii_hexdigit()));
}

#[test]
fn keygen_and_export_end_with_one_line() {
    let identity = identity(8);
    let line = wrote_line(Path::new("keys/alice.key"), &identity.id());
    assert_eq!(
        line,
        format!(
            "wrote keys/alice.key for identity {}\n",
            identity.id().to_hex()
        )
    );
    // One newline, the last one: a shell prompt must start on the next line.
    let bare = line.strip_suffix('\n').unwrap();
    assert!(!bare.contains(['\n', '\r']));
}

#[test]
fn usage_is_whole_lines() {
    assert!(USAGE.starts_with("kard:"));
    assert!(USAGE.ends_with('\n'));
}
