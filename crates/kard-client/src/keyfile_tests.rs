#![cfg(unix)]
#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use kard_core::{PUBLIC_IDENTITY_LEN, SECRET_IDENTITY_LEN, SecretIdentity, identity_id};

use super::*;
use crate::test_support::{identity, scratch};

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// A private key file in a directory of the test's own.
fn a_key(name: &str) -> (PathBuf, SecretIdentity) {
    let path = scratch(name).join("alice.key");
    let alice = identity(1);
    write_key(&path, &alice).unwrap();
    (path, alice)
}

#[test]
fn a_private_key_file_is_0600_and_reads_back() {
    let (path, alice) = a_key("key-round-trip");
    assert_eq!(
        fs::metadata(&path).unwrap().len(),
        SECRET_IDENTITY_LEN as u64
    );
    assert_eq!(mode(&path), 0o600);
    let loaded = read_key(&path).unwrap();
    assert_eq!(loaded.id(), alice.id());
    // No framing and no text: the first byte is the version.
    assert_eq!(fs::read(&path).unwrap()[0], 1);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn a_key_file_is_never_overwritten() {
    let (path, alice) = a_key("key-once");
    let before = fs::read(&path).unwrap();
    let error = write_key(&path, &identity(2)).unwrap_err();
    assert!(error.contains("already exists"), "{error}");
    // What was there is still there, all of it.
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(read_key(&path).unwrap().id(), alice.id());
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn a_key_file_that_others_could_read_is_refused() {
    let (path, alice) = a_key("key-private");
    for open in [0o644, 0o664, 0o604, 0o640, 0o666] {
        fs::set_permissions(&path, fs::Permissions::from_mode(open)).unwrap();
        let error = read_key(&path).err().unwrap();
        assert!(error.contains(&format!("{open:03o}")), "{error}");
        assert!(error.contains("0600"), "{error}");
    }
    // Owner-only, however exactly: fine.
    for own in [0o600, 0o400, 0o700] {
        fs::set_permissions(&path, fs::Permissions::from_mode(own)).unwrap();
        assert_eq!(read_key(&path).unwrap().id(), alice.id());
    }
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn a_damaged_key_file_is_refused() {
    let (path, alice) = a_key("key-damaged");
    let good = alice.to_bytes().to_vec();

    let mut cut = good.clone();
    cut.pop();
    let mut long = good.clone();
    long.push(0);
    let mut version = good.clone();
    version[0] = 2;
    let mut variants: Vec<(&str, Vec<u8>)> = Vec::new();
    variants.push(("a byte short", cut));
    variants.push(("a byte long", long));
    variants.push(("another version", version));
    for (name, at) in [
        ("a seed changed", 5),
        ("another seed changed", 40),
        ("the public identity changed", 200),
    ] {
        let mut bent = good.clone();
        bent[at] ^= 1;
        variants.push((name, bent));
    }

    for (name, bytes) in variants {
        fs::write(&path, &bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let error = read_key(&path).err().unwrap();
        if bytes.len() != good.len() {
            assert!(error.contains("bytes where"), "{name}: {error}");
        } else {
            assert!(error.contains("not a kard private key"), "{name}: {error}");
        }
    }
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn a_directory_is_not_a_key_file() {
    let dir = scratch("key-directory");
    let error = read_key(&dir).err().unwrap();
    assert!(error.contains("not a regular file"), "{error}");
    let error = read_key(&dir.join("missing.key")).err().unwrap();
    assert!(error.contains("could not open"), "{error}");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_key_cannot_be_written_where_it_cannot_be_whole() {
    let dir = scratch("key-nowhere");
    let nowhere = dir.join("no-such-dir").join("alice.key");
    let error = write_key(&nowhere, &identity(1)).unwrap_err();
    assert!(error.contains("could not create"), "{error}");
    // A directory in the way.
    let error = write_key(&dir, &identity(1)).unwrap_err();
    assert!(error.contains("already exists"), "{error}");
    assert!(
        fs::read_dir(&dir).unwrap().next().is_none(),
        "nothing is left behind"
    );
    fs::remove_dir_all(dir).unwrap();
}

/// A public identity file in a directory of the test's own.
fn a_public(name: &str) -> (PathBuf, SecretIdentity, String) {
    let path = scratch(name).join("alice.pub");
    let alice = identity(1);
    write_public(&path, alice.public()).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    (path, alice, text)
}

#[test]
fn a_public_identity_file_is_text_and_reads_back() {
    let (path, alice, text) = a_public("public-round-trip");
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("kard-public-v1"));
    let hex: Vec<&str> = lines.collect();
    // 3201 bytes: 100 lines of 32 bytes, then one of a single byte.
    assert_eq!(hex.len(), 101);
    assert!(hex[..100].iter().all(|line| line.len() == 64));
    assert_eq!(hex[100].len(), 2);
    assert!(
        hex.iter()
            .all(|line| line.chars().all(|c| c.is_ascii_hexdigit()))
    );

    let loaded = read_public(&path).unwrap();
    assert_eq!(loaded.as_bytes(), alice.public().as_bytes());
    assert_eq!(identity_id(&loaded), alice.id());
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn a_public_identity_file_is_never_overwritten() {
    let (path, alice, before) = a_public("public-once");
    let error = write_public(&path, identity(2).public()).unwrap_err();
    assert!(error.contains("already exists"), "{error}");
    assert_eq!(fs::read_to_string(&path).unwrap(), before);
    assert_eq!(
        read_public(&path).unwrap().as_bytes(),
        alice.public().as_bytes()
    );
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn a_public_identity_file_must_be_exactly_one_identity() {
    let (path, alice, good) = a_public("public-strict");
    assert_eq!(
        read_public_text(&good).unwrap().as_bytes(),
        alice.public().as_bytes()
    );
    let hex: String = good.lines().skip(1).collect();
    // However the hexadecimal is spaced, and in either case.
    let spaced = format!(
        "{PUBLIC_HEADER}\n{}",
        hex.to_uppercase().replace('\n', " \r\n")
    );
    assert_eq!(
        read_public_text(&spaced).unwrap().as_bytes(),
        alice.public().as_bytes()
    );

    let (head, _) = hex.split_at(hex.len() - 1);
    let mut other = hex.clone();
    other.replace_range(..2, "02");
    let refused: [(&str, String); 9] = [
        ("empty", String::new()),
        ("no header", hex.clone()),
        ("another header", format!("kard-public-v2\n{hex}")),
        (
            "a header with something after it",
            format!("kard-public-v1 x\n{hex}"),
        ),
        ("a character short", format!("kard-public-v1\n{head}")),
        ("a byte more", format!("kard-public-v1\n{hex}00")),
        ("not hexadecimal", format!("kard-public-v1\n{hex}zz")),
        (
            "text after it",
            format!("kard-public-v1\n{hex}\nthis is alice"),
        ),
        ("not an identity", format!("kard-public-v1\n{other}")),
    ];
    for (name, text) in refused {
        let error = read_public_text(&text).unwrap_err();
        assert!(!error.is_empty(), "{name} must be refused");
    }
    // A file that is not text, or too large, is refused too.
    fs::write(&path, [0xff, 0xfe, 0xfd]).unwrap();
    assert!(read_public(&path).unwrap_err().contains("not text"));
    fs::write(&path, vec![b'0'; 16 * 1024 + 1]).unwrap();
    assert!(read_public(&path).unwrap_err().contains("too large"));
    assert_eq!(PUBLIC_IDENTITY_LEN, 3201);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn an_access_token_is_a_line_in_a_private_file() {
    let dir = scratch("token");
    let path = dir.join("relay.token");
    let token = "c2FtcGxlLXJlbGF5LXRva2VuLW5vdC1hLXJlYWwtb25l";
    fs::write(&path, format!("{token}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(read_token(&path).unwrap(), token);

    // The line ending an editor leaves is not part of it; CRLF too.
    for ending in ["", "\r\n", "\n\n"] {
        fs::write(&path, format!("{token}{ending}")).unwrap();
        assert_eq!(read_token(&path).unwrap(), token);
    }

    // It is a secret, and gets the same care as a key.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_token(&path).unwrap_err().contains("0600"));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    for (name, bytes) in [
        ("too short", &b"short"[..]),
        ("two lines", format!("{token}\n{token}").as_bytes()),
        ("not text", &[0xff, 0xfe, 0xfd][..]),
        ("too large", &vec![b'x'; 1025][..]),
    ] {
        fs::write(&path, bytes).unwrap();
        let error = read_token(&path).unwrap_err();
        assert!(!error.is_empty(), "{name} must be refused");
    }
    let error = read_token(&dir.join("missing.token")).unwrap_err();
    assert!(error.contains("could not open"), "{error}");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_proxy_address_with_its_login_is_one_line_of_a_private_file() {
    let dir = scratch("proxy-address");
    let path = dir.join("proxy.address");
    let address = "socks5://alice:s3cret-hunter2@127.0.0.1:1080";
    fs::write(&path, format!("{address}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(read_private_line(&path).unwrap(), address);

    // The line ending an editor leaves is not part of it; CRLF too.
    for ending in ["", "\r\n", "\n\n"] {
        fs::write(&path, format!("{address}{ending}")).unwrap();
        assert_eq!(read_private_line(&path).unwrap(), address);
    }

    // It is a secret, and gets the same care as a key.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let error = read_private_line(&path).unwrap_err();
    assert!(error.contains("0600"), "{error}");
    assert!(!error.contains("s3cret"), "{error}");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    for (name, bytes) in [
        ("two lines", format!("{address}\n{address}").as_bytes()),
        ("not text", &[0xff, 0xfe, 0xfd][..]),
        ("too large", &vec![b'x'; 1025][..]),
    ] {
        fs::write(&path, bytes).unwrap();
        let error = read_private_line(&path).unwrap_err();
        assert!(!error.is_empty(), "{name} must be refused");
        assert!(
            !error.contains("s3cret") && !error.contains("hunter2"),
            "{name}: {error}"
        );
    }
    let error = read_private_line(&dir.join("missing.address")).unwrap_err();
    assert!(error.contains("could not open"), "{error}");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_text_of_a_public_identity_is_read_wherever_its_spaces_are() {
    let alice = identity(1);
    let text = public_text(alice.public());
    // The header, then sixty-four hexadecimal characters on a line.
    assert!(text.starts_with("kard-public-v1\n"));
    let lines: Vec<&str> = text.lines().collect();
    // Thirty-two bytes on each line but the last, which holds what is left.
    let body = &lines[1..];
    let whole = PUBLIC_IDENTITY_LEN / BYTES_PER_LINE;
    assert!(
        body[..whole]
            .iter()
            .all(|line| line.len() == 2 * BYTES_PER_LINE)
    );
    assert_eq!(
        body[whole].len(),
        2 * (PUBLIC_IDENTITY_LEN % BYTES_PER_LINE)
    );
    assert_eq!(
        lines.len(),
        1 + PUBLIC_IDENTITY_LEN.div_ceil(BYTES_PER_LINE)
    );
    assert_eq!(read_public_text(&text).unwrap(), *alice.public());
    // Indented, on one line, with whatever whitespace: the same identity.
    let flat: String = text
        .chars()
        .filter(|unit| !unit.is_ascii_whitespace())
        .collect();
    assert_eq!(read_public_text(&flat).unwrap(), *alice.public());
    let indented: String = text.lines().map(|line| format!("    {line}\r\n")).collect();
    assert_eq!(read_public_text(&indented).unwrap(), *alice.public());
    // Uppercase is still hexadecimal.
    let upper = text
        .to_uppercase()
        .replacen("KARD-PUBLIC-V1", "kard-public-v1", 1);
    assert_eq!(read_public_text(&upper).unwrap(), *alice.public());
    // What is not one identity is refused, and said why.
    let too_many = format!("more than the {PUBLIC_IDENTITY_LEN} bytes of a public identity");
    let mut odd = text.trim_end().to_owned();
    odd.pop();
    for (text, expected) in [
        (String::new(), "the file is empty"),
        (
            "kard-public-v1\n".to_owned(),
            "0 bytes where a public identity is exactly",
        ),
        (format!("{text}\n00"), &too_many),
        // One hexadecimal character short of the last byte.
        (odd, "an odd number of hexadecimal characters"),
        (
            format!("kard-public-v1\n{}", "g".repeat(2 * PUBLIC_IDENTITY_LEN)),
            "only hexadecimal characters may follow the first line",
        ),
        (
            "kard-public-v2\n".to_owned(),
            "the first line must be kard-public-v1",
        ),
    ] {
        let error = read_public_text(&text).unwrap_err();
        assert!(error.contains(expected), "{text:?}: {error}");
    }
    // A file holds that text.
    let path = scratch("public-text").join("alice.pub");
    write_public(&path, alice.public()).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
