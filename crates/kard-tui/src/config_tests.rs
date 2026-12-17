#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

//! The settings file: what is written, what is read, and what is refused
//! before anything is connected.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use super::*;
use crate::test_support::{identity, scratch};

#[cfg(unix)]
fn mode(path: &std::path::Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// A buddy's public identity, as the file carries it: the header and then the
/// hexadecimal, four spaces in.
fn carried(public: &PublicIdentity) -> String {
    let mut text = String::new();
    for line in keyfile::public_text(public).lines() {
        text.push_str("    ");
        text.push_str(line);
        text.push('\n');
    }
    text
}

#[test]
fn embedded_key_keeps_the_identity_when_the_config_is_saved() {
    let me = identity(1);
    let hex = Zeroizing::new(
        me.to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    );
    let source = Zeroizing::new(format!(
        "relay = ws://localhost:8787/v1/ws\nprivate-key = {}\n",
        hex.as_str()
    ));
    let mut settings = Settings::from_text(&source).unwrap();
    settings
        .add_buddy("bob", identity(2).public().clone())
        .unwrap();
    let dir = scratch("embedded-key");
    let file = dir.join("alice.config");
    settings.save(&file).unwrap();
    let back = Settings::load(&file).unwrap();
    assert_eq!(back.dial().unwrap().1.id(), me.id());
    assert_eq!(back.buddies.len(), 1);
    #[cfg(unix)]
    assert_eq!(mode(&file), 0o600);
    assert!(!format!("{back:?}").contains(hex.as_str()));
    assert!(Settings::from_text(&format!("key = alice.key\n{}", source.as_str())).is_err());
    assert!(Settings::from_text("private-key = bad").is_err());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn buddies_and_groups_are_written_in_sections_and_read_back() {
    let (bob, carol, dave) = (identity(2), identity(3), identity(4));
    let mut settings = this_much();
    settings.add_buddy("bob", bob.public().clone()).unwrap();
    settings.add_buddy("carol", carol.public().clone()).unwrap();
    settings.add_buddy("dave", dave.public().clone()).unwrap();
    settings.groups.push(Group {
        name: "friends".to_owned(),
        members: vec!["carol".to_owned(), "bob".to_owned()],
    });
    let text = settings.to_text();
    // The settings, then each group, then each buddy with the public identity
    // under four spaces, so that it is seen to belong to the section.
    let expected = format!(
        "{HEADER}{TEXT}\n[group friends]\nmembers = carol, bob\n\n[buddy bob]\npublic =\n{}\
         \n[buddy carol]\npublic =\n{}\n[buddy dave]\npublic =\n{}",
        carried(bob.public()),
        carried(carol.public()),
        carried(dave.public())
    );
    assert_eq!(text.as_str(), expected);
    assert_eq!(Settings::from_text(&text).unwrap(), settings);
    // Through the file, and back.
    let dir = scratch("settings-buddies");
    let file = dir.join("kard-tui.conf");
    settings.proxy_password = "hunter2".to_owned();
    settings.save(&file).unwrap();
    let back = Settings::load(&file).unwrap();
    assert_eq!(back, settings);
    assert_eq!(back.base, dir);
    #[cfg(unix)]
    assert_eq!(mode(&file), 0o600);
    // Who is looked up by identity.
    assert_eq!(
        back.buddy(&carol.id()).map(|buddy| buddy.name.as_str()),
        Some("carol")
    );
    assert_eq!(back.buddy(&identity(9).id()), None);
    // A name with spaces in it, and a group with a name of its own.
    let mut spaced = this_much();
    spaced.add_buddy("bob smith", bob.public().clone()).unwrap();
    spaced.groups.push(Group {
        name: "the friends".to_owned(),
        members: vec!["bob smith".to_owned()],
    });
    assert_eq!(Settings::from_text(&spaced.to_text()).unwrap(), spaced);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_file_a_person_wrote_by_hand_is_read() {
    let (bob, carol) = (identity(2), identity(3));
    let hers: String = keyfile::public_text(carol.public())
        .lines()
        .map(|line| format!("  {line}  \n"))
        .collect();
    let his: String = keyfile::public_text(bob.public())
        .lines()
        .skip(1)
        .map(|line| format!("\t{line}\n"))
        .collect::<String>()
        .trim_end()
        .to_owned();
    // Comments and blank lines everywhere, a group before the buddies it
    // names, `public` with nothing on its line and with the header on it.
    let text = format!(
        "# mine\n\nrelay=wss://relay.example/v1/ws\nkey = alice.key\n\n  # who I talk to\n\
         \n[group  friends]\nmembers = carol,\n    bob,\n    # a comment inside the list\n\
         \n[buddy carol]\n# her key\npublic =\n{hers}\n\n\
         [buddy bob]\npublic = kard-public-v1\n{his}"
    );
    let settings = Settings::from_text(&text).unwrap();
    assert_eq!(settings.relay, "wss://relay.example/v1/ws");
    assert_eq!(settings.key, "alice.key");
    let names: Vec<&str> = settings
        .buddies
        .iter()
        .map(|buddy| buddy.name.as_str())
        .collect();
    assert_eq!(names, ["carol", "bob"]);
    assert!(settings.buddies[0].public == *carol.public());
    assert!(settings.buddies[1].public == *bob.public());
    assert_eq!(settings.groups.len(), 1);
    assert_eq!(settings.groups[0].name, "friends");
    assert_eq!(settings.groups[0].members, ["carol", "bob"]);
    // Written out again, it is the same settings.
    assert_eq!(Settings::from_text(&settings.to_text()).unwrap(), settings);
}

#[test]
fn what_is_wrong_with_the_sections_is_refused() {
    let (bob, carol) = (identity(2), identity(3));
    let mine = carried(bob.public());
    let hers = carried(carol.public());
    // One whole buddy: the line numbers of what follows are counted from here.
    let before = format!("[buddy bob]\npublic =\n{mine}");
    let after = before.lines().count();
    let eleven: Vec<String> = (0..MAX_GROUP_MEMBERS + 1)
        .map(|at| format!("b{at}"))
        .collect();
    // Each another identity, or the first of them would be refused first.
    let eleven_buddies: String = eleven
        .iter()
        .enumerate()
        .map(|(at, name)| {
            format!(
                "[buddy {name}]\npublic =\n{}",
                carried(identity(40 + at as u64).public())
            )
        })
        .collect();
    let cases: Vec<(String, String)> = vec![
        (
            "[pal bob]\n".to_owned(),
            "a section is [buddy NAME] or [group NAME], not [pal NAME]".to_owned(),
        ),
        (
            "[buddy]\n".to_owned(),
            "a section is written [buddy NAME] or [group NAME]".to_owned(),
        ),
        (
            "[buddy ]\n".to_owned(),
            "a buddy and a group are called something".to_owned(),
        ),
        (
            format!("[buddy {}]\n", "x".repeat(NAME_MAX + 1)),
            format!("is longer than {NAME_MAX} characters"),
        ),
        (
            "[buddy a,b]\n".to_owned(),
            "has a comma or a bracket in it".to_owned(),
        ),
        (
            "[buddy a\x1b[0mb]\n".to_owned(),
            "has a control character in it".to_owned(),
        ),
        (
            "[buddy bob]\n".to_owned(),
            "[buddy bob] says nothing under `public`".to_owned(),
        ),
        (
            "[buddy bob]\npublic =\n    nonsense\n".to_owned(),
            "line 2: the first line must be kard-public-v1".to_owned(),
        ),
        (
            format!("{before}public =\n{mine}"),
            format!("line {}: this buddy says `public` twice", after + 1),
        ),
        (
            "[buddy bob]\nname = x\n".to_owned(),
            "a buddy has `public`, and nothing called name".to_owned(),
        ),
        // A setting after a section belongs to the section.
        (
            format!("{before}relay = wss://relay.example/v1/ws\n"),
            format!(
                "line {}: a buddy has `public`, and nothing called relay",
                after + 1
            ),
        ),
        (
            "[group g]\n".to_owned(),
            "[group g] says nothing under `members`".to_owned(),
        ),
        (
            "[group g]\nbuddies = bob\n".to_owned(),
            "a group has `members`, and nothing called buddies".to_owned(),
        ),
        (
            format!("{before}[group g]\nmembers = bob\nmembers = bob\n"),
            format!("line {}: this group says `members` twice", after + 3),
        ),
        (
            format!("{before}[group g]\nmembers = bob, eve\n"),
            "[group g] has eve in it, and there is no buddy called that".to_owned(),
        ),
        (
            format!("{before}[group g]\nmembers = bob, bob\n"),
            "[group g] has bob in it twice".to_owned(),
        ),
        (
            format!("{before}[group g]\nmembers = , ,\n"),
            "[group g] has no one in it".to_owned(),
        ),
        (
            format!(
                "{eleven_buddies}[group g]\nmembers = {}\n",
                eleven.join(", ")
            ),
            format!(
                "has {} in it, and a group has at most {MAX_GROUP_MEMBERS}",
                MAX_GROUP_MEMBERS + 1
            ),
        ),
        (
            format!("{before}\n[buddy bob]\npublic =\n{mine}"),
            format!("line {}: bob is already a buddy", after + 2),
        ),
        (
            format!("{before}\n[buddy carol]\npublic =\n{mine}"),
            "[buddy carol] has the public identity [buddy bob] has".to_owned(),
        ),
        (
            format!("{before}[group bob]\nmembers = bob\n"),
            format!("line {}: bob is already a buddy", after + 1),
        ),
        (
            format!("{before}[group g]\nmembers = bob\n[group g]\nmembers = bob\n"),
            format!("line {}: there is already a group called g", after + 3),
        ),
        (
            format!("[group g]\nmembers = carol\n[buddy carol]\npublic =\npublic =\n{hers}"),
            "line 5: this buddy says `public` twice".to_owned(),
        ),
    ];
    for (text, expected) in &cases {
        let error = Settings::from_text(text).unwrap_err();
        assert!(error.contains(expected), "{text:?}: {error}");
    }
    // Two of the same public identity are refused whichever is read second.
    Settings::from_text(&format!("{before}\n[buddy carol]\npublic =\n{hers}")).unwrap();
    // More buddies, each another identity, or more groups than are kept.
    let many: String = (0..MAX_BUDDIES + 1)
        .map(|at| {
            format!(
                "[buddy b{at}]\npublic =\n{}",
                carried(identity(20 + at as u64).public())
            )
        })
        .collect();
    let error = Settings::from_text(&many).unwrap_err();
    assert!(
        error.contains(&format!(
            "buddies are in this file, and at most {MAX_BUDDIES}"
        )),
        "{error}"
    );
    let groups = format!(
        "{before}{}",
        (0..MAX_GROUPS + 1)
            .map(|at| format!("\n[group g{at}]\nmembers = bob\n"))
            .collect::<String>()
    );
    let error = Settings::from_text(&groups).unwrap_err();
    assert!(
        error.contains(&format!(
            "groups are in this file, and at most {MAX_GROUPS}"
        )),
        "{error}"
    );
}

#[test]
fn a_buddy_is_added_and_forgotten_as_the_file_would_have_it() {
    let (bob, carol, dave) = (identity(2), identity(3), identity(4));
    let mut settings = Settings::default();
    settings.groups.push(Group {
        name: "friends".to_owned(),
        members: vec!["bob".to_owned(), "carol".to_owned()],
    });
    settings.groups.push(Group {
        name: "work".to_owned(),
        members: vec!["bob".to_owned()],
    });
    settings.add_buddy("bob", bob.public().clone()).unwrap();
    // The same identity twice, or a name that is taken: refused, nothing added.
    let error = settings
        .add_buddy("robert", bob.public().clone())
        .unwrap_err();
    assert_eq!(error, "this identity is already a buddy, as bob");
    let error = settings
        .add_buddy("bob", carol.public().clone())
        .unwrap_err();
    assert!(
        error.starts_with("there is a buddy called bob already"),
        "{error}"
    );
    let error = settings
        .add_buddy("friends", carol.public().clone())
        .unwrap_err();
    assert_eq!(error, "there is a group called friends already");
    let error = settings.add_buddy("", dave.public().clone()).unwrap_err();
    assert_eq!(
        error,
        "a buddy and a group are called something: [buddy NAME]"
    );
    assert_eq!(settings.buddies.len(), 1);
    settings.add_buddy("carol", carol.public().clone()).unwrap();
    settings.add_buddy("dave", dave.public().clone()).unwrap();
    assert_eq!(settings.buddies.len(), 3);

    // Forgetting one takes them out of every group; a group left empty goes.
    assert_eq!(settings.forget_buddy(&bob.id()).as_deref(), Some("bob"));
    assert_eq!(settings.buddies.len(), 2);
    let groups: Vec<(&str, Vec<&str>)> = settings
        .groups
        .iter()
        .map(|group| {
            (
                group.name.as_str(),
                group.members.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    assert_eq!(groups, [("friends", vec!["carol"])]);
    assert_eq!(settings.forget_buddy(&bob.id()), None, "already gone");
    assert_eq!(settings.forget_buddy(&identity(9).id()), None);
    settings.forget_buddy(&carol.id()).unwrap();
    assert!(settings.groups.is_empty());
    assert_eq!(settings.buddies.len(), 1);
    // At most so many.
    let mut full = Settings::default();
    for at in 0..MAX_BUDDIES {
        full.add_buddy(&format!("b{at}"), identity(20 + at as u64).public().clone())
            .unwrap();
    }
    let error = full
        .add_buddy("one more", identity(9).public().clone())
        .unwrap_err();
    assert_eq!(
        error,
        format!("{MAX_BUDDIES} buddies are kept at most; forget one first")
    );
}

#[cfg(unix)]
#[test]
fn a_path_is_relative_to_the_settings_file_and_a_tilde_is_home() {
    let dir = scratch("settings-paths");
    let me = identity(3);
    keyfile::write_key(&dir.join("me.key"), &me).unwrap();
    let home = dir.join("home");
    fs::create_dir(&home).unwrap();
    keyfile::write_key(&home.join("me.key"), &identity(4)).unwrap();
    let file = dir.join("kard-tui.conf");
    fs::write(&file, "relay = wss://relay.example/v1/ws\nkey = me.key\n").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let settings = Settings::load(&file).unwrap();
    assert_eq!(settings.base, dir);
    // Read from the file's directory, not from wherever kard-tui was started.
    assert!(settings.check().is_ok(), "{:?}", settings.check());
    assert_eq!(settings.path("me.key"), dir.join("me.key"));
    assert_eq!(settings.path(" ./me.key "), dir.join("./me.key"));
    assert_eq!(
        settings.path("/elsewhere/me.key"),
        PathBuf::from("/elsewhere/me.key")
    );
    let home_dir = Some(home.as_path());
    assert_eq!(place("~/me.key", &dir, home_dir), home.join("me.key"));
    assert_eq!(place("~", &dir, home_dir), home);
    // With no home directory, `~` is a name like any other.
    assert_eq!(place("~/me.key", &dir, None), dir.join("~/me.key"));
    assert_eq!(
        place("me.key", Path::new(""), home_dir),
        PathBuf::from("me.key")
    );
    // For a file that is not there, the directory is known all the same; a
    // name on its own is in the working directory.
    let nowhere = dir.join("nowhere").join("kard-tui.conf");
    assert_eq!(Settings::load(&nowhere).unwrap().base, dir.join("nowhere"));
    assert_eq!(
        Settings::empty_at(Path::new("kard-tui.conf")).base,
        std::env::current_dir().unwrap()
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn the_name_is_what_the_file_says_or_else_the_key_file_s() {
    // Nothing said: the key file's name, as a buddy is called after their file.
    let mut settings = Settings {
        key: "/home/alice/keys/alice.key".to_owned(),
        ..Settings::default()
    };
    assert_eq!(settings.name(), Some("alice".to_owned()));
    settings.key = "me.pem".to_owned();
    assert_eq!(settings.name(), Some("me".to_owned()));
    // Said under `name`, that is the name; whitespace is not part of it.
    settings.name = "  Alice King  ".to_owned();
    assert_eq!(settings.name(), Some("Alice King".to_owned()));
    settings.name = "   ".to_owned();
    assert_eq!(settings.name(), Some("me".to_owned()));
    // No key file, or one with no name to speak of.
    settings.key = "/".to_owned();
    assert_eq!(settings.name(), None);
    settings.key = String::new();
    assert_eq!(settings.name(), None);
    // Written and read back, right after the key file.
    settings.name = "Alice King".to_owned();
    settings.key = "alice.key".to_owned();
    let text = settings.to_text();
    assert!(
        text.contains("\nkey = alice.key\nname = Alice King\ntoken-file = "),
        "{}",
        text.as_str()
    );
    assert_eq!(Settings::from_text(&text).unwrap(), settings);
    // Said twice, too long, or with a control character in it: refused.
    for (text, expected) in [
        (
            "name = a\nname = b\n".to_owned(),
            "line 2: this file says name twice",
        ),
        (
            format!("name = {}\n", "x".repeat(NAME_MAX + 1)),
            "is longer than 32 characters",
        ),
        (
            "name = a\x1b[0mb\n".to_owned(),
            "has a control character in it",
        ),
    ] {
        let error = Settings::from_text(&text).unwrap_err();
        assert!(error.contains(expected), "{text:?}: {error}");
    }
}

#[test]
fn two_settings_are_equal_when_they_say_the_same_thing_wherever_they_came_from() {
    let here = Settings {
        base: PathBuf::from("/here"),
        ..this_much()
    };
    let there = Settings {
        base: PathBuf::from("/there"),
        ..this_much()
    };
    assert_eq!(here, there);
    for other in [
        Settings {
            proxy_host: "x".to_owned(),
            ..here.clone()
        },
        Settings {
            name: "alice".to_owned(),
            ..here.clone()
        },
    ] {
        assert_ne!(here, other);
    }
    let (bob, carol) = (identity(2), identity(3));
    let with_bob = Settings {
        buddies: vec![Buddy {
            name: "bob".to_owned(),
            public: bob.public().clone(),
        }],
        ..here.clone()
    };
    assert_ne!(here, with_bob);
    let with_carol = Settings {
        buddies: vec![Buddy {
            name: "carol".to_owned(),
            public: carol.public().clone(),
        }],
        ..here.clone()
    };
    assert_ne!(with_bob, with_carol);
    let grouped = Settings {
        groups: vec![Group {
            name: "friends".to_owned(),
            members: vec!["bob".to_owned()],
        }],
        ..with_bob.clone()
    };
    assert_ne!(with_bob, grouped);
}

/// The nine lines, as they are written for this much.
const TEXT: &str = "relay = wss://relay.example/v1/ws\n\
                    key = /home/me/me.key\n\
                    name = \n\
                    token-file = \n\
                    proxy = socks5\n\
                    proxy-host = 127.0.0.1\n\
                    proxy-port = 7890\n\
                    proxy-user = \n\
                    proxy-password = \n";

fn this_much() -> Settings {
    Settings {
        relay: "wss://relay.example/v1/ws".to_owned(),
        key: "/home/me/me.key".to_owned(),
        proxy: ProxyChoice::Socks5,
        proxy_host: "127.0.0.1".to_owned(),
        proxy_port: "7890".to_owned(),
        ..Settings::default()
    }
}

#[test]
fn the_file_is_nine_lines_and_reads_back_as_it_was_written() {
    let settings = this_much();
    let text = settings.to_text();
    assert!(text.starts_with("# kard-tui's settings"));
    let body = text
        .lines()
        .skip_while(|line| line.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(body + "\n", TEXT);
    assert_eq!(Settings::from_text(&text).unwrap(), settings);
    // A setting that is not there is empty.
    assert_eq!(Settings::from_text("").unwrap(), Settings::default());
    // All of them have a place in the file, password included.
    for field in Field::ALL {
        assert!(text.contains(&format!("\n{} = ", field.key())));
    }
}

#[test]
fn a_file_a_person_wrote_is_read() {
    let text = "# a comment\n\n  relay = wss://relay.example/v1/ws  \n\
                key=/home/me/odd=name.key\ntoken-file = /home/me/a token file\n\
                proxy=http\nproxy-user=al#ice\nproxy-password=hunter2\n";
    let settings = Settings::from_text(text).unwrap();
    assert_eq!(settings.relay, "wss://relay.example/v1/ws");
    assert_eq!(settings.name, "");
    // The first `=` separates; the rest is the value, spaces inside and all.
    assert_eq!(settings.key, "/home/me/odd=name.key");
    assert_eq!(settings.token_file, "/home/me/a token file");
    assert_eq!(settings.proxy, ProxyChoice::Http);
    assert_eq!(settings.proxy_password, "hunter2");
    // A `#` in a value is the value's: there are no comments at the end of a line.
    assert_eq!(settings.proxy_user, "al#ice");
    // Empty ones stay empty, and are shown as such.
    assert_eq!(settings.proxy_host, "");
    assert_eq!(settings.text(Field::ProxyHost), "");
}

#[test]
fn what_is_not_a_setting_is_refused_by_line() {
    for (text, expected) in [
        ("relay wss://x", "line 1 is not `key = value`"),
        (
            "# fine\nrela = x",
            "line 2: rela is not a setting kard-tui has",
        ),
        (
            "\n\nproxy = socks",
            "line 3: the proxy is none, socks5 or http, not socks",
        ),
    ] {
        let error = Settings::from_text(text).unwrap_err();
        assert!(error.contains(expected), "{text:?}: {error}");
    }
}

#[test]
fn the_proxy_is_chosen_round_and_round() {
    assert_eq!(ProxyChoice::default(), ProxyChoice::None);
    let round = ProxyChoice::None.next().next().next().next();
    assert_eq!(round, ProxyChoice::Socks5);
    for choice in ProxyChoice::ALL {
        assert_eq!(
            Settings::from_text(&format!("proxy = {}", choice.name()))
                .unwrap()
                .proxy,
            choice
        );
    }
}

#[cfg(unix)]
#[test]
fn the_settings_are_saved_private_and_read_back() {
    let dir = scratch("settings-save");
    let file = dir.join("under").join("kard-tui.conf");
    // No file yet is no problem.
    assert_eq!(Settings::load(&file).unwrap(), Settings::default());

    let mut settings = this_much();
    settings.proxy_password = "hunter2".to_owned();
    settings.save(&file).unwrap();
    let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "a file with a password is for its owner alone");
    assert_eq!(Settings::load(&file).unwrap(), settings);
    // Nothing is left beside it.
    let entries = fs::read_dir(file.parent().unwrap()).unwrap().count();
    assert_eq!(entries, 1);

    // A file that other users could read is refused, as a key file is.
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    let error = Settings::load(&file).unwrap_err();
    assert!(
        error.contains("mode 644 lets other users read this file"),
        "{error}"
    );
    // Saving replaces it with a private one.
    settings.save(&file).unwrap();
    assert_eq!(Settings::load(&file).unwrap(), settings);
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn a_settings_file_that_is_not_text_or_is_too_large_is_refused() {
    let dir = scratch("settings-odd");
    let file = dir.join("kard-tui.conf");
    fs::write(&file, [0xff, 0xfe, 0x00]).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let error = Settings::load(&file).unwrap_err();
    assert!(error.contains("is not text"), "{error}");

    let big = dir.join("big.conf");
    let mut made = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&big)
        .unwrap();
    made.write_all(&vec![b'#'; FILE_MAX as usize + 1]).unwrap();
    drop(made);
    let error = Settings::load(&big).unwrap_err();
    assert!(error.contains("too large for a settings file"), "{error}");

    // A directory is not a settings file.
    let error = Settings::load(&dir).unwrap_err();
    assert!(error.contains("not a regular file"), "{error}");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_debug_of_settings_does_not_show_the_password() {
    let settings = Settings {
        proxy_password: "hunter2".to_owned(),
        ..Settings::default()
    };
    let shown = format!("{settings:?}");
    assert!(shown.contains("<not shown>"), "{shown}");
    assert!(!shown.contains("hunter2"), "{shown}");
    // And the file is where it is, for whoever can read the file.
    assert!(settings.to_text().contains("proxy-password = hunter2"));
}

#[test]
fn the_proxy_is_checked_before_anything_is_connected() {
    // None chosen: whatever is in the other fields is of no consequence.
    let ignored = Settings {
        proxy_host: "garbage!!".to_owned(),
        proxy_port: "not a port".to_owned(),
        ..Settings::default()
    };
    assert_eq!(ignored.proxy().unwrap(), None);

    let socks = Settings {
        proxy: ProxyChoice::Socks5,
        proxy_host: "127.0.0.1".to_owned(),
        proxy_port: "7890".to_owned(),
        proxy_user: "alice".to_owned(),
        proxy_password: "s3cret".to_owned(),
        ..Settings::default()
    };
    assert_eq!(
        socks.proxy().unwrap().unwrap().to_string(),
        "socks5://127.0.0.1:7890"
    );
    let http = Settings {
        proxy: ProxyChoice::Http,
        ..socks.clone()
    };
    assert_eq!(http.proxy().unwrap().unwrap().kind(), ProxyKind::Http);

    let with = |proxy: ProxyChoice, host: &str, port: &str, user: &str, password: &str| Settings {
        proxy,
        proxy_host: host.to_owned(),
        proxy_port: port.to_owned(),
        proxy_user: user.to_owned(),
        proxy_password: password.to_owned(),
        ..Settings::default()
    };
    for (settings, expected) in [
        (
            with(ProxyChoice::Socks5, "", "7890", "", ""),
            "a proxy needs a host",
        ),
        (
            with(ProxyChoice::Socks5, "127.0.0.1", "", "", ""),
            "not a number from 1 to 65535",
        ),
        (
            with(ProxyChoice::Socks5, "127.0.0.1", "65536", "", ""),
            "not a number from 1 to 65535",
        ),
        (
            with(ProxyChoice::Socks5, "127.0.0.1", "0", "", ""),
            "may not be 0",
        ),
        (
            with(ProxyChoice::Socks5, "bad host", "7890", "", ""),
            "is not a host a proxy can be at",
        ),
        (
            with(ProxyChoice::Socks5, "127.0.0.1", "7890", "", "s3cret"),
            "the proxy password is set, but its username is not",
        ),
        (
            with(ProxyChoice::Socks5, "127.0.0.1", "7890", "alice", ""),
            "the proxy username is set, but its password is not",
        ),
        (
            with(ProxyChoice::Socks5, "127.0.0.1", "7890", "a b", "s3cret"),
            "no spaces",
        ),
    ] {
        let error = settings.proxy().unwrap_err();
        assert!(error.contains(expected), "{error}");
        assert!(
            !error.contains("s3cret"),
            "no error may carry a password: {error}"
        );
    }
}

#[cfg(unix)]
#[test]
fn what_is_checked_is_what_a_connection_needs() {
    let error = Settings::default().check().unwrap_err();
    assert!(error.contains("relay's address is not set"), "{error}");

    let no_key = Settings {
        relay: "wss://relay.example/v1/ws".to_owned(),
        ..Settings::default()
    };
    let error = no_key.check().unwrap_err();
    assert!(error.contains("private key is not set"), "{error}");

    let wrong_relay = Settings {
        relay: "wss://relay.example/ws".to_owned(),
        key: "me.key".to_owned(),
        ..Settings::default()
    };
    assert_eq!(
        wrong_relay.check().unwrap_err(),
        "wss://relay.example/ws is not a kard relay address"
    );

    let dir = scratch("settings-check");
    let me = identity(3);
    let key = dir.join("me.key");
    keyfile::write_key(&key, &me).unwrap();
    let token = dir.join("relay.token");
    fs::write(&token, "0123456789abcdef0123456789abcdef").unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();

    let missing = Settings {
        relay: "wss://relay.example/v1/ws".to_owned(),
        key: dir.join("missing.key").display().to_string(),
        ..Settings::default()
    };
    let error = missing.check().unwrap_err();
    assert!(
        error.starts_with(&format!(
            "{}: could not open",
            dir.join("missing.key").display()
        )),
        "{error}"
    );

    // Whole: a key that is there, a relay, a token file, and a proxy.
    let whole = Settings {
        relay: "wss://relay.example/v1/ws".to_owned(),
        key: key.display().to_string(),
        token_file: token.display().to_string(),
        proxy: ProxyChoice::Socks5,
        proxy_host: "127.0.0.1".to_owned(),
        proxy_port: "7890".to_owned(),
        ..Settings::default()
    };
    assert!(whole.check().is_ok());
    let (dial, identity) = whole.dial().unwrap();
    assert_eq!(dial.endpoint().as_str(), "wss://relay.example/v1/ws");
    assert_eq!(identity.id(), me.id());

    // A token file that other users could read is refused, as `kard connect` refuses it.
    fs::set_permissions(&token, fs::Permissions::from_mode(0o644)).unwrap();
    let error = whole.check().unwrap_err();
    assert!(error.contains("lets other users read this file"), "{error}");
    fs::remove_dir_all(&dir).unwrap();
}
