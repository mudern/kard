#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

//! The client between one key and the next, without a terminal: what a key
//! does, what the session's events make of the screen, and what the settings
//! screen saves and refuses.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use crossterm::event::{KeyEvent, KeyEventKind, KeyModifiers};
use kard_client::{Error, Event, NotSent, Outcome, keyfile};
use kard_core::{MAX_CONTENT_LEN, SecretIdentity};

use super::*;
use crate::config::{Group, ProxyChoice};
use crate::test_support::{identity, scratch};

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn with(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
    KeyEvent::new(code, modifiers)
}

fn ctrl(unit: char) -> KeyEvent {
    with(KeyCode::Char(unit), KeyModifiers::CONTROL)
}

fn typed(text: &str) -> Vec<KeyEvent> {
    text.chars().map(|unit| key(KeyCode::Char(unit))).collect()
}

#[test]
fn escaping_command_mode_keeps_the_draft_without_running_the_command() {
    let mut app = a_client();
    app.on_key(key(KeyCode::Char('i')));
    for key in typed(":q") {
        app.on_key(key);
    }
    app.on_key(key(KeyCode::Esc));
    app.on_key(key(KeyCode::Char(':')));
    app.on_paste("quit".to_owned());
    app.on_key(key(KeyCode::Esc));
    assert!(!app.quit);
    assert!(app.command.is_none());
    assert_eq!(app.input.text, ":q");
    assert_eq!(app.focus, Focus::Conversations);
}

#[test]
fn tab_completes_contacts_and_paths_without_running_the_command() {
    let dir = scratch("tui-command-completion");
    let mut app = with_buddies(&dir, &["bob", "carol"], &[("friends", &["bob"])]);
    let public = dir.join("dan smith.pub");
    keyfile::write_public(&public, identity(30).public()).unwrap();
    press(&mut app, typed(":open "));
    app.on_key(key(KeyCode::Tab));
    assert_eq!(app.command.as_ref().unwrap().text, "open #friends");
    app.on_key(key(KeyCode::Tab));
    assert_eq!(app.command.as_ref().unwrap().text, "open bob");
    app.on_key(key(KeyCode::Enter));
    assert_eq!(
        app.chosen_conversation().unwrap().name.as_deref(),
        Some("bob")
    );
    press(&mut app, typed(":cc ca"));
    app.on_key(key(KeyCode::Tab));
    assert_eq!(app.command.as_ref().unwrap().text, "cc carol");
    assert!(app.marked.is_empty());
    app.on_key(key(KeyCode::Esc));
    press(
        &mut app,
        typed(&format!(":add {}", dir.join("dan").display())),
    );
    app.on_key(key(KeyCode::Tab));
    assert_eq!(
        app.command.as_ref().unwrap().text,
        format!("add {}", public.display())
    );
    assert_eq!(app.settings.buddies.len(), 2);
    fs::remove_dir_all(&dir).unwrap();
}

fn a_client() -> App {
    App::new(
        Settings::default(),
        std::env::temp_dir()
            .join(format!("kard-absent-{}", std::process::id()))
            .join("kard-tui.conf"),
    )
}

/// A message from `from`, as the session reports one.
fn received(from: &SecretIdentity, text: &[u8]) -> Event {
    Event::Received {
        from: from.id(),
        sender: Box::new(from.public().clone()),
        content: text.to_vec(),
    }
}

/// Presses `keys` one after the other; the last message the last of them
/// hands over.
fn press(app: &mut App, keys: impl IntoIterator<Item = KeyEvent>) -> Option<Outgoing> {
    let mut outgoing = None;
    for key in keys {
        outgoing = app.on_key(key).pop();
    }
    outgoing
}

/// Moves to the message, types `text`, and sends it.
fn send(app: &mut App, text: &str) -> Option<Outgoing> {
    press(app, sending(app, text))
}

/// The keys that send `text` from the list: every message they hand over,
/// which is one for a buddy and one for each member of a group.
fn send_all(app: &mut App, text: &str) -> Vec<Outgoing> {
    let mut keys = sending(app, text);
    let enter = keys.pop().unwrap();
    press(app, keys);
    app.on_key(enter)
}

fn sending(app: &App, text: &str) -> Vec<KeyEvent> {
    let mut keys = Vec::new();
    if app.focus == Focus::Conversations {
        keys.push(key(KeyCode::Tab));
    }
    keys.extend(typed(text));
    keys.push(key(KeyCode::Enter));
    keys
}

/// Who a buddy is in these tests, by name.
fn someone(name: &str) -> SecretIdentity {
    match name {
        "bob" => identity(2),
        "carol" => identity(3),
        _ => identity(4),
    }
}

/// A client whose settings file is in `dir`: a buddy for each of `names`, and
/// a group for each of `groups`, as the file has them.
fn with_buddies(dir: &std::path::Path, names: &[&str], groups: &[(&str, &[&str])]) -> App {
    let file = dir.join("kard-tui.conf");
    let mut settings = Settings::default();
    for name in names {
        settings
            .add_buddy(name, someone(name).public().clone())
            .unwrap();
    }
    for (name, members) in groups {
        settings.groups.push(Group {
            name: (*name).to_owned(),
            members: members.iter().map(|member| (*member).to_owned()).collect(),
        });
    }
    settings.save(&file).unwrap();
    App::new(Settings::load(&file).unwrap(), file)
}

fn talk(app: &App, at: usize) -> &Conversation {
    &app.conversations[at]
}

/// Who a buddy is in these tests, by their code as a message says it.
fn code(who: &SecretIdentity) -> String {
    id_prefix(&who.id())
}

/// A message as a kard-tui sends it for the group `name`, with `members` in
/// it as that client has them.
fn group_note(name: &str, members: &[&SecretIdentity], text: &str) -> String {
    Note {
        group: Some(GroupSaid {
            name: name.to_owned(),
            members: members.iter().map(|who| code(who)).collect(),
        }),
        ..Note::default()
    }
    .written(text)
}

/// Every message the keys hand over.
fn hand(app: &mut App, keys: impl IntoIterator<Item = KeyEvent>) -> Vec<Outgoing> {
    let mut outgoing = Vec::new();
    for key in keys {
        outgoing.extend(app.on_key(key));
    }
    outgoing
}

/// How many groups there are, each as (name, whether the settings file has
/// them, who a message there goes to by name).
fn groups_of(app: &App) -> Vec<(String, bool, Vec<String>)> {
    app.groups
        .iter()
        .map(|group| {
            (
                group.name.clone(),
                group.kept,
                group.members.iter().map(|id| app.named(id)).collect(),
            )
        })
        .collect()
}

/// The last message in the conversation at `at`: whose it is, and what it says.
fn last(app: &App, at: usize) -> Option<(bool, String)> {
    talk(app, at)
        .messages
        .last()
        .map(|message| (message.mine, message.text.clone()))
}

/// Whole settings, around a key file in `dir`.
fn whole(dir: &std::path::Path) -> Settings {
    let me = identity(5);
    let key = dir.join("me.key");
    keyfile::write_key(&key, &me).unwrap();
    Settings {
        relay: "wss://relay.example/v1/ws".to_owned(),
        key: key.display().to_string(),
        ..Settings::default()
    }
}

// --------------------------------------------------------------------- typing

#[test]
fn keys_move_the_cursor_through_what_is_typed() {
    let mut input = Input::default();
    input.insert("abc");
    input.left();
    input.insert("X");
    assert_eq!((input.text.as_str(), input.at), ("abXc", 3));
    input.home();
    input.insert("Y");
    assert_eq!((input.text.as_str(), input.at), ("YabXc", 1));
    input.end();
    input.backspace();
    assert_eq!(input.text, "YabX");
    // Nothing after the cursor to delete; at the start, the first character.
    input.delete();
    assert_eq!(input.text, "YabX");
    input.home();
    input.delete();
    assert_eq!((input.text.as_str(), input.at), ("abX", 0));
    input.backspace();
    assert_eq!(input.text, "abX");
    // Before the start and past the end, the cursor stays where it can be.
    input.left();
    assert_eq!(input.at, 0);
    input.end();
    input.right();
    assert_eq!(input.at, 3);
    assert_eq!(input.parts(), ("abX", ""));
    input.home();
    assert_eq!(input.parts(), ("", "abX"));
    input.clear();
    assert!(input.text.is_empty());
    // A cursor left behind text that is gone is brought back.
    let mut stray = Input {
        text: String::new(),
        at: 9,
    };
    stray.insert("ok");
    assert_eq!((stray.text.as_str(), stray.at), ("ok", 2));
}

#[test]
fn what_is_typed_is_one_line_and_nothing_a_terminal_acts_on() {
    let mut input = Input::default();
    input.insert("a\nb\r\nc\u{1b}[31m\u{7f}\t");
    assert_eq!(input.text, "a b c[31m");
}

#[test]
fn a_paste_goes_in_as_one_line_where_the_cursor_is() {
    let mut app = a_client();
    // Over the conversations, a paste is nothing.
    app.on_paste("hello".to_owned());
    assert!(app.input.text.is_empty());
    app.on_key(key(KeyCode::Tab));
    app.on_paste("hello\nthere".to_owned());
    assert_eq!(app.input.text, "hello there");
    // Into the settings, only while a field is being edited.
    app.open_settings("");
    app.on_paste("x".to_owned());
    assert_eq!(app.form.relay, "");
    app.on_key(key(KeyCode::Enter));
    app.on_paste("wss://relay.example/v1/ws".to_owned());
    assert_eq!(app.form.relay, "wss://relay.example/v1/ws");
}

#[test]
fn altgr_characters_are_typed_and_shortcuts_are_not() {
    let mut app = a_client();
    app.on_key(key(KeyCode::Tab));
    for (code, modifiers, shown) in [
        (
            KeyCode::Char('@'),
            KeyModifiers::CONTROL | KeyModifiers::ALT,
            "@",
        ),
        (KeyCode::Char('Z'), KeyModifiers::SHIFT, "Z"),
        (KeyCode::Char('é'), KeyModifiers::NONE, "é"),
        (KeyCode::Char('你'), KeyModifiers::NONE, "你"),
    ] {
        app.on_key(with(code, modifiers));
        assert!(app.input.text.ends_with(shown), "{}", app.input.text);
    }
    assert_eq!(app.input.text, "@Zé你");
    // Ctrl+S is the settings screen's save, not an "s".
    app.on_key(ctrl('s'));
    assert_eq!(app.input.text, "@Zé你");
}

// -------------------------------------------------------------------- sending

#[test]
fn a_message_is_typed_into_the_conversation_and_handed_over_with_a_tag() {
    let bob = identity(2);
    let mut app = a_client();
    app.on_event(received(&bob, b"hi"));
    // Over the conversations, letters choose; they are not a message.
    app.on_key(key(KeyCode::Char('h')));
    assert!(app.input.text.is_empty());

    let outgoing = send(&mut app, "  hello bob  ").unwrap();
    assert_eq!(outgoing.text, "hello bob");
    assert_eq!(outgoing.tag, 0);
    assert!(outgoing.public == *bob.public());
    assert!(
        app.input.text.is_empty(),
        "what was sent is no longer being typed"
    );
    let message = &talk(&app, 0).messages[1];
    assert_eq!((message.mine, message.text.as_str()), (true, "hello bob"));
    assert_eq!(message.state, State::Sending { tag: 0 });

    // The next one gets the next tag, whoever it is for.
    let second = send(&mut app, "again").unwrap();
    assert_eq!(second.tag, 1);
    assert_eq!(talk(&app, 0).messages[2].state, State::Sending { tag: 1 });
}

#[test]
fn nothing_is_sent_that_is_not_a_message() {
    let bob = identity(2);
    let mut app = a_client();
    app.on_event(received(&bob, b"hi"));
    // Empty, and only spaces.
    assert!(send(&mut app, "").is_none());
    assert!(send(&mut app, "   ").is_none());
    assert_eq!(talk(&app, 0).messages.len(), 1);
    // Past the limit.
    let long = "x".repeat(MAX_CONTENT_LEN + 1);
    assert!(send(&mut app, &long).is_none());
    assert_eq!(talk(&app, 0).messages.len(), 1);
    let said = format!(
        "not sent: the message is {} bytes, and the limit is {MAX_CONTENT_LEN}",
        MAX_CONTENT_LEN + 1
    );
    assert_eq!(app.notice.as_deref(), Some(said.as_str()));
    // What was refused stays, to be cut down: Ctrl+U clears it. The largest one goes.
    assert!(app.input.text.len() > MAX_CONTENT_LEN);
    app.on_key(ctrl('u'));
    assert!(app.input.text.is_empty());
    let full = "x".repeat(MAX_CONTENT_LEN);
    assert_eq!(send(&mut app, &full).unwrap().text, full);
    assert!(app.input.text.is_empty());
}

#[test]
fn with_no_conversation_there_is_nothing_to_send_to() {
    let mut app = a_client();
    assert!(send(&mut app, "anyone?").is_none());
    assert_eq!(
        app.notice.as_deref(),
        Some("there is no one to send to; use :add to add a buddy")
    );
    // What was typed stays, for when there is one.
    assert_eq!(app.input.text, "anyone?");
}

#[test]
fn what_the_session_answers_is_shown_on_the_message_it_is_about() {
    let bob = identity(2);
    for (event, expected) in [
        (
            Event::Sent {
                tag: 0,
                to: bob.id(),
                outcome: Outcome::Forwarded,
            },
            Status::Forwarded,
        ),
        (
            Event::Sent {
                tag: 0,
                to: bob.id(),
                outcome: Outcome::Unreachable,
            },
            Status::Unreachable,
        ),
        (
            Event::Sent {
                tag: 0,
                to: bob.id(),
                outcome: Outcome::Congested,
            },
            Status::Congested,
        ),
        (
            Event::Sent {
                tag: 0,
                to: bob.id(),
                outcome: Outcome::Unknown,
            },
            Status::Unknown,
        ),
        (
            Event::Sent {
                tag: 0,
                to: bob.id(),
                outcome: Outcome::Failed(Error::Closed {
                    code: 1006,
                    reason: String::new(),
                }),
            },
            Status::Failed("connection closed by the relay (1006)".to_owned()),
        ),
        (
            Event::NotSent {
                tag: 0,
                to: bob.id(),
                why: NotSent::NotConnected,
            },
            Status::NotSent("not sent: not connected".to_owned()),
        ),
        (
            Event::NotSent {
                tag: 0,
                to: bob.id(),
                why: NotSent::TooLarge { len: 9 },
            },
            Status::NotSent(format!(
                "not sent: the message is 9 bytes, and the limit is {MAX_CONTENT_LEN}"
            )),
        ),
        (
            Event::NotSent {
                tag: 0,
                to: bob.id(),
                why: NotSent::Sealing(kard_core::Error::Randomness),
            },
            Status::NotSent("not sent: random source failed".to_owned()),
        ),
    ] {
        let mut app = a_client();
        app.on_event(received(&bob, b"hi"));
        send(&mut app, "first").unwrap();
        send(&mut app, "second").unwrap();
        app.on_event(event);
        assert_eq!(talk(&app, 0).messages[1].state, State::Sent(expected));
        // Only the message it is about.
        assert_eq!(talk(&app, 0).messages[2].state, State::Sending { tag: 1 });
    }
}

#[test]
fn a_message_the_session_could_not_take_says_so_and_an_answer_for_nobody_changes_nothing() {
    let bob = identity(2);
    let mut app = a_client();
    app.on_event(received(&bob, b"hi"));
    let outgoing = send(&mut app, "left waiting").unwrap();
    app.on_event(Event::Sent {
        tag: outgoing.tag + 40,
        to: bob.id(),
        outcome: Outcome::Forwarded,
    });
    assert_eq!(talk(&app, 0).messages[1].state, State::Sending { tag: 0 });
    app.not_taken(outgoing.tag);
    assert_eq!(
        talk(&app, 0).messages[1].state,
        State::Sent(Status::NotSent("not sent: not connected".to_owned()))
    );
}

// ------------------------------------------------------------------- incoming

#[test]
fn whoever_signs_a_message_gets_a_conversation_until_a_file_says_who_they_are() {
    let bob = identity(2);
    let carol = identity(3);
    let dave = identity(4);
    // A settings file that can be written to: a buddy is kept in it.
    let dir = scratch("tui-add");
    let file = dir.join("kard-tui.conf");
    let mut app = App::new(Settings::default(), file.clone());
    app.on_event(received(&bob, b"hi"));
    assert_eq!(app.conversations.len(), 1);
    assert_eq!(
        app.chosen,
        Some(0),
        "the first conversation is chosen at once"
    );
    let first = talk(&app, 0);
    assert_eq!(
        first.label(),
        format!("unconfirmed {}", id_prefix(&bob.id()))
    );
    assert!(!first.confirmed());
    assert_eq!(first.unread, 0);
    assert_eq!(
        (first.messages[0].mine, first.messages[0].text.as_str()),
        (false, "hi")
    );

    // From someone else: a second conversation, unread while another is chosen.
    app.on_event(received(&carol, b"yo"));
    assert_eq!(app.chosen, Some(0));
    assert_eq!(talk(&app, 1).unread, 1);
    app.on_event(received(&carol, b"yo again"));
    assert_eq!(talk(&app, 1).unread, 2);
    // Choosing it reads it; up and down stop at the ends.
    app.on_key(key(KeyCode::Down));
    assert_eq!(app.chosen, Some(1));
    assert_eq!(talk(&app, 1).unread, 0);
    app.on_key(key(KeyCode::Down));
    assert_eq!(app.chosen, Some(1));
    app.on_key(key(KeyCode::Up));
    app.on_key(key(KeyCode::Up));
    assert_eq!(app.chosen, Some(0));
    app.on_key(key(KeyCode::Char('k')));
    assert_eq!(app.chosen, Some(0));
    app.on_key(key(KeyCode::Char('j')));
    assert_eq!(app.chosen, Some(1));

    // A public identity file names the one it belongs to.
    let file = dir.join("bob.pub");
    keyfile::write_public(&file, bob.public()).unwrap();
    app.on_key(key(KeyCode::F(3)));
    assert_eq!(app.screen, Screen::Add);
    // Enter with nothing typed is leaving.
    app.on_key(key(KeyCode::Enter));
    assert_eq!(app.screen, Screen::Chat);
    assert_eq!(app.conversations.len(), 2);
    app.on_key(key(KeyCode::F(3)));
    let path = file.display().to_string();
    press(&mut app, typed(&path));
    app.on_key(key(KeyCode::Enter));
    assert_eq!(app.screen, Screen::Chat);
    assert_eq!(
        app.conversations.len(),
        2,
        "the same identity is the same conversation"
    );
    assert_eq!(app.chosen, Some(0));
    assert!(talk(&app, 0).confirmed());
    assert_eq!(
        talk(&app, 0).label(),
        format!("bob {}", id_prefix(&bob.id()))
    );
    assert_eq!(
        app.notice.as_deref(),
        Some(format!("added {}", printable(path.as_bytes())).as_str())
    );
    // Kept in the settings, with the public identity in the file itself.
    let kept = Settings::load(&dir.join("kard-tui.conf")).unwrap();
    assert_eq!(kept.buddies.len(), 1);
    assert_eq!(kept.buddies[0].name, "bob");
    assert!(kept.buddies[0].public == *bob.public());

    // One that is not a public identity file is refused, and the screen stays.
    let bad = dir.join("bad.pub");
    fs::write(&bad, "not a kard file").unwrap();
    let path = bad.display().to_string();
    app.on_key(key(KeyCode::F(3)));
    press(&mut app, typed(&path));
    app.on_key(key(KeyCode::Enter));
    assert_eq!(app.screen, Screen::Add);
    let said = app.notice.as_deref().unwrap();
    assert!(
        said.starts_with("not added, ") && said.contains("the first line must be kard-public-v1"),
        "{said}"
    );
    assert_eq!(app.conversations.len(), 2);
    app.on_key(key(KeyCode::Esc));
    assert_eq!(app.screen, Screen::Chat);

    // A file for someone new is a new conversation, chosen.
    let file = dir.join("dave.pub");
    keyfile::write_public(&file, dave.public()).unwrap();
    let path = file.display().to_string();
    app.on_key(key(KeyCode::F(3)));
    press(&mut app, typed(&path));
    app.on_key(key(KeyCode::Enter));
    assert_eq!(app.conversations.len(), 3);
    assert_eq!(app.chosen, Some(2));
    assert_eq!(
        talk(&app, 2).label(),
        format!("dave {}", id_prefix(&dave.id()))
    );
    assert!(talk(&app, 2).messages.is_empty());
    let kept = Settings::load(&dir.join("kard-tui.conf")).unwrap();
    assert_eq!(kept.buddies[1].name, "dave");
    // What is signed with another key is another identity, file or no file.
    app.on_event(received(&carol, b"still here"));
    assert_eq!(
        talk(&app, 1).label(),
        format!("unconfirmed {}", id_prefix(&carol.id()))
    );
    assert_eq!(
        kept.buddies.len(),
        2,
        "Carol is not a buddy until a file says so"
    );
    // The same file again, under another name, is the buddy they already are.
    let again = dir.join("robert.pub");
    keyfile::write_public(&again, bob.public()).unwrap();
    app.on_key(key(KeyCode::F(3)));
    press(&mut app, typed(&again.display().to_string()));
    app.on_key(key(KeyCode::Enter));
    assert_eq!(app.screen, Screen::Add);
    assert_eq!(
        app.notice.as_deref(),
        Some("not added, this identity is already a buddy, as bob")
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_buddy_is_added_only_once_the_settings_are_saved() {
    let bob = identity(2);
    let dir = scratch("tui-add-unwritable");
    let public_file = dir.join("bob.pub");
    keyfile::write_public(&public_file, bob.public()).unwrap();
    let path = dir.join("alice.conf");
    let lock = dir.join("alice.conf.new");
    fs::write(&lock, "an in-progress save").unwrap();
    let mut app = App::new(Settings::empty_at(&path), path.clone());
    press(&mut app, typed(":add bob.pub"));
    app.on_key(key(KeyCode::Enter));
    assert_eq!(app.screen, Screen::Add);
    assert!(app.conversations.is_empty());
    assert!(app.settings.buddies.is_empty());
    assert!(app.notice.as_deref().unwrap().starts_with("not added:"));
    assert!(!path.exists());

    fs::remove_file(&lock).unwrap();
    app.on_key(key(KeyCode::Enter));
    assert_eq!(app.screen, Screen::Chat);
    assert!(talk(&app, 0).confirmed());
    assert_eq!(
        Settings::load_existing(&path).unwrap().buddies[0].name,
        "bob"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn reloading_external_contacts_keeps_history_and_rejects_invalid_changes() {
    let dir = scratch("tui-config-reload");
    let path = dir.join("alice.conf");
    let mut settings = whole(&dir);
    let bob = identity(2);
    let carol = identity(3);
    settings.add_buddy("bob", bob.public().clone()).unwrap();
    settings.save(&path).unwrap();
    let mut app = App::new(settings.clone(), path.clone());
    app.on_event(received(&bob, b"still here"));

    settings.buddies[0].name = "robert".to_owned();
    settings.add_buddy("carol", carol.public().clone()).unwrap();
    settings.groups.push(Group {
        name: "friends".to_owned(),
        members: vec!["robert".to_owned(), "carol".to_owned()],
    });
    settings.save(&path).unwrap();
    let dave = identity(4);
    keyfile::write_public(&dir.join("dave.pub"), dave.public()).unwrap();
    app.settings.base = dir.clone();
    press(&mut app, typed(":add dave.pub"));
    app.on_key(key(KeyCode::Enter));
    assert!(
        app.notice
            .as_deref()
            .unwrap()
            .contains("config changed on disk")
    );
    assert!(app.conversation(&dave.id()).is_none());
    assert_eq!(Settings::load_existing(&path).unwrap(), settings);
    app.on_key(key(KeyCode::Esc));

    press(&mut app, typed(":reload"));
    app.on_key(key(KeyCode::Enter));
    assert_eq!(
        app.chosen_conversation().unwrap().name.as_deref(),
        Some("robert")
    );
    assert_eq!(
        app.chosen_conversation().unwrap().messages[0].text,
        "still here"
    );
    assert_eq!(app.groups[0].members, [bob.id(), carol.id()]);
    assert!(!app.reconnect);

    fs::write(&path, "bad settings").unwrap();
    press(&mut app, typed(":reload"));
    app.on_key(key(KeyCode::Enter));
    assert!(app.notice.as_deref().unwrap().contains("line 1"));
    assert_eq!(app.settings, settings);

    settings.relay = "wss://new.example/v1/ws".to_owned();
    settings.save(&path).unwrap();
    press(&mut app, typed(":reload"));
    app.on_key(key(KeyCode::Enter));
    assert!(app.notice.as_deref().unwrap().contains("restart"));
    assert!(!app.reconnect);
    assert_eq!(app.settings.relay, "wss://relay.example/v1/ws");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn what_a_message_contains_cannot_reach_the_screen_as_is() {
    let mallory = identity(9);
    let mut app = a_client();
    app.on_event(received(&mallory, b"\x1b[2Jhello\n\x1b]0;pwned\x07"));
    assert_eq!(
        talk(&app, 0).messages[0].text,
        r"\x1b[2Jhello\n\x1b]0;pwned\x07"
    );
    // A notice with something from elsewhere in it just the same.
    app.say("added \u{1b}[31mname");
    assert_eq!(app.notice.as_deref(), Some(r"added \x1b[31mname"));
}

#[test]
fn too_many_conversations_are_not_kept_and_that_is_said_once() {
    let bob = identity(2);
    let mut app = a_client();
    for at in 0..MAX_CONVERSATIONS {
        let mut id = [0u8; 32];
        let at = u64::try_from(at).unwrap();
        id[..8].copy_from_slice(&at.to_be_bytes());
        app.conversations.push(Conversation {
            id: IdentityId::from_bytes(id),
            public: bob.public().clone(),
            name: None,
            messages: Vec::new(),
            unread: 0,
        });
    }
    app.chosen = Some(0);
    app.on_event(received(&bob, b"no room"));
    assert_eq!(app.conversations.len(), MAX_CONVERSATIONS);
    let said = format!("{MAX_CONVERSATIONS} conversations are kept at most");
    assert!(
        app.notice.as_deref().unwrap().starts_with(&said),
        "{:?}",
        app.notice
    );
    let once = app.notice.clone();
    app.on_event(received(&bob, b"still no room"));
    assert_eq!(app.notice, once, "said once");

    // Forgetting one makes room, and says how much was left out.
    app.on_key(key(KeyCode::Char('d')));
    assert_eq!(app.conversations.len(), MAX_CONVERSATIONS - 1);
    assert!(
        app.notice
            .as_deref()
            .unwrap()
            .contains("2 messages from unknown senders were ignored"),
        "{:?}",
        app.notice
    );
    app.on_event(received(&bob, b"room now"));
    assert_eq!(app.conversations.len(), MAX_CONVERSATIONS);
    let last = MAX_CONVERSATIONS - 1;
    assert_eq!(
        talk(&app, last).label(),
        format!("unconfirmed {}", id_prefix(&bob.id()))
    );
}

#[test]
fn a_conversation_keeps_the_newest_messages_only() {
    let bob = identity(2);
    let mut app = a_client();
    for at in 0..(MAX_MESSAGES + 5) {
        app.on_event(received(&bob, format!("message {at}").as_bytes()));
    }
    let kept = &talk(&app, 0).messages;
    assert_eq!(kept.len(), MAX_MESSAGES);
    assert_eq!(kept[0].text, "message 5");
    assert_eq!(
        kept.last().unwrap().text,
        format!("message {}", MAX_MESSAGES + 4)
    );
}

#[test]
fn forgetting_a_conversation_drops_it_and_what_was_said_in_it() {
    let bob = identity(2);
    let mut app = a_client();
    for text in ["one", "two", "three"] {
        app.on_event(received(&bob, text.as_bytes()));
    }
    // The same sender is one conversation; three senders make three.
    assert_eq!(app.conversations.len(), 1);
    let carol = identity(3);
    let dave = identity(4);
    app.on_event(received(&carol, b"yo"));
    app.on_event(received(&dave, b"hey"));
    app.on_key(key(KeyCode::Down));
    assert_eq!(app.chosen, Some(1));

    // In the middle: the one after it takes its place.
    app.on_key(key(KeyCode::Delete));
    assert_eq!(app.conversations.len(), 2);
    assert_eq!(app.chosen, Some(1));
    assert_eq!(talk(&app, 1).id, dave.id());
    let said = format!("forgot unconfirmed {}", id_prefix(&carol.id()));
    assert_eq!(app.notice.as_deref(), Some(said.as_str()));
    // At the end: the one before it.
    app.on_key(key(KeyCode::Char('d')));
    assert_eq!(app.chosen, Some(0));
    assert_eq!(talk(&app, 0).id, bob.id());
    // The last one: nothing, and then there is nothing to forget.
    app.on_key(key(KeyCode::Char('d')));
    assert_eq!(app.chosen, None);
    assert!(app.conversations.is_empty());
    app.notice = None;
    app.on_key(key(KeyCode::Char('d')));
    assert_eq!(app.notice, None);
    assert!(app.chosen_conversation().is_none());
}

#[test]
fn what_the_session_says_of_the_rest_is_said_once_it_is_worth() {
    let mut app = a_client();
    app.on_event(Event::Unopenable);
    assert_eq!(
        app.notice.as_deref(),
        Some("a packet arrived that does not open for this identity; not shown")
    );
    app.on_event(Event::OverTheLimit { per_second: 20 });
    assert_eq!(
        app.notice.as_deref(),
        Some("packets are arriving faster than 20 a second; the rest are dropped")
    );
    app.on_event(Event::Dropped { count: 3 });
    assert_eq!(
        app.notice.as_deref(),
        Some("dropped 3 packets over the limit")
    );
    let before = app.notice.clone();
    app.on_event(Event::Settled);
    assert_eq!(app.notice, before);
}

// ------------------------------------------------------------- the connection

#[test]
fn what_the_connection_does_is_shown_in_words() {
    let mut app = a_client();
    assert_eq!(app.link, Connection::Off);
    assert_eq!(app.link.words(), ("● Not configured".to_owned(), None));
    app.on_session_started(identity(1).id());
    assert_eq!(app.link.words(), ("● Connecting".to_owned(), None));
    assert_eq!(app.me, id_prefix(&identity(1).id()));
    assert_eq!(app.me_whole, identity(1).id().to_hex());
    app.on_event(Event::Connected);
    assert_eq!(app.link.words(), ("● Online".to_owned(), None));
    assert_eq!(app.notice, None, "the title says it");

    let later = Duration::from_secs(4);
    app.on_event(Event::NotConnected {
        reason: "timed out".to_owned(),
        again: Again::After(later),
    });
    let Connection::Down {
        reason,
        retry_at: Some(_),
    } = &app.link
    else {
        panic!("the connection is down: {:?}", app.link);
    };
    assert_eq!(reason, "could not connect: timed out");
    let (word, more) = app.link.words();
    assert_eq!(word, "● Offline");
    let more = more.unwrap();
    assert!(
        more.starts_with("retrying in ") && more.ends_with(" s · could not connect: timed out"),
        "{more}"
    );
    // The wait is counted up to the next second, and never below nothing.
    let past = Instant::now() - Duration::from_secs(1);
    let down = |retry_at| Connection::Down {
        reason: "x".to_owned(),
        retry_at: Some(retry_at),
    };
    assert_eq!(
        down(Instant::now() + Duration::from_millis(2500)).words(),
        (
            "● Offline".to_owned(),
            Some("retrying in 3 s · x".to_owned())
        )
    );
    assert_eq!(
        down(past).words(),
        (
            "● Offline".to_owned(),
            Some("retrying in 0 s · x".to_owned())
        )
    );

    // Giving up is said once, with why, and nothing is counted down.
    app.on_event(Event::Disconnected {
        reason: "connection closed by the relay (4005)".to_owned(),
        again: Again::Never(
            "another connection authenticated as this identity; two clients must not share a key",
        ),
    });
    assert_eq!(
        app.link.words(),
        (
            "● Offline".to_owned(),
            Some("not retrying · disconnected (connection closed by the relay (4005))".to_owned())
        )
    );
    assert_eq!(
        app.notice.as_deref(),
        Some(
            "disconnected (connection closed by the relay (4005)): another connection authenticated \
             as this identity; two clients must not share a key"
        )
    );
}

// --------------------------------------------------------------------- the keys

#[test]
fn ctrl_c_leaves_and_only_a_press_of_it_does() {
    let mut app = a_client();
    app.on_key(key(KeyCode::Tab));
    app.on_key(key(KeyCode::Char('c')));
    app.on_key(with(KeyCode::Char('c'), KeyModifiers::SHIFT));
    assert!(!app.quit);
    // Some terminals report releases; one is not a press.
    let release = KeyEvent::new_with_kind(
        KeyCode::Char('c'),
        KeyModifiers::CONTROL,
        KeyEventKind::Release,
    );
    assert_eq!(release.kind, KeyEventKind::Release);
    app.on_key(release);
    assert!(!app.quit);
    app.on_key(ctrl('c'));
    assert!(app.quit);
}

#[test]
fn the_help_takes_one_key_and_the_screens_are_reached_by_the_function_keys() {
    let mut app = a_client();
    app.on_key(key(KeyCode::F(1)));
    assert!(app.help);
    // Any other key closes it, and does nothing else.
    app.on_key(key(KeyCode::Char('x')));
    assert!(!app.help);
    assert!(!app.quit);
    assert!(app.input.text.is_empty());
    // Ctrl+C leaves from anywhere, the help included.
    app.on_key(key(KeyCode::F(1)));
    app.on_key(ctrl('c'));
    assert!(app.quit);
    app.quit = false;
    app.help = false;
    app.on_key(key(KeyCode::Tab));
    assert_eq!(app.focus, Focus::Message);
    app.on_key(key(KeyCode::F(1)));
    app.on_key(key(KeyCode::Tab));
    assert!(!app.help);
    assert_eq!(app.focus, Focus::Message);

    // F2 opens the settings from anywhere; Esc leaves them, dropping nothing else.
    app.on_key(key(KeyCode::F(2)));
    assert_eq!(app.screen, Screen::Settings);
    assert_eq!(app.focus, Focus::Message);
    app.on_key(key(KeyCode::Tab));
    app.on_key(key(KeyCode::Char('d')));
    assert_eq!(
        app.focus,
        Focus::Message,
        "the conversations' keys are not the settings'"
    );
    app.on_key(key(KeyCode::Esc));
    assert_eq!(app.screen, Screen::Chat);
    // F3 opens the adding of a conversation, empty; Esc leaves it.
    app.on_key(key(KeyCode::F(3)));
    assert_eq!(app.screen, Screen::Add);
    assert!(app.add.text.is_empty());
    app.on_key(key(KeyCode::Esc));
    assert_eq!(app.screen, Screen::Chat);
    // Tab goes back to the conversations.
    app.on_key(key(KeyCode::Tab));
    assert_eq!(app.focus, Focus::Conversations);
}

#[test]
fn page_up_and_page_down_scroll_and_stop_at_both_ends() {
    let mut app = a_client();
    app.on_key(key(KeyCode::PageDown));
    assert_eq!(app.scrolled, 0);
    app.on_key(key(KeyCode::PageUp));
    assert_eq!(app.scrolled, PAGE);
    for _ in 0..400 {
        app.on_key(key(KeyCode::PageUp));
    }
    assert_eq!(app.scrolled, MAX_SCROLLED);
    app.on_key(key(KeyCode::PageDown));
    assert_eq!(app.scrolled, MAX_SCROLLED - PAGE);
}

// ---------------------------------------------------------------------- groups

#[test]
fn the_buddies_in_the_settings_are_there_from_the_start_and_so_are_the_groups() {
    let dir = scratch("tui-buddies");
    let (bob, carol, dave) = (identity(2), identity(3), identity(4));
    let mut app = with_buddies(
        &dir,
        &["bob", "carol", "dave"],
        &[("friends", &["bob", "carol"])],
    );
    // Every buddy is a conversation, called what the file calls them.
    let labels: Vec<String> = app.conversations.iter().map(Conversation::label).collect();
    assert_eq!(
        labels,
        [
            format!("bob {}", id_prefix(&bob.id())),
            format!("carol {}", id_prefix(&carol.id())),
            format!("dave {}", id_prefix(&dave.id())),
        ]
    );
    assert!(app.conversations.iter().all(Conversation::confirmed));
    // The list is the groups and then the buddies; the first of it is chosen.
    assert_eq!(app.groups.len(), 1);
    assert_eq!(app.groups[0].name, "friends");
    assert_eq!(app.groups[0].members, [bob.id(), carol.id()]);
    assert_eq!(app.places(), 4);
    assert_eq!(app.chosen_place(), Some(0));
    assert_eq!(
        app.chosen_group().map(|group| group.name.as_str()),
        Some("friends")
    );
    assert!(app.chosen_conversation().is_none());

    // Down goes on to the buddies; up and down stop at the ends.
    app.on_key(key(KeyCode::Down));
    assert_eq!((app.chosen, app.group_chosen), (Some(0), None));
    assert_eq!(app.chosen_place(), Some(1));
    app.on_key(key(KeyCode::Char('j')));
    assert_eq!(app.chosen, Some(1));
    assert_eq!(app.chosen_place(), Some(2));
    app.on_key(key(KeyCode::Up));
    app.on_key(key(KeyCode::Up));
    app.on_key(key(KeyCode::Up));
    assert_eq!(app.chosen_place(), Some(0));
    assert_eq!(app.group_chosen, Some(0));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_message_to_a_group_is_one_to_each_member_saying_which_group_and_the_group_shows_what_became_of_it()
 {
    let dir = scratch("tui-group-send");
    let (me, bob, carol) = (identity(1), identity(2), identity(3));
    let mut app = with_buddies(&dir, &["bob", "carol"], &[("friends", &["bob", "carol"])]);
    app.on_session_started(me.id());
    let outgoing = send_all(&mut app, "hi all");
    assert_eq!(outgoing.len(), 2, "one for each member");
    assert!(outgoing[0].public == *bob.public());
    assert!(outgoing[1].public == *carol.public());
    // Each says which group it is for, and who is in it as this client has
    // them: itself among them.
    let said = group_note("friends", &[&me, &bob, &carol], "hi all");
    assert_eq!(
        outgoing
            .iter()
            .map(|outgoing| (outgoing.tag, outgoing.text.as_str()))
            .collect::<Vec<_>>(),
        [(0, said.as_str()), (1, said.as_str())]
    );
    assert!(app.input.text.is_empty());
    // In neither member's conversation: it was for the group.
    assert!(talk(&app, 0).messages.is_empty() && talk(&app, 1).messages.is_empty());
    // The group shows one line, with what became of it for each.
    let said = app.group_said(0);
    assert_eq!(
        (
            said.len(),
            said[0].mine,
            said[0].who.as_str(),
            said[0].text,
            said[0].after.as_str(),
            said[0].over.as_deref(),
            said[0].under.as_deref()
        ),
        (1, true, "me", "hi all", "…\u{a0}sending", None, None)
    );
    let GroupLine::Sent { to, .. } = &app.groups[0].log[0] else {
        panic!("what went to the group is kept by it");
    };
    assert_eq!(
        to,
        &[
            (bob.id(), State::Sending { tag: 0 }),
            (carol.id(), State::Sending { tag: 1 })
        ]
    );
    for (tag, outcome) in [(0, Outcome::Forwarded), (1, Outcome::Unreachable)] {
        app.on_event(Event::Sent {
            tag,
            to: bob.id(),
            outcome,
        });
    }
    let said = app.group_said(0);
    assert_eq!(
        (said.len(), said[0].after.as_str()),
        (1, "✓\u{a0}1/2 · ✗\u{a0}1 with no one connected")
    );

    // What is said to one of them alone is not the group's, and says nothing
    // of itself.
    app.on_key(key(KeyCode::Tab));
    app.on_key(key(KeyCode::Down));
    assert_eq!(app.chosen, Some(0));
    let outgoing = send(&mut app, "psst").unwrap();
    assert_eq!(outgoing.text, "psst");
    assert_eq!(
        (
            talk(&app, 0).messages.len(),
            talk(&app, 0).messages[0].note.is_empty()
        ),
        (1, true)
    );
    assert_eq!(app.group_said(0).len(), 1);

    // A second one, when all of it got through: said so, and no more than that.
    app.on_key(key(KeyCode::Tab));
    app.on_key(key(KeyCode::Up));
    assert_eq!(app.group_chosen, Some(0));
    let outgoing = send_all(&mut app, "again");
    for outgoing in &outgoing {
        app.on_event(Event::Sent {
            tag: outgoing.tag,
            to: bob.id(),
            outcome: Outcome::Forwarded,
        });
    }
    let said = app.group_said(0);
    assert_eq!(
        (said.len(), said[1].text, said[1].after.as_str()),
        (2, "again", "✓\u{a0}2/2")
    );
    // A message the session could not take says so in the count.
    let outgoing = send_all(&mut app, "a third");
    app.not_taken(outgoing[1].tag);
    let said = app.group_said(0);
    assert_eq!(
        said[2].after,
        "✓\u{a0}0/2 · ✗\u{a0}1 not sent · …\u{a0}1 still sending"
    );
    app.not_taken(outgoing[0].tag);
    assert_eq!(app.group_said(0)[2].after, "✗\u{a0}0/2 · ✗\u{a0}2 not sent");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn what_a_member_says_for_the_group_is_in_the_group_and_not_in_their_own_conversation() {
    let dir = scratch("tui-group-said");
    let (me, bob, carol) = (identity(1), identity(2), identity(3));
    let mut app = with_buddies(&dir, &["bob", "carol"], &[("friends", &["bob", "carol"])]);
    app.on_session_started(me.id());
    let for_friends = |who: &SecretIdentity, text: &str| {
        received(who, group_note("friends", &[who, &me], text).as_bytes())
    };
    // The group is chosen: what comes for it is seen there, and nowhere else.
    app.on_event(for_friends(&bob, "hey all"));
    assert_eq!((talk(&app, 0).unread, app.groups[0].unread), (0, 0));
    assert!(
        talk(&app, 0).messages.is_empty(),
        "not in Bob's conversation"
    );
    let said = app.group_said(0);
    assert_eq!(
        (said.len(), said[0].mine, said[0].who.as_str(), said[0].text),
        (1, false, "bob", "hey all")
    );
    // Bob's own conversation is chosen: what comes for the group is not seen
    // there.
    app.on_key(key(KeyCode::Down));
    app.on_event(for_friends(&carol, "hi"));
    assert_eq!(
        (
            talk(&app, 0).unread,
            talk(&app, 1).unread,
            app.groups[0].unread
        ),
        (0, 0, 1)
    );
    assert!(talk(&app, 1).messages.is_empty(), "not in Carol's either");
    // In the group, both, in the order they came.
    let said = app.group_said(0);
    assert_eq!(
        (said[0].who.as_str(), said[1].who.as_str()),
        ("bob", "carol")
    );
    // Choosing the group reads what was unread there.
    app.on_key(key(KeyCode::Up));
    assert_eq!((app.groups[0].unread, talk(&app, 1).unread), (0, 0));
    app.on_event(for_friends(&carol, "again"));
    assert_eq!(app.groups[0].unread, 0);
    // What comes without saying it is for the group is the sender's alone.
    app.on_event(received(&carol, b"just you"));
    assert_eq!(
        (
            app.groups[0].unread,
            talk(&app, 1).unread,
            app.groups[0].log.len()
        ),
        (0, 1, 3)
    );
    assert_eq!(talk(&app, 1).messages.len(), 1);
    // Said to be for a group this client is not said to be in: not shown as
    // the group's, but as the sender's, and without what it said of itself.
    app.on_event(received(
        &bob,
        group_note("friends", &[&bob, &carol], "not you").as_bytes(),
    ));
    assert_eq!(
        (app.groups[0].log.len(), talk(&app, 0).messages.len()),
        (3, 1)
    );
    assert_eq!(
        (
            talk(&app, 0).messages[0].text.as_str(),
            talk(&app, 0).unread
        ),
        ("not you", 1)
    );
    // Whoever is no buddy may say anything: nothing is read of it.
    app.on_event(received(
        &identity(9),
        group_note("friends", &[&bob, &me], "let me in").as_bytes(),
    ));
    assert_eq!(app.groups[0].log.len(), 3);
    let shown = last(&app, 2);
    assert!(matches!(&shown, Some((false, text)) if text.starts_with("[kard-tui 1]")));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_group_its_members_tell_of_is_taken_in_for_now_and_kept_by_f4() {
    let dir = scratch("tui-group-told");
    let file = dir.join("kard-tui.conf");
    let (me, bob, carol, dave) = (identity(1), identity(2), identity(3), identity(4));
    let mut app = with_buddies(&dir, &["bob", "carol", "dave"], &[]);
    app.on_session_started(me.id());
    // Bob sends for a group this file does not have, with carol and dave in
    // it as he has them, and one more who is no buddy here.
    app.on_event(received(
        &bob,
        group_note(
            "friends",
            &[&bob, &me, &carol, &dave, &identity(9)],
            "hey all",
        )
        .as_bytes(),
    ));
    assert_eq!(groups_of(&app).len(), 1);
    assert_eq!(
        (
            app.groups[0].name.as_str(),
            app.groups[0].kept,
            app.groups[0].members.clone()
        ),
        ("friends", false, vec![bob.id(), carol.id(), dave.id()])
    );
    assert_eq!((app.groups[0].unread, app.groups[0].log.len()), (1, 1));
    assert!(
        talk(&app, 0).messages.is_empty(),
        "not in Bob's conversation"
    );
    // Bob's row was chosen and stays chosen: the group is over it now.
    assert_eq!(app.chosen_place(), Some(1));
    assert!(Settings::load(&file).unwrap().groups.is_empty());
    // F4 over it keeps it in the file.
    app.on_key(key(KeyCode::Up));
    assert_eq!((app.group_chosen, app.groups[0].unread), (Some(0), 0));
    app.on_key(key(KeyCode::F(4)));
    assert_eq!(
        app.notice.as_deref(),
        Some("kept friends in the settings file")
    );
    assert!(app.groups[0].kept);
    let kept = Settings::load(&file).unwrap();
    assert_eq!(kept.groups.len(), 1);
    assert_eq!(kept.groups[0].name, "friends");
    assert_eq!(kept.groups[0].members, ["bob", "carol", "dave"]);
    app.on_key(key(KeyCode::F(4)));
    assert_eq!(
        app.notice.as_deref(),
        Some("friends is in the settings file already")
    );
    // What is said there goes to who was said to be in it.
    let outgoing = send_all(&mut app, "hi all");
    assert_eq!(outgoing.len(), 3);
    assert!(outgoing[2].public == *dave.public());

    // Another told of, forgotten with d before it is kept: gone, and not
    // taken in again this session.
    app.on_key(key(KeyCode::Tab));
    app.on_event(received(
        &carol,
        group_note("work", &[&carol, &me, &bob], "psst").as_bytes(),
    ));
    assert_eq!(groups_of(&app).len(), 2);
    assert_eq!((app.group_chosen, app.groups[1].unread), (Some(0), 1));
    app.on_key(key(KeyCode::Down));
    assert_eq!(app.group_chosen, Some(1));
    app.on_key(key(KeyCode::Char('d')));
    assert_eq!(
        app.notice.as_deref(),
        Some(
            "forgot work: its members' messages told of it; it is not taken in again this session"
        )
    );
    assert_eq!(groups_of(&app).len(), 1);
    assert_eq!(app.group_chosen, Some(0));
    app.on_event(received(
        &carol,
        group_note("work", &[&carol, &me], "again").as_bytes(),
    ));
    assert_eq!(groups_of(&app).len(), 1);
    assert_eq!(last(&app, 1), Some((false, "again".to_owned())));
    // And it says over it why it is there.
    let over = |app: &App, at: usize| {
        app.talk_said(at)
            .last()
            .and_then(|said| said.over.as_deref().map(str::to_owned))
    };
    assert_eq!(
        over(&app, 1),
        Some("said for # work: not taken in here".to_owned())
    );
    // A group called what a buddy is could not be kept: it is not taken in.
    app.on_event(received(
        &bob,
        group_note("carol", &[&bob, &me], "hm").as_bytes(),
    ));
    assert_eq!(groups_of(&app).len(), 1);
    assert_eq!(last(&app, 0), Some((false, "hm".to_owned())));
    assert_eq!(
        over(&app, 0),
        Some("said for # carol: not taken in here".to_owned())
    );
    // Told of again, one that is not kept grows as members name buddies here.
    app.on_event(received(
        &dave,
        group_note("lunch", &[&dave, &me], "noon?").as_bytes(),
    ));
    app.on_event(received(
        &bob,
        group_note("lunch", &[&bob, &me, &dave], "sure").as_bytes(),
    ));
    let lunch = app
        .groups
        .iter()
        .find(|group| group.name == "lunch")
        .unwrap();
    assert_eq!(lunch.members, [dave.id(), bob.id()]);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_group_told_of_goes_when_no_buddy_is_left_in_it() {
    let dir = scratch("tui-group-told-emptied");
    let (me, bob, carol) = (identity(1), identity(2), identity(3));
    let mut app = with_buddies(&dir, &["bob", "carol"], &[]);
    app.on_session_started(me.id());
    app.on_event(received(
        &bob,
        group_note("work", &[&bob, &me, &carol], "psst").as_bytes(),
    ));
    assert_eq!(groups_of(&app)[0].2, ["bob", "carol"]);
    // Bob, whose row is chosen under the group, forgotten: Carol is left.
    app.on_key(key(KeyCode::Char('d')));
    assert_eq!(groups_of(&app)[0].2, ["carol"]);
    assert_eq!(app.chosen_place(), Some(1));
    // And her: nothing is left to send to there, and the group goes with her.
    app.on_key(key(KeyCode::Char('d')));
    assert!(app.groups.is_empty());
    assert_eq!(app.chosen_place(), None);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn what_is_called_whose_words_a_message_says_it_holds() {
    let dir = scratch("tui-called");
    let (me, bob) = (identity(1), identity(2));
    let mut app = with_buddies(&dir, &["bob"], &[]);
    app.on_session_started(me.id());
    // A buddy by their nickname, whatever name came with the message.
    assert_eq!(app.called(&code(&bob), None), "bob");
    assert_eq!(app.called(&code(&bob), Some("robert")), "bob");
    // Anybody else by their code, and the name in brackets where one came.
    assert_eq!(app.called("0123456789abcdef", None), "?0123456789abcdef");
    assert_eq!(
        app.called("0123456789abcdef", Some("dan")),
        "?0123456789abcdef (dan)"
    );
    // The words of this client's own, as another passes them on.
    assert_eq!(app.called(&code(&me), Some("alice")), "me");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn who_members_say_is_in_a_kept_group_is_taken_in_by_f4_only() {
    let dir = scratch("tui-group-told-kept");
    let file = dir.join("kard-tui.conf");
    let (me, bob, carol, dave) = (identity(1), identity(2), identity(3), identity(4));
    let mut app = with_buddies(
        &dir,
        &["bob", "carol", "dave"],
        &[("friends", &["bob", "carol"])],
    );
    app.on_session_started(me.id());
    app.on_event(received(
        &bob,
        group_note("friends", &[&bob, &me, &carol, &dave], "hey").as_bytes(),
    ));
    let group = &app.groups[0];
    assert!(group.kept);
    assert_eq!(
        group.members,
        [bob.id(), carol.id()],
        "what the file has is who a message goes to"
    );
    assert_eq!(group.told, [dave.id()]);
    // So said to begin with, and nothing else.
    let outgoing = send_all(&mut app, "hi");
    assert_eq!(outgoing.len(), 2);
    // F4 takes them in, and the file says so.
    app.on_key(key(KeyCode::Tab));
    app.on_key(key(KeyCode::F(4)));
    assert_eq!(
        app.notice.as_deref(),
        Some("friends took in dave, as its members said")
    );
    let group = &app.groups[0];
    assert!(group.told.is_empty() && group.kept);
    assert_eq!(group.members.len(), 3);
    assert_eq!(
        Settings::load(&file).unwrap().groups[0].members,
        ["bob", "carol", "dave"]
    );
    // What members name that is no buddy here is nothing to this client.
    app.on_event(received(
        &bob,
        group_note("friends", &[&bob, &me, &identity(9)], "hm").as_bytes(),
    ));
    assert!(app.groups[0].told.is_empty());
    // Told of over a row that is no group: F4 says which to choose.
    app.on_key(key(KeyCode::Down));
    assert!(app.group_chosen.is_none());
    app.on_key(key(KeyCode::F(4)));
    assert_eq!(
        app.notice.as_deref(),
        Some("F4 keeps a group in the settings file: choose a group first")
    );
    // A file that cannot be written: kept for this session, and said so.
    fs::create_dir_all(dir.join("kard-tui.conf.new")).unwrap();
    app.on_key(key(KeyCode::Up));
    app.on_event(received(
        &bob,
        group_note("club", &[&bob, &me, &carol], "in?").as_bytes(),
    ));
    assert_eq!(app.groups.len(), 2);
    app.on_key(key(KeyCode::Down));
    assert_eq!(app.group_chosen, Some(1));
    app.on_key(key(KeyCode::F(4)));
    let said = app.notice.as_deref().unwrap();
    assert!(
        said.starts_with("kept club in the settings file; the settings file could not be written"),
        "{said}"
    );
    // For now: still here, as one told of, to be kept again or forgotten.
    assert!(!app.groups[1].kept, "{said}");
    assert_eq!(app.groups[1].members, [bob.id(), carol.id()]);
    assert_eq!(Settings::load(&file).unwrap().groups.len(), 1);
    // A change among the buddies does not take it away: Dave, the last row.
    hand(
        &mut app,
        [
            key(KeyCode::Down),
            key(KeyCode::Down),
            key(KeyCode::Down),
            key(KeyCode::Down),
            key(KeyCode::Char('d')),
        ],
    );
    assert_eq!(
        app.groups.len(),
        2,
        "{}",
        app.notice.as_deref().unwrap_or("")
    );
    assert_eq!(app.groups[1].name, "club");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_row_marked_and_then_forgotten_is_no_longer_marked() {
    let dir = scratch("tui-mark-forgotten");
    let (me, bob, carol) = (identity(1), identity(2), identity(3));
    let mut app = with_buddies(&dir, &["bob", "carol"], &[]);
    app.on_session_started(me.id());
    // A group Bob's message told of, marked; then, chosen, forgotten.
    app.on_event(received(
        &bob,
        group_note("work", &[&bob, &me, &carol], "psst").as_bytes(),
    ));
    hand(
        &mut app,
        [
            key(KeyCode::Up),
            key(KeyCode::Char(' ')),
            key(KeyCode::Char('d')),
        ],
    );
    assert_eq!(app.groups.len(), 0);
    assert!(
        app.marked.is_empty(),
        "the group is gone, and its mark with it"
    );
    // Carol marked; then, chosen, forgotten.
    app.on_key(key(KeyCode::Down));
    app.on_key(key(KeyCode::Char(' ')));
    assert_eq!(app.marked, [Target::Talk(carol.id())]);
    app.on_key(key(KeyCode::Char('d')));
    assert!(
        app.marked.is_empty(),
        "{}",
        app.notice.as_deref().unwrap_or("")
    );
    // What goes to Bob says no one else got it.
    app.on_key(key(KeyCode::Up));
    let outgoing = send_all(&mut app, "hi");
    assert_eq!(outgoing.len(), 1);
    assert_eq!(outgoing[0].text, "hi");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn one_message_to_more_than_one_says_to_each_who_else_got_it() {
    let dir = scratch("tui-cc");
    let (me, bob, carol, dave) = (identity(1), identity(2), identity(3), identity(4));
    let mut app = with_buddies(
        &dir,
        &["bob", "carol", "dave"],
        &[("friends", &["bob", "carol"])],
    );
    app.on_session_started(me.id());
    // The group is chosen. Dave is marked, unmarked, and marked again.
    assert_eq!(app.chosen_place(), Some(0));
    hand(
        &mut app,
        [key(KeyCode::Down), key(KeyCode::Down), key(KeyCode::Down)],
    );
    assert_eq!(app.chosen, Some(2));
    app.on_key(key(KeyCode::Char(' ')));
    assert!(app.marked_at(3) && !app.marked_at(0));
    app.on_key(key(KeyCode::Char(' ')));
    assert!(app.marked.is_empty());
    app.on_key(key(KeyCode::Char(' ')));
    hand(
        &mut app,
        [key(KeyCode::Up), key(KeyCode::Up), key(KeyCode::Up)],
    );
    assert_eq!(app.chosen_place(), Some(0), "the mark stays with the row");
    // One message: a copy for each member of the group, and one for Dave.
    // Each says who else got it.
    let outgoing = send_all(&mut app, "to you both");
    assert_eq!(outgoing.len(), 3);
    let to_the_group = Note {
        group: Some(GroupSaid {
            name: "friends".to_owned(),
            members: [&me, &bob, &carol].iter().map(|who| code(who)).collect(),
        }),
        cc: vec![Other::Code(code(&dave))],
        forwarded: None,
    }
    .written("to you both");
    let to_dave = Note {
        group: None,
        cc: vec![Other::Group("friends".to_owned())],
        forwarded: None,
    }
    .written("to you both");
    assert_eq!(
        outgoing
            .iter()
            .map(|outgoing| outgoing.text.as_str())
            .collect::<Vec<_>>(),
        [
            to_the_group.as_str(),
            to_the_group.as_str(),
            to_dave.as_str()
        ]
    );
    assert!(app.marked.is_empty(), "the marks were for that message");
    // Shown here as it will be there.
    let said = app.group_said(0);
    assert_eq!(
        (said[0].text, said[0].under.as_deref()),
        ("to you both", Some("cc dave"))
    );
    let said = app.talk_said(2);
    assert_eq!(
        (said[0].text, said[0].under.as_deref()),
        ("to you both", Some("cc # friends"))
    );

    // Two buddies, and no group.
    hand(
        &mut app,
        [
            key(KeyCode::Tab),
            key(KeyCode::Down),
            key(KeyCode::Char(' ')),
            key(KeyCode::Down),
            key(KeyCode::Char(' ')),
        ],
    );
    assert_eq!(app.chosen, Some(1));
    let outgoing = send_all(&mut app, "hi both");
    assert_eq!(outgoing.len(), 2);
    let to_carol = Note {
        group: None,
        cc: vec![Other::Code(code(&bob))],
        forwarded: None,
    }
    .written("hi both");
    let to_bob = Note {
        group: None,
        cc: vec![Other::Code(code(&carol))],
        forwarded: None,
    }
    .written("hi both");
    assert_eq!(
        outgoing
            .iter()
            .map(|outgoing| outgoing.text.as_str())
            .collect::<Vec<_>>(),
        [to_carol.as_str(), to_bob.as_str()]
    );
    assert_eq!(
        (
            app.talk_said(0)[0].under.as_deref(),
            app.talk_said(1)[0].under.as_deref()
        ),
        (Some("cc carol"), Some("cc bob"))
    );
    // One alone again: nothing is said of itself.
    send_all(&mut app, "just you");
    assert_eq!(talk(&app, 1).messages.len(), 2);
    assert!(talk(&app, 1).messages[1].note.is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_message_is_passed_on_saying_whose_words_it_holds() {
    let dir = scratch("tui-pass-on");
    let (me, bob, carol) = (identity(1), identity(2), identity(3));
    let mut app = with_buddies(&dir, &["bob", "carol"], &[]);
    app.on_session_started(me.id());
    // Nothing said, nothing to pass on.
    app.on_key(key(KeyCode::Char('f')));
    assert_eq!(
        app.notice.as_deref(),
        Some("there is nothing here to pass on")
    );
    assert!(app.passing.is_none());
    app.on_event(received(&bob, b"hello"));
    app.on_event(received(&bob, b"again"));
    // Bob's conversation is chosen. f looks the newest over; Up goes back,
    // and stops at the oldest.
    assert_eq!(app.chosen, Some(0));
    app.on_key(key(KeyCode::Char('f')));
    assert_eq!(
        app.passing
            .as_ref()
            .map(|passing| (passing.back, passing.quote.is_none())),
        Some((0, true))
    );
    assert_eq!(
        app.looked_at(0).map(|said| said.text.to_owned()),
        Some("again".to_owned())
    );
    app.on_key(key(KeyCode::Up));
    app.on_key(key(KeyCode::Up));
    assert_eq!(app.passing.as_ref().map(|passing| passing.back), Some(1));
    app.on_key(key(KeyCode::Enter));
    assert!(
        app.passing
            .as_ref()
            .is_some_and(|passing| passing.quote.is_some())
    );
    // To Carol: Down to her, and Enter.
    let outgoing = hand(&mut app, [key(KeyCode::Down), key(KeyCode::Enter)]);
    assert_eq!(outgoing.len(), 1);
    assert!(outgoing[0].public == *carol.public());
    assert_eq!(
        outgoing[0].text,
        format!("[kard-tui 1]\nForwarded-From: {} bob\n\nhello", code(&bob))
    );
    assert_eq!(app.notice.as_deref(), Some("passed on to carol"));
    assert!(app.passing.is_none());
    assert_eq!(app.input.text, "", "nothing was typed");
    // Carol's conversation shows it as whose words it holds.
    let said = app.talk_said(1);
    assert_eq!(
        (
            said.len(),
            said[0].mine,
            said[0].text,
            said[0].over.as_deref()
        ),
        (1, true, "hello", Some("forwarded from bob"))
    );
    // Esc along the way passes nothing on.
    app.on_key(key(KeyCode::Char('f')));
    app.on_key(key(KeyCode::Esc));
    assert!(app.passing.is_none());
    assert_eq!(app.notice.as_deref(), Some("not passed on"));
    // Passed on again from where it went, it still says whose words it holds;
    // to more than one with Space, and each copy says who else got it.
    app.on_key(key(KeyCode::Char('f')));
    app.on_key(key(KeyCode::Enter));
    let outgoing = hand(
        &mut app,
        [
            key(KeyCode::Char(' ')),
            key(KeyCode::Up),
            key(KeyCode::Char(' ')),
            key(KeyCode::Enter),
        ],
    );
    assert_eq!(outgoing.len(), 2);
    for (outgoing, other) in outgoing.iter().zip([&carol, &bob]) {
        assert_eq!(
            outgoing.text,
            format!(
                "[kard-tui 1]\nCc: {}\nForwarded-From: {} bob\n\nhello",
                code(other),
                code(&bob)
            )
        );
    }
    assert!(outgoing[0].public == *bob.public());
    assert!(outgoing[1].public == *carol.public());
    assert!(app.passing.is_none());
    assert_eq!(app.notice.as_deref(), Some("passed on to bob, carol"));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_group_message_is_passed_on_saying_where_it_was_said() {
    let dir = scratch("tui-pass-on-group");
    let (me, bob, carol) = (identity(1), identity(2), identity(3));
    let mut app = with_buddies(&dir, &["bob", "carol"], &[("friends", &["bob", "carol"])]);
    app.on_session_started(me.id());
    app.on_event(received(
        &bob,
        group_note("friends", &[&bob, &me, &carol], "hey").as_bytes(),
    ));
    // The group is chosen. f looks over what was said there.
    assert_eq!(app.chosen_place(), Some(0));
    let outgoing = hand(
        &mut app,
        [
            key(KeyCode::Char('f')),
            key(KeyCode::Enter),
            key(KeyCode::Down),
            key(KeyCode::Down),
            key(KeyCode::Enter),
        ],
    );
    assert_eq!(outgoing.len(), 1);
    assert!(outgoing[0].public == *carol.public());
    assert_eq!(
        outgoing[0].text,
        format!(
            "[kard-tui 1]\nForwarded-From: {} bob\nForwarded-In: friends\n\nhey",
            code(&bob)
        )
    );
    // Back in the group: what this client says there is passed on as its own
    // words, with nothing said over it.
    assert_eq!(app.chosen_place(), Some(2), "the choice stayed with Carol");
    hand(&mut app, [key(KeyCode::Up), key(KeyCode::Up)]);
    assert_eq!(app.chosen_place(), Some(0));
    assert_eq!(send_all(&mut app, "mine").len(), 2);
    let outgoing = hand(
        &mut app,
        [
            key(KeyCode::Tab),
            key(KeyCode::Char('f')),
            key(KeyCode::Enter),
            key(KeyCode::Down),
            key(KeyCode::Enter),
        ],
    );
    assert_eq!(outgoing.len(), 1);
    assert!(outgoing[0].public == *bob.public());
    assert_eq!(outgoing[0].text, "mine");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn what_comes_passed_on_or_sent_to_others_says_so_as_its_sender_says() {
    let (alice, bob, me) = (identity(4), identity(2), identity(3));
    let mut from_alice = with_buddies(&scratch("tui-pass-on-from"), &["bob", "carol"], &[]);
    let mut mine = with_buddies(&scratch("tui-pass-on-to"), &["alice", "bob"], &[]);
    from_alice.on_session_started(alice.id());
    mine.on_session_started(me.id());
    let came = |mine: &mut App, what: &Outgoing| {
        mine.on_event(Event::Received {
            from: alice.id(),
            sender: Box::new(alice.public().clone()),
            content: what.text.clone().into_bytes(),
        });
    };
    // Bob's words, passed on by Alice: said to be his, on her word.
    from_alice.on_event(received(&bob, b"see you at six"));
    let outgoing = hand(
        &mut from_alice,
        [
            key(KeyCode::Char('f')),
            key(KeyCode::Enter),
            key(KeyCode::Down),
            key(KeyCode::Enter),
        ],
    );
    assert_eq!(outgoing.len(), 1);
    came(&mut mine, &outgoing[0]);
    let said = mine.talk_said(0);
    assert_eq!(
        (
            said.len(),
            said[0].text,
            said[0].over.as_deref(),
            said[0].under.as_deref()
        ),
        (
            1,
            "see you at six",
            Some("forwarded from bob · alice's word"),
            None
        )
    );
    // The words of whoever is no buddy here: by their code, with the name
    // Alice gave and where she says it was said.
    let who = identity(9);
    mine.on_event(received(
        &alice,
        Note {
            forwarded: Some(Forwarded {
                code: code(&who),
                name: Some("dan".to_owned()),
                in_group: Some("work".to_owned()),
            }),
            ..Note::default()
        }
        .written("who is this")
        .as_bytes(),
    ));
    let said = mine.talk_said(0);
    assert_eq!(
        said[1].over.as_deref(),
        Some(
            format!(
                "forwarded from ?{} (dan), in # work · alice's word",
                code(&who)
            )
            .as_str()
        )
    );
    // Sent to others as well: who, as this client calls them; by their code
    // where it has no name for them; and a group by its name.
    mine.on_event(received(
        &alice,
        Note {
            cc: vec![
                Other::Code(code(&bob)),
                Other::Code(code(&identity(8))),
                Other::Group("work".to_owned()),
            ],
            ..Note::default()
        }
        .written("fyi")
        .as_bytes(),
    ));
    let said = mine.talk_said(0);
    assert_eq!(
        (said[2].text, said[2].under.as_deref()),
        (
            "fyi",
            Some(format!("cc bob, ?{}, # work", code(&identity(8))).as_str())
        )
    );
    // Sent to me among others: I am not told of myself.
    mine.on_event(received(
        &alice,
        Note {
            cc: vec![Other::Code(code(&me))],
            ..Note::default()
        }
        .written("hi")
        .as_bytes(),
    ));
    assert_eq!(mine.talk_said(0)[3].under, None);
    // What says something of itself, from whoever is no buddy: not read.
    let stranger = identity(9);
    mine.on_event(received(
        &stranger,
        Note {
            cc: vec![Other::Code(code(&bob))],
            forwarded: Some(Forwarded {
                code: code(&who),
                name: None,
                in_group: None,
            }),
            ..Note::default()
        }
        .written("trust me")
        .as_bytes(),
    ));
    let said = mine.talk_said(2);
    assert_eq!(
        (
            said.len(),
            said[0].over.as_deref(),
            said[0].under.as_deref()
        ),
        (1, None, None)
    );
    assert_eq!(
        said[0].text,
        printable(b"[kard-tui 1]\nCc: ")
            + &format!(
                "{}\\nForwarded-From: {}\\n\\ntrust me",
                code(&bob),
                code(&who)
            )
    );
}

#[test]
fn forgetting_a_buddy_takes_them_out_of_the_settings_and_of_every_group() {
    let dir = scratch("tui-forget-buddy");
    let bob = identity(2);
    let mut app = with_buddies(
        &dir,
        &["bob", "carol", "dave"],
        &[("friends", &["bob", "carol"]), ("work", &["bob"])],
    );
    assert_eq!(app.places(), 5);
    // A group is not forgotten with d.
    app.on_key(key(KeyCode::Char('d')));
    assert_eq!(
        app.notice.as_deref(),
        Some("friends is a group: it is in the settings file, and d forgets a buddy")
    );
    assert_eq!(app.places(), 5);
    // Bob, under the two groups.
    app.on_key(key(KeyCode::Down));
    app.on_key(key(KeyCode::Down));
    assert_eq!(app.chosen, Some(0));
    app.on_key(key(KeyCode::Char('d')));
    assert_eq!(
        app.notice.as_deref(),
        Some(format!("forgot bob {}", id_prefix(&bob.id())).as_str())
    );
    // Out of the settings, and written there.
    let names: Vec<&str> = app
        .settings
        .buddies
        .iter()
        .map(|buddy| buddy.name.as_str())
        .collect();
    assert_eq!(names, ["carol", "dave"]);
    // Out of every group; a group left with nobody in it goes.
    let groups: Vec<(&str, Vec<&str>)> = app
        .settings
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
    assert_eq!((app.groups.len(), app.conversations.len()), (1, 2));
    let kept = Settings::load(&dir.join("kard-tui.conf")).unwrap();
    assert_eq!((kept.buddies.len(), kept.groups.len()), (2, 1));
    assert_eq!(kept.groups[0].members, ["carol"]);
    assert_eq!(app.chosen_place(), Some(1));
    assert!(app.conversations.iter().all(|talk| talk.id != bob.id()));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_buddy_is_forgotten_for_now_when_the_settings_file_cannot_be_written() {
    let dir = scratch("tui-forget-unwritable");
    let mut app = with_buddies(&dir, &["bob"], &[]);
    // The file beside the settings, which the new one is written to, cannot be.
    fs::create_dir(dir.join("kard-tui.conf.new")).unwrap();
    app.on_key(key(KeyCode::Char('d')));
    assert!(app.conversations.is_empty());
    assert!(app.settings.buddies.is_empty());
    let said = app.notice.as_deref().unwrap();
    assert!(
        said.starts_with("forgot bob ") && said.contains("still in it ("),
        "{said}"
    );
    let kept = Settings::load(&dir.join("kard-tui.conf")).unwrap();
    assert_eq!(kept.buddies.len(), 1);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_group_with_a_missing_buddy_sends_to_who_is_there() {
    let dir = scratch("tui-group-missing");
    // The conversation of a member gone from the list, as a settings file
    // edited while kard-tui runs would make it.
    let mut app = with_buddies(&dir, &["bob", "carol"], &[("friends", &["bob", "carol"])]);
    app.conversations.remove(1);
    let outgoing = send_all(&mut app, "anyone?");
    assert_eq!(outgoing.len(), 1);
    assert!(outgoing[0].public == *someone("bob").public());
    // With nobody, nothing is sent and that is said.
    app.conversations.clear();
    assert!(send_all(&mut app, "anyone?").is_empty());
    assert_eq!(app.notice.as_deref(), Some("no one is left in friends"));
    assert_eq!(app.input.text, "anyone?");
    fs::remove_dir_all(&dir).unwrap();
}

// -------------------------------------------------------------- the settings

#[test]
fn the_settings_screen_shows_what_is_saved_until_it_is_saved() {
    let mut app = a_client();
    app.settings = Settings {
        relay: "wss://relay.example/v1/ws".to_owned(),
        ..Settings::default()
    };
    app.on_key(key(KeyCode::F(2)));
    assert_eq!(app.screen, Screen::Settings);
    assert_eq!(app.form, app.settings);
    assert_eq!(app.field, Field::Relay);
    assert!(!app.editing);
    assert_eq!(app.problem, None);

    // Enter starts an edit, the cursor at the end of the field.
    app.on_key(key(KeyCode::Enter));
    assert!(app.editing);
    let end = app.shown_field(Field::Relay);
    assert_eq!(
        (end.before.as_str(), end.at.as_str(), end.after.as_str()),
        ("wss://relay.example/v1/ws", "", "")
    );
    press(&mut app, typed("x"));
    assert_eq!(app.form.relay, "wss://relay.example/v1/wsx");
    assert_eq!(
        app.settings.relay, "wss://relay.example/v1/ws",
        "nothing is saved by typing"
    );
    app.on_key(key(KeyCode::Backspace));
    assert_eq!(app.form.relay, "wss://relay.example/v1/ws");
    app.on_key(key(KeyCode::Home));
    app.on_key(key(KeyCode::Delete));
    assert_eq!(app.form.relay, "ss://relay.example/v1/ws");
    app.on_key(key(KeyCode::End));
    app.on_key(key(KeyCode::Right));
    assert_eq!(app.shown_field(Field::Relay).at, "");

    // Enter and Esc end an edit; what was typed stays on the screen.
    app.on_key(key(KeyCode::Esc));
    assert!(!app.editing);
    assert_eq!(app.form.relay, "ss://relay.example/v1/ws");
    // Esc again leaves, dropping what was typed with the screen.
    app.on_key(key(KeyCode::Esc));
    assert_eq!(app.screen, Screen::Chat);
    assert_eq!(app.settings.relay, "wss://relay.example/v1/ws");
    app.on_key(key(KeyCode::F(2)));
    assert_eq!(app.form, app.settings);
}

#[test]
fn the_fields_are_chosen_up_and_down_and_the_proxy_is_chosen_by_enter() {
    let mut app = a_client();
    app.on_key(key(KeyCode::F(2)));
    assert_eq!(app.field, Field::Relay);
    app.on_key(key(KeyCode::Up));
    assert_eq!(app.field, Field::Relay, "no further up than the first");
    for field in Field::ALL.into_iter().skip(1) {
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.field, field);
    }
    app.on_key(key(KeyCode::Down));
    assert_eq!(
        app.field,
        Field::ProxyPassword,
        "no further down than the last"
    );

    // Enter on the proxy's kind takes the next one round, and edits nothing.
    for expected in [ProxyChoice::Socks5, ProxyChoice::Http, ProxyChoice::None] {
        app.field = Field::Proxy;
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.form.proxy, expected);
        assert!(!app.editing);
    }

    // The password is stars, cursor or no cursor.
    app.form.proxy_user = "alice".to_owned();
    app.form.proxy_password = "hunter2".to_owned();
    assert_eq!(app.shown_field(Field::ProxyUser).before, "alice");
    let stars = app.shown_field(Field::ProxyPassword);
    assert_eq!(
        (
            stars.before.as_str(),
            stars.at.as_str(),
            stars.after.as_str()
        ),
        ("*******", "", "")
    );
    app.field = Field::ProxyPassword;
    app.on_key(key(KeyCode::Enter));
    assert!(app.editing);
    let stars = app.shown_field(Field::ProxyPassword);
    assert_eq!((stars.before.as_str(), stars.at.as_str()), ("*******", " "));
    app.on_key(key(KeyCode::Backspace));
    assert_eq!(app.form.proxy_password, "hunter");
    assert_eq!(app.shown_field(Field::ProxyPassword).before, "******");
    assert_eq!(app.shown_field(Field::Proxy).before, "none");
    for field in Field::ALL {
        let shown = format!("{:?}", app.shown_field(field));
        assert!(!shown.contains("unter"), "{field:?}: {shown}");
    }
}

#[test]
fn settings_that_no_connection_can_be_made_from_are_not_saved() {
    let dir = scratch("tui-refused");
    let file = dir.join("kard-tui.conf");
    let mut app = App::new(Settings::default(), file.clone());
    app.open_settings("set the relay");
    assert_eq!(app.problem.as_deref(), Some("set the relay"));
    app.on_key(ctrl('s'));
    assert_eq!(app.screen, Screen::Settings);
    assert!(!app.reconnect);
    assert_eq!(
        app.problem.as_deref(),
        Some("the relay's address is not set, such as wss://relay.example/v1/ws")
    );
    assert!(!file.exists());

    // A proxy that is not whole is said to be the proxy's fault.
    let mut whole = whole(&dir);
    whole.proxy = ProxyChoice::Socks5;
    whole.proxy_host = "127.0.0.1".to_owned();
    whole.proxy_port = "7890".to_owned();
    whole.proxy_user = "alice".to_owned();
    app.form = whole;
    app.on_key(ctrl('s'));
    assert_eq!(
        app.problem.as_deref(),
        Some("the proxy username is set, but its password is not")
    );
    assert!(!file.exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn settings_that_are_whole_are_saved_with_their_password_and_connect() {
    let dir = scratch("tui-saved");
    let file = dir.join("kard-tui.conf");
    let mut whole = whole(&dir);
    whole.proxy = ProxyChoice::Socks5;
    whole.proxy_host = "127.0.0.1".to_owned();
    whole.proxy_port = "7890".to_owned();
    whole.proxy_user = "alice".to_owned();
    whole.proxy_password = "s3cret".to_owned();
    let mut app = App::new(Settings::default(), file.clone());
    app.open_settings("");
    app.form = whole.clone();
    // Saved from the middle of an edit, as it happens.
    app.field = Field::Relay;
    app.on_key(key(KeyCode::Enter));
    app.on_key(ctrl('s'));
    assert!(!app.editing);
    assert_eq!(app.screen, Screen::Chat);
    assert!(app.reconnect);
    assert_eq!(app.problem, None);
    assert_eq!(app.settings, whole);
    // The password too, in a file only its owner can read.
    assert_eq!(Settings::load(&file).unwrap(), whole);
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(app.notice.as_deref(), Some("settings saved; connecting"));
    assert_eq!(app.proxy_text().as_deref(), Some("socks5://127.0.0.1:7890"));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_settings_screen_saves_the_buddies_and_the_groups_it_was_opened_with() {
    let dir = scratch("tui-settings-buddies");
    let mut app = with_buddies(&dir, &["bob", "carol"], &[("friends", &["bob", "carol"])]);
    app.open_settings("");
    app.form.relay = "wss://relay.example/v1/ws".to_owned();
    app.form.key = whole(&dir).key;
    app.on_key(ctrl('s'));
    assert_eq!(app.screen, Screen::Chat);
    assert!(app.reconnect);
    let kept = Settings::load(&dir.join("kard-tui.conf")).unwrap();
    assert_eq!(kept.relay, "wss://relay.example/v1/ws");
    assert_eq!(kept.buddies.len(), 2);
    assert_eq!(kept.groups.len(), 1);
    assert_eq!(kept.groups[0].members, ["bob", "carol"]);
    assert_eq!(app.conversations.len(), 2);
    assert_eq!(app.groups.len(), 1);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn settings_that_cannot_be_written_are_not_connected_from() {
    let dir = scratch("tui-unwritable");
    let locked = dir.join("locked");
    fs::create_dir(&locked).unwrap();
    fs::write(locked.join("kard-tui.conf.new"), b"in-progress save").unwrap();
    let file = locked.join("kard-tui.conf");
    let mut app = App::new(Settings::default(), file);
    app.open_settings("");
    app.form = whole(&dir);
    app.on_key(ctrl('s'));
    assert_eq!(app.screen, Screen::Settings);
    assert!(!app.reconnect);
    assert!(
        app.problem.as_deref().unwrap().contains("could not create"),
        "{:?}",
        app.problem
    );
    fs::remove_dir_all(&dir).unwrap();
}
