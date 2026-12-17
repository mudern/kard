#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

//! What comes out on the screen, drawn on a buffer instead of a terminal and
//! read back as text, with how each piece is shown.

use std::path::PathBuf;
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use kard_client::display::id_prefix;
use kard_client::{Again, Event, Outcome};
use kard_core::{SecretIdentity, identity_id};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;

use super::*;
use crate::app::Outgoing;
use crate::config::{Group, ProxyChoice, Settings};
use crate::note::{Forwarded, Group as GroupSaid, Note, Other};
use crate::test_support::identity;

fn drawn(app: &App, width: u16, height: u16) -> Buffer {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    let mut view = View::new();
    terminal.draw(|frame| draw(frame, &mut view, app)).unwrap();
    terminal.backend().buffer().clone()
}

/// The screen as text, one line per row, without the padding at the ends.
fn screen(app: &App, width: u16, height: u16) -> String {
    let buffer = drawn(app, width, height);
    let mut text = String::new();
    for row in 0..height {
        for column in 0..width {
            text.push_str(buffer[(column, row)].symbol());
        }
        text.push('\n');
    }
    text.lines()
        .map(|line| line.trim_end().to_owned() + "\n")
        .collect()
}

/// The title row.
fn top(app: &App, width: u16, height: u16) -> String {
    screen(app, width, height)
        .lines()
        .next()
        .unwrap()
        .to_owned()
}

/// What is in one cell, and how it is shown: its colour, the colour behind
/// it, and its modifiers.
fn cell(app: &App, width: u16, height: u16, x: u16, y: u16) -> (String, Color, Color, Modifier) {
    let buffer = drawn(app, width, height);
    let cell = &buffer[(x, y)];
    (cell.symbol().to_owned(), cell.fg, cell.bg, cell.modifier)
}

/// The rows of the list, as they start after its left border.
fn list(shown: &str) -> Vec<&str> {
    shown
        .lines()
        .filter_map(|line| line.strip_prefix("││"))
        .map(|line| line.split("│").next().unwrap_or(""))
        .collect()
}

/// The rows of the list without the blank up to their right border.
fn named(shown: &str) -> Vec<String> {
    list(shown)
        .iter()
        .map(|row| row.trim_end().to_owned())
        .collect()
}

fn a_client() -> App {
    App::new(Settings::default(), PathBuf::from("/nowhere/kard-tui.conf"))
}

/// A client that is connected, as `key`'s identity, to a relay through a proxy.
fn connected(key: &str, proxy: Option<(&str, &str, &str)>) -> App {
    let mut settings = Settings {
        relay: "wss://relay.example/v1/ws".to_owned(),
        key: key.to_owned(),
        ..Settings::default()
    };
    if let Some((kind, host, port)) = proxy {
        settings.proxy = match kind {
            "socks5" => ProxyChoice::Socks5,
            _ => ProxyChoice::Http,
        };
        settings.proxy_host = host.to_owned();
        settings.proxy_port = port.to_owned();
    }
    let mut app = App::new(settings, PathBuf::from("/nowhere/kard-tui.conf"));
    app.on_session_started(identity(1).id());
    app.on_event(Event::Connected);
    app
}

/// One conversation with `count` messages of `text`, numbered.
fn filled(text: &str, count: usize) -> App {
    let bob = identity(2);
    let mut app = a_client();
    for at in 0..count {
        app.on_event(received(&bob, format!("{text} {at}")));
    }
    app
}

/// A message from `from`, as the session reports one.
fn received(from: &SecretIdentity, text: impl AsRef<[u8]>) -> Event {
    Event::Received {
        from: from.id(),
        sender: Box::new(from.public().clone()),
        content: text.as_ref().to_vec(),
    }
}

/// The no-break space that keeps a mark with its words.
const NB: &str = "\u{a0}";

/// The first eight characters of an identity's code, as the list has them.
fn short(who: &SecretIdentity) -> String {
    id_prefix(&who.id()).split_at(8).0.to_owned()
}

/// A message as a kard-tui sends it for the group `name`, with `members` in
/// it as that client has them.
fn for_group(name: &str, members: &[&SecretIdentity], text: &str) -> String {
    Note {
        group: Some(GroupSaid {
            name: name.to_owned(),
            members: members.iter().map(|who| id_prefix(&who.id())).collect(),
        }),
        ..Note::default()
    }
    .written(text)
}

/// A message as a kard-tui sends it to others as well as the one it is for.
fn with_cc(others: &[&SecretIdentity], text: &str) -> String {
    Note {
        cc: others
            .iter()
            .map(|who| Other::Code(id_prefix(&who.id())))
            .collect(),
        ..Note::default()
    }
    .written(text)
}

/// A message as a kard-tui passes on the words of `from`.
fn passed_on(
    from: &SecretIdentity,
    name: Option<&str>,
    in_group: Option<&str>,
    text: &str,
) -> String {
    Note {
        forwarded: Some(Forwarded {
            code: id_prefix(&from.id()),
            name: name.map(str::to_owned),
            in_group: in_group.map(str::to_owned),
        }),
        ..Note::default()
    }
    .written(text)
}

fn send(app: &mut App, text: &str) -> Outgoing {
    send_all(app, text).remove(0)
}

/// The keys that type `text` and send it: what they hand over, which is one
/// message for a buddy and one for each member of a group.
fn send_all(app: &mut App, text: &str) -> Vec<Outgoing> {
    if app.focus == Focus::Conversations {
        app.on_key(key(KeyCode::Tab));
    }
    for unit in text.chars() {
        app.on_key(key(KeyCode::Char(unit)));
    }
    app.on_key(key(KeyCode::Enter))
}

/// A client with buddies by name, and a group for each of `groups`, as its
/// settings file has them.
fn with_buddies(names: &[&str], groups: &[(&str, &[&str])]) -> App {
    let mut settings = Settings::default();
    for (at, name) in names.iter().enumerate() {
        settings
            .add_buddy(name, identity(2 + at as u64).public().clone())
            .unwrap();
    }
    for (name, members) in groups {
        settings.groups.push(Group {
            name: (*name).to_owned(),
            members: members.iter().map(|member| (*member).to_owned()).collect(),
        });
    }
    App::new(settings, PathBuf::from("/nowhere/kard-tui.conf"))
}

/// The keys that answer for a message: each of `outgoing` came to `outcome`.
fn answered(app: &mut App, outgoing: &[Outgoing], outcome: Outcome) {
    for outgoing in outgoing {
        app.on_event(Event::Sent {
            tag: outgoing.tag,
            to: identity_id(&outgoing.public),
            outcome: outcome.clone(),
        });
    }
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

/// On which row of the screen `text` is, if it is.
fn row_of(shown: &str, text: &str) -> Option<usize> {
    shown.lines().position(|line| line.contains(text))
}

// ------------------------------------------------------------------ the title

#[test]
fn the_title_keeps_identity_on_the_left_and_connection_on_the_right() {
    let mut app = a_client();
    let dot_color = |app: &App| {
        let text = top(app, 120, 24);
        let x = text.chars().position(|ch| ch == '●').unwrap();
        cell(app, 120, 24, x as u16, 0).1
    };
    assert!(top(&app, 120, 24).ends_with("● Not configured ┐"));
    assert_eq!(dot_color(&app), Color::Reset);

    app.settings.relay = "wss://relay.example/v1/ws".to_owned();
    app.settings.key = "alice.key".to_owned();
    app.settings.proxy = ProxyChoice::Socks5;
    app.settings.proxy_host = "127.0.0.1".to_owned();
    app.settings.proxy_port = "7890".to_owned();
    app.on_session_started(identity(1).id());
    let connecting = top(&app, 120, 24);
    assert!(connecting.starts_with("┌ kard / alice "));
    assert!(connecting.contains("alice · relay "));
    assert!(connecting.ends_with("SOCKS5 · ● Connecting ┐"));
    assert_eq!(dot_color(&app), Color::Yellow);

    app.on_event(Event::Connected);
    assert!(top(&app, 120, 24).ends_with("SOCKS5 · ● Online ┐"));
    assert_eq!(dot_color(&app), Color::Green);

    app.on_event(Event::NotConnected {
        reason: "timed out".to_owned(),
        again: Again::After(Duration::from_secs(4)),
    });
    let offline = top(&app, 120, 24);
    assert!(offline.contains("● Offline · retrying in 4 s · could not connect: timed out"));
    assert_eq!(dot_color(&app), Color::Red);

    app.on_event(Event::Disconnected {
        reason: "connection closed by the relay (4005)".to_owned(),
        again: Again::Never("another connection authenticated as this identity"),
    });
    let offline = top(&app, 120, 24);
    assert!(offline.contains(
        "● Offline · not retrying · disconnected (connection closed by the relay (4005))"
    ));
}

#[test]
fn the_title_prioritizes_connection_and_preserves_details_in_help() {
    let mut app = connected("alice.key", Some(("socks5", "127.0.0.1", "7890")));
    app.settings.proxy_user = "proxy-account".to_owned();
    app.settings.proxy_password = "proxy-secret".to_owned();
    let shown = top(&app, 64, 24);
    assert!(shown.starts_with("┌ kard / alice "));
    assert!(shown.ends_with("SOCKS5 · ● Online ┐"));
    assert!(!shown.contains("relay.example"));
    assert!(!shown.contains("127.0.0.1"));

    app.settings.name = "Alice King of the North".to_owned();
    app.on_session_started(identity(1).id());
    app.on_event(Event::NotConnected {
        reason: "timed out while connecting to the test relay".to_owned(),
        again: Again::After(Duration::from_secs(4)),
    });
    let narrow = top(&app, 64, 24);
    assert!(narrow.starts_with("┌ kard / Alice"));
    assert!(narrow.contains("● Offline · retrying in 4 s"));
    assert!(narrow.ends_with("… ┐"), "{narrow}");
    app.help = true;
    let help = screen(&app, 120, 30);
    assert!(help.contains("Relay  wss://relay.example/v1/ws"));
    assert!(help.contains("Proxy  socks5://127.0.0.1:7890"));
    assert!(!help.contains("proxy-account"));
    assert!(!help.contains("proxy-secret"));
    assert!(help.contains("timed out while connecting to the test relay"));

    let mut app = connected("", None);
    app.on_session_started(identity(1).id());
    let want = format!("┌ kard / {}", id_prefix(&identity(1).id()));
    assert!(top(&app, 64, 24).starts_with(&want));
}

#[test]
fn groups_are_first_and_apart_from_the_buddies() {
    let bob = identity(2);
    let carol = identity(3);
    let mut app = with_buddies(
        &["bob", "carol"],
        &[("friends", &["bob", "carol"]), ("work", &["bob"])],
    );
    let shown = screen(&app, 120, 24);
    // Two groups, a line, then the buddies: the first of the list is chosen.
    let rows = named(&shown);
    assert_eq!(rows[0], "> # friends", "{shown}");
    assert_eq!(rows[1], "  # work", "{shown}");
    assert_eq!(rows[2], "─".repeat(33), "{shown}");
    assert_eq!(rows[3], format!("  bob · {}", short(&bob)), "{shown}");
    assert_eq!(rows[4], format!("  carol · {}", short(&carol)), "{shown}");
    // The chosen row is one inverted line, from its marker to the edge: the
    // list is thirty-three columns wide here, from the second to the
    // thirty-fourth.
    for x in [2, 3, 4, 10, 20, 30, 34] {
        let cell = cell(&app, 120, 24, x, 2);
        assert_eq!((cell.1, cell.3), (Color::Reset, Modifier::REVERSED), "{x}");
    }
    // A group's name is in its colour.
    let group = cell(&app, 120, 24, 6, 3);
    assert_eq!((group.1, group.3), (Color::Magenta, Modifier::BOLD));
    // A buddy's code is dim after their name; the name is not.
    assert_eq!(cell(&app, 120, 24, 10, 5).3, Modifier::DIM);
    assert_eq!(cell(&app, 120, 24, 4, 5).3, Modifier::empty());

    // Unread is a count at the right edge, one space from the border, in yellow.
    app.conversations[0].unread = 3;
    app.groups[1].unread = 12;
    let shown = screen(&app, 120, 24);
    let rows = named(&shown);
    // Each badge at the edge of the thirty-three columns, a space before it.
    let row = format!("  bob · {}", short(&bob));
    assert_eq!(
        rows[3],
        format!("{row}{}(3)", " ".repeat(33 - 3 - row.width()))
    );
    assert_eq!(rows[1], format!("  # work{}(12)", " ".repeat(33 - 4 - 8)));
    assert_eq!(rows[4], format!("  carol · {}", short(&carol)));
    assert_eq!(cell(&app, 120, 24, 32, 5).1, Color::Yellow);

    // The group's title has its members.
    assert!(shown.contains(" # friends · bob, carol "), "{shown}");
    // No line where there is only one kind.
    let only = with_buddies(&[], &[("friends", &[])]);
    assert!(!list(&screen(&only, 120, 24))[1].starts_with("───"));
    let only = with_buddies(&["bob"], &[]);
    assert!(!list(&screen(&only, 120, 24))[1].starts_with("───"));
}

#[test]
fn whoever_is_no_buddy_is_a_question_mark_and_their_code() {
    let dave = identity(4);
    let mut app = with_buddies(&["bob"], &[("friends", &["bob"])]);
    app.on_event(received(&dave, "hi"));
    let shown = screen(&app, 120, 24);
    // Under the line, with what is unread at the right edge.
    let row = list(&shown)[3];
    assert!(
        row.starts_with(&format!("  ? {}", id_prefix(&dave.id()))) && row.ends_with(" (1)"),
        "{shown}"
    );
    assert_eq!(cell(&app, 120, 24, 4, 5).1, Color::Yellow);
    // Chosen, the title says so too, and what that means stands over the message.
    app.on_key(key(KeyCode::Down));
    app.on_key(key(KeyCode::Down));
    let shown = screen(&app, 120, 24);
    assert!(
        shown.contains(&format!(" ? not a buddy · {} ", id_prefix(&dave.id()))),
        "{shown}"
    );
    assert!(
        shown.contains("Not a buddy: whoever signed what is here"),
        "{shown}"
    );
    // In a list too narrow for the whole code: eight characters of it.
    app.groups.clear();
    let shown = screen(&app, 64, 14);
    assert!(
        list(&shown)[1].starts_with(&format!("> ? {}", short(&dave))),
        "{shown}"
    );
}

#[test]
fn a_buddy_s_title_is_their_name_and_their_whole_code() {
    let bob = identity(2);
    let mut app = with_buddies(&["bob"], &[]);
    app.on_key(key(KeyCode::Down));
    let shown = screen(&app, 120, 24);
    assert!(
        shown.contains(&format!(" bob · {} ", id_prefix(&bob.id()))),
        "{shown}"
    );
    assert!(!shown.contains("Not a buddy"), "{shown}");
}

#[test]
fn a_buddy_s_nickname_gives_way_to_their_code() {
    let first = identity(2);
    let bob = identity(3);
    let app = with_buddies(
        &[long(), "bob"],
        &[("a group with a very long name indeed", &[long()])],
    );
    // Thirty-one columns for a name at 120: the group's is cut with an ellipsis,
    // and a buddy's nickname is cut so that the code after it stays.
    let shown = screen(&app, 120, 24);
    let rows = named(&shown);
    assert_eq!(rows[0], "> # a group with a very long nam…", "{rows:?}");
    assert_eq!(
        rows[2],
        format!("  Maximilian Alexande… · {}", short(&first)),
        "{rows:?}"
    );
    assert_eq!(rows[3], format!("  bob · {}", short(&bob)));
    // In the least terminal there is, seventeen: the nickname keeps three.
    let shown = screen(&app, 64, 14);
    let rows = named(&shown);
    assert_eq!(rows[0], "> # a group with…", "{rows:?}");
    assert_eq!(rows[2], format!("  Max… · {}", short(&first)), "{rows:?}");
}

#[test]
fn a_name_is_cut_to_what_fits_and_an_ellipsis_stands_for_the_rest() {
    assert_eq!(fitted("bob", 10), "bob");
    assert_eq!(fitted("bob", 3), "bob", "exactly: no ellipsis");
    assert_eq!(fitted("bob", 2), "b…");
    assert_eq!(fitted("bob", 1), "…");
    assert_eq!(fitted("bob", 0), "");
    assert_eq!(fitted("", 3), "");
    // A character twice as wide as a column is never cut in half.
    assert_eq!(fitted("今天天气", 8), "今天天气");
    assert_eq!(fitted("今天天气", 7), "今天天…");
    assert_eq!(fitted("今天天气", 5), "今天…");
    assert_eq!(fitted("今天天气", 4), "今…");
    assert_eq!(fitted("今天天气", 3), "今…");
    // Not room for one and an ellipsis: the ellipsis alone.
    assert_eq!(fitted("今天天气", 2), "…");
    assert_eq!(fitted("今天天气", 1), "…");
    assert_eq!(name_room(20, "(3)"), 14);
    assert_eq!(name_room(20, ""), 18);
    assert_eq!(name_room(3, "(12)"), 0);
    // A row is as wide as its room, never wider, and the badge is at its end.
    let line = row(
        vec![Span::raw(long())],
        Style::new(),
        "(12)",
        true,
        false,
        20,
    );
    assert_eq!(width_of(&line.spans), 20);
    assert_eq!(line.spans.last().unwrap().content.as_ref(), "(12)");
    assert_eq!(line.spans[1].content.as_ref(), "Maximilian A…");
    let line = row(vec![Span::raw("bob")], Style::new(), "", false, false, 20);
    assert_eq!(width_of(&line.spans), 20);
    assert_eq!(line.spans[0].content.as_ref(), "  ");
    assert_eq!(line.spans[1].content.as_ref(), "bob");
    assert_eq!(line.spans[2].content.as_ref(), " ".repeat(15));
    // What is marked has a star where the choice has its arrow, and both
    // where a row is chosen and marked: the name gives up a column for it.
    for (selected, marked, marker) in [
        (true, true, ">* "),
        (false, true, "* "),
        (true, false, "> "),
    ] {
        let line = row(
            vec![Span::raw("bob")],
            Style::new(),
            "",
            selected,
            marked,
            20,
        );
        assert_eq!(line.spans[0].content.as_ref(), marker);
        assert_eq!(width_of(&line.spans), 20);
    }
    let line = row(vec![Span::raw(long())], Style::new(), "", false, true, 20);
    assert_eq!(line.spans[1].content.as_ref(), "Maximilian Alexan…");
}

fn long() -> &'static str {
    "Maximilian Alexander the Third"
}

#[test]
fn a_long_list_keeps_the_chosen_one_in_view_and_the_line_between() {
    let mut app = with_buddies(&["bob", "carol"], &[("friends", &["bob", "carol"])]);
    for at in 0..40 {
        app.on_event(received(&identity(10 + at), format!("hi {at}")));
    }
    // The group, two buddies and forty strangers: going all the way down
    // chooses the last of them, which is in view.
    for _ in 0..50 {
        app.on_key(key(KeyCode::Down));
    }
    assert_eq!(app.chosen, Some(app.conversations.len() - 1));
    let shown = screen(&app, 120, 30);
    let rows = list(&shown);
    assert_eq!(rows.len(), 23);
    assert!(rows[22].starts_with("> ?"), "{rows:?}");
    // Going all the way up brings the group back, with its line after the groups.
    for _ in 0..50 {
        app.on_key(key(KeyCode::Up));
    }
    let shown = screen(&app, 120, 30);
    let rows = list(&shown);
    assert!(rows[0].starts_with("> # friends"), "{rows:?}");
    assert!(rows[1].starts_with("───"), "{rows:?}");
}

#[test]
fn what_is_said_is_shown_by_who_said_it_with_room_between_one_speaker_and_the_next() {
    let mut app = filled("hello", 2);
    send(&mut app, "are you there");
    let shown = screen(&app, 100, 24);
    let rows: Vec<_> = shown.lines().collect();
    assert!(shown.contains("Not a buddy: whoever signed what is here"));
    let first = row_of(&shown, "││hello 0").unwrap();
    let second = row_of(&shown, "││hello 1").unwrap();
    let own = row_of(&shown, "││are you there").unwrap();
    assert_eq!(second, first + 2);
    assert_eq!(own, second + 3);
    assert!(rows[first - 1].contains(&format!("?{} | ", id_prefix(&identity(2).id()))));
    assert!(rows[own - 1].contains("││me | "));
    assert!(rows[own - 1].contains(&format!("| …{NB}sending")));
}

#[test]
fn what_became_of_a_message_is_said_shortly_with_a_mark_of_what_kind_it_is() {
    // The row a message is on, with the frame after it taken off.
    let said = |app: &App| {
        let shown = screen(app, 120, 24);
        let row = row_of(&shown, "││one ").unwrap() - 1;
        let row = shown.lines().nth(row).unwrap();
        row.split("│")
            .find(|part| part.starts_with("me | "))
            .unwrap()
            .trim_end()
            .to_owned()
    };
    // The first answer is what stands: each is said for a message of its own.
    #[derive(Clone)]
    enum Answer {
        Relay(Outcome),
        NotSent(kard_client::NotSent),
    }
    for (answer, mark, words) in [
        (Answer::Relay(Outcome::Forwarded), "✓", ""),
        (
            Answer::Relay(Outcome::Congested),
            "✗",
            "not forwarded: a relay limit was reached",
        ),
        (
            Answer::Relay(Outcome::Unknown),
            "?",
            "unknown: the relay did not answer; it may have been delivered",
        ),
        (
            Answer::NotSent(kard_client::NotSent::NotConnected),
            "✗",
            "not sent: not connected",
        ),
    ] {
        let mut app = filled("hello", 1);
        let outgoing = send(&mut app, "one");
        let sent = said(&app);
        let (_, rest) = sent.split_once(" | ").unwrap();
        let (time, body) = rest.split_once(" | ").unwrap();
        assert!(chrono::NaiveTime::parse_from_str(time, "%H:%M").is_ok());
        assert_eq!(body, format!("…{NB}sending"));
        app.on_event(match answer {
            Answer::Relay(outcome) => Event::Sent {
                tag: outgoing.tag,
                to: identity(2).id(),
                outcome,
            },
            Answer::NotSent(why) => Event::NotSent {
                tag: outgoing.tag,
                to: identity(2).id(),
                why,
            },
        });
        assert_eq!(said(&app), format!("me | {time} | {mark}"));
        let shown = screen(&app, 120, 24);
        let header = row_of(&shown, &format!("me | {time} | {mark}")).unwrap();
        let line = shown.lines().nth(header).unwrap();
        let at = line.chars().position(|ch| mark.starts_with(ch)).unwrap();
        let color = match mark {
            "✓" => Color::Green,
            "✗" => Color::Red,
            _ => Color::Yellow,
        };
        assert_eq!(cell(&app, 120, 24, at as u16, header as u16).1, color);
        if !words.is_empty() {
            assert!(shown.contains(words), "{shown}");
        }
    }
    // The keys say what the marks are.
    let mut app = filled("hello", 1);
    app.help = true;
    let shown = screen(&app, 120, 24);
    assert!(
        shown.contains("✓ means the relay says it forwarded the message. 2/2 counts copies."),
        "{shown}"
    );
    assert!(
        shown.contains("… sending     handed over; the relay has not answered yet"),
        "{shown}"
    );
    assert!(
        shown.contains("✗ …           not forwarded or not sent: why is said after it"),
        "{shown}"
    );
}

#[test]
fn what_went_to_a_group_is_shown_there_and_not_in_a_member_s_own_conversation() {
    let mut app = with_buddies(&["bob", "carol"], &[("friends", &["bob", "carol"])]);
    let outgoing = send_all(&mut app, "hi all");
    answered(&mut app, &outgoing, Outcome::Forwarded);
    assert!(app.chosen_group().is_some());
    let shown = screen(&app, 120, 24);
    assert!(
        shown.contains(&format!("| ✓{NB}2/2")) && shown.contains("││hi all"),
        "{shown}"
    );
    // In Bob's own conversation: none of it.
    app.on_key(key(KeyCode::Tab));
    app.on_key(key(KeyCode::Down));
    let shown = screen(&app, 120, 24);
    assert!(shown.contains(" bob · "), "{shown}");
    assert!(!shown.contains("hi all"), "{shown}");
}

#[test]
fn what_went_to_others_as_well_says_who_under_it_and_what_was_passed_on_says_whose_over_it() {
    let bob = identity(2);
    let carol = identity(3);
    let dan = identity(9);
    let mut app = with_buddies(&["bob", "carol"], &[]);
    app.on_session_started(identity(1).id());
    // Bob's, sent to Carol as well: said under it.
    app.on_event(received(&bob, with_cc(&[&carol], "see you").as_bytes()));
    // Bob passing on the words of whoever is no buddy here, with the name he
    // gives; and of Carol, said in a group.
    app.on_event(received(
        &bob,
        passed_on(&dan, Some("dan"), None, "hello").as_bytes(),
    ));
    app.on_event(received(
        &bob,
        passed_on(&carol, None, Some("work"), "sure").as_bytes(),
    ));
    // This client's, to Bob and Carol both: Carol marked in the list.
    app.on_key(key(KeyCode::Down));
    app.on_key(key(KeyCode::Char(' ')));
    app.on_key(key(KeyCode::Up));
    send_all(&mut app, "fyi");
    let shown = screen(&app, 120, 24);
    let rows: Vec<&str> = shown.lines().collect();
    let see = row_of(&shown, "││see you").unwrap();
    assert!(rows[see + 1].contains("││cc carol"));
    let hello = row_of(&shown, "││hello ").unwrap();
    assert!(rows[hello + 1].contains(&format!(
        "forwarded from ?{} (dan) · bob's word",
        id_prefix(&dan.id()),
    )));
    let sure = row_of(&shown, "││sure ").unwrap();
    assert!(rows[sure + 1].contains("forwarded from carol, in # work · bob's word"));
    let fyi = row_of(&shown, "││fyi ").unwrap();
    assert!(rows[fyi - 1].contains(&format!("| …{NB}sending")));
    assert!(rows[fyi + 1].contains("││cc carol"));
    // What is said under it is dim; the words passed on are shown as any words.
    let at = |row: &str, text: &str| -> u16 {
        let at = row
            .char_indices()
            .find_map(|(at, _)| row[at..].starts_with(text).then_some(at))
            .unwrap();
        row[..at].chars().count() as u16
    };
    assert_eq!(
        cell(
            &app,
            120,
            24,
            at(rows[see + 1], "cc carol"),
            (see + 1) as u16
        )
        .3,
        Modifier::DIM
    );
    assert_eq!(
        cell(&app, 120, 24, at(rows[hello], "hello"), hello as u16).1,
        Color::Reset
    );
}
#[test]
fn rows_marked_in_the_list_have_a_star_and_the_hint_says_where_one_message_goes() {
    let bob = identity(2);
    let carol = identity(3);
    let mut app = with_buddies(&["bob", "carol"], &[]);
    // Bob is chosen; Carol is marked.
    app.on_key(key(KeyCode::Down));
    app.on_key(key(KeyCode::Char(' ')));
    let rows = named(&screen(&app, 120, 24));
    assert_eq!(rows[0], format!("  bob · {}", short(&bob)));
    assert_eq!(rows[1], format!(">* carol · {}", short(&carol)));
    let shown = screen(&app, 120, 24);
    assert!(
        shown.contains("to carol as well · Space unmarks"),
        "{shown}"
    );
    // The star on a row that is not chosen is in the colour of what goes from here.
    app.on_key(key(KeyCode::Up));
    let rows = named(&screen(&app, 120, 24));
    assert_eq!(rows[0], format!("> bob · {}", short(&bob)));
    assert_eq!(rows[1], format!("* carol · {}", short(&carol)));
    let star = cell(&app, 120, 24, 2, 3);
    assert_eq!((star.0.as_str(), star.1), ("*", Color::Cyan));
    // While typing, Space is a space: the hint says Enter sends to them too.
    app.on_key(key(KeyCode::Tab));
    app.on_key(key(KeyCode::Char(' ')));
    assert_eq!(app.input.text, " ");
    assert_eq!(app.marked.len(), 1);
    let shown = screen(&app, 120, 24);
    assert!(
        shown.contains("to carol as well · Enter sends to them too") && !shown.contains("Space"),
        "{shown}"
    );
    app.on_key(key(KeyCode::Backspace));
    app.on_key(key(KeyCode::Tab));
    // Unmarked, the hint is what it was.
    app.on_key(key(KeyCode::Down));
    app.on_key(key(KeyCode::Char(' ')));
    let shown = screen(&app, 120, 24);
    assert!(!shown.contains("Space unmarks"), "{shown}");
    // What is last worth a line comes before the way of the list.
    app.on_key(key(KeyCode::Char(' ')));
    app.say("forgotten");
    let shown = screen(&app, 120, 24);
    assert!(
        shown.contains("forgotten") && !shown.contains("as well · Space unmarks"),
        "{shown}"
    );
}

#[test]
fn while_a_message_is_picked_to_pass_on_only_it_is_shown_and_the_hint_says_how() {
    let bob = identity(2);
    let mut app = with_buddies(&["bob", "carol"], &[]);
    app.on_event(received(&bob, "one"));
    app.on_event(received(&bob, "two"));
    app.say("added bob.pub");
    app.on_key(key(KeyCode::Char('f')));
    let shown = screen(&app, 120, 24);
    assert!(shown.contains("Pass on · 2 of 2"), "{shown}");
    assert!(
        shown.contains("││two ") && !shown.contains("││one "),
        "{shown}"
    );
    assert!(
        shown.contains("Up, Down look over the messages · Enter pass this one on · Esc cancel")
            && !shown.contains("added bob.pub"),
        "{shown}"
    );
    app.on_key(key(KeyCode::Up));
    let shown = screen(&app, 120, 24);
    assert!(
        shown.contains("Pass on · 1 of 2") && shown.contains("││one ") && !shown.contains("││two "),
        "{shown}"
    );
    app.on_key(key(KeyCode::Enter));
    let shown = screen(&app, 120, 24);
    assert!(
        shown.contains("Up, Down choose whom · Space mark more · Enter pass it on · Esc cancel"),
        "{shown}"
    );
    assert!(
        shown.contains("││one ") && shown.contains("││two "),
        "the conversation is back: {shown}"
    );
}

#[test]
fn a_group_its_members_tell_of_says_so_and_who_they_say_is_in_it() {
    let bob = identity(2);
    let carol = identity(3);
    let me = identity(1);
    let mut app = with_buddies(&["bob", "carol"], &[]);
    app.on_session_started(me.id());
    app.on_event(received(
        &bob,
        for_group("friends", &[&bob, &me, &carol], "hey").as_bytes(),
    ));
    app.on_key(key(KeyCode::Up));
    let shown = screen(&app, 120, 24);
    assert!(shown.contains(" # friends · bob, carol "), "{shown}");
    assert!(
        shown.contains("Told of by its members' messages, and not in the settings file yet"),
        "{shown}"
    );
    assert!(
        shown.contains("A group is a convention between kard-tui's"),
        "{shown}"
    );
    assert!(
        shown.contains("││bob | ") && shown.contains("││hey "),
        "{shown}"
    );

    // Kept, and told of one more: said in the title, and F4 takes them in.
    let mut app = with_buddies(&["bob", "carol"], &[("friends", &["bob"])]);
    app.on_session_started(me.id());
    app.on_event(received(
        &bob,
        for_group("friends", &[&bob, &me, &carol], "hey").as_bytes(),
    ));
    let shown = screen(&app, 120, 24);
    assert!(shown.contains(" # friends · bob · + carol "), "{shown}");
    assert!(
        shown.contains("Its members say carol is in this group: F4 takes them in"),
        "{shown}"
    );
    assert!(!shown.contains("Told of by its members"), "{shown}");
}

#[test]
fn the_help_says_how_to_mark_to_pass_on_and_to_keep_a_group() {
    let mut app = a_client();
    app.help = true;
    let shown = screen(&app, 120, 30);
    for said in [
        "Space             mark another one to send to as well: one message, a copy for each",
        "f                 pass a message on: Enter over one, then choose whom it goes to",
        "F4                keep the chosen group in the settings file, and take in whom members name",
        "Up, Down, j, k    choose a buddy or a group · PageUp, PageDown scroll the messages",
        "Enter             over one: start typing · while typing: send · Ctrl+U clears what is typed",
        "A group is what each client has for it. cc says who else a message went to, and forwarded",
        "from … whose words it holds, as the sender says: nothing on the wire checks any of it.",
        "? by someone: no public identity file was given for them, only whoever signed what they",
        "sent. Compare fingerprints out of band before you say anything that matters.",
        "Messages are kept in memory only, and are gone when kard-tui leaves.",
    ] {
        assert!(shown.contains(said), "{said:?}: {shown}");
    }
    // Every key is told in the same words at the top of every row.
    let keys = |shown: &str| -> Vec<String> {
        shown
            .lines()
            .filter_map(|row| row.strip_prefix("│ "))
            .filter(|row| row.starts_with(|unit: char| unit.is_ascii_uppercase() || unit == '?'))
            .map(|row| row.split_whitespace().next().unwrap_or("").to_owned())
            .collect()
    };
    let mut seen = keys(&shown);
    seen.sort_unstable();
    let mut once = seen.clone();
    once.dedup();
    assert_eq!(seen, once, "{shown}");
}

#[test]
fn a_group_shows_who_said_what_in_a_colour_of_their_own() {
    let bob = identity(2);
    let carol = identity(3);
    let me = identity(1);
    let mut app = with_buddies(&["bob", "carol"], &[("friends", &["bob", "carol"])]);
    app.on_session_started(me.id());
    app.on_event(received(
        &bob,
        for_group("friends", &[&bob, &me, &carol], "hey all").as_bytes(),
    ));
    app.on_event(received(
        &bob,
        for_group("friends", &[&bob, &me, &carol], "how are you").as_bytes(),
    ));
    app.on_event(received(
        &carol,
        for_group("friends", &[&carol, &me, &bob], "fine").as_bytes(),
    ));
    let outgoing = send_all(&mut app, "hi all");
    answered(&mut app, &outgoing, Outcome::Forwarded);
    let shown = screen(&app, 120, 24);
    // What a group is, over the messages, and who is in it in the title.
    assert!(
        shown.contains("A group is a convention between kard-tui's"),
        "{shown}"
    );
    assert!(shown.contains("# friends · bob, carol "), "{shown}");
    // Bob's two together, a blank row, Carol's, a blank row, this client's own.
    let rows: Vec<&str> = shown.lines().collect();
    let hey = row_of(&shown, "││hey all").unwrap();
    let fine = row_of(&shown, "││fine ").unwrap();
    assert!(rows[hey - 1].contains("││bob | "));
    assert!(rows[hey + 2].contains("││how are you"));
    assert!(rows[fine - 1].contains("││carol | "));
    assert!(rows[fine + 2].contains(&format!("| ✓{NB}2/2")));
    assert!(rows[fine + 3].contains("││hi all"));
    // The first member's name is yellow, the second's magenta, both bold.
    // (Looked for in the message pane: the list on the left has the names too.)
    let at = |row: usize, name: &str| {
        let mut parts = rows[row].splitn(3, "││");
        parts.next();
        let list = parts.next().unwrap();
        let pane = parts.next().unwrap();
        4 + list.chars().count()
            + pane
                .chars()
                .position(|shown| shown == name.chars().next().unwrap())
                .unwrap()
    };
    let (first, second) = (at(hey - 1, "bob"), at(fine - 1, "carol"));
    assert_eq!(
        cell(&app, 120, 24, first as u16, (hey - 1) as u16).1,
        Color::Yellow
    );
    assert_eq!(
        cell(&app, 120, 24, second as u16, (fine - 1) as u16).1,
        Color::Magenta
    );
    assert!(
        cell(&app, 120, 24, second as u16, (fine - 1) as u16)
            .3
            .contains(Modifier::BOLD)
    );
}

#[test]
fn what_wraps_goes_on_under_the_start_of_what_it_continues() {
    let message = Said {
        mine: false,
        time: "09:07",
        who: "bob".to_owned(),
        tone: 0,
        text: "one two three four five six seven eight nine",
        after: String::new(),
        over: Some("forwarded from carol".to_owned()),
        under: Some("cc dan".to_owned()),
    };
    let rows: Vec<String> = said_rows(&[message], 20)
        .iter()
        .map(|row| {
            row.spans
                .iter()
                .map(|span| span.content.as_ref())
                .collect::<String>()
                .trim_end()
                .to_owned()
        })
        .collect();
    assert_eq!(
        rows,
        [
            "bob | 09:07",
            "one two three four",
            "five six seven eight",
            "nine",
            "forwarded from carol",
            "cc dan"
        ]
    );
}

#[test]
fn a_group_s_name_has_its_members_and_what_a_member_says_wraps_under_it() {
    let bob = identity(2);
    let me = identity(1);
    let mut app = with_buddies(&["bob"], &[("friends", &["bob"])]);
    app.on_session_started(me.id());
    let text = "today the weather is nice, so shall we go and have lunch together";
    app.on_event(received(
        &bob,
        for_group("friends", &[&bob, &me], text).as_bytes(),
    ));
    let said = app.group_said(0);
    let rows: Vec<String> = said_rows(&said, 31)
        .iter()
        .map(|row| {
            row.spans
                .iter()
                .map(|span| span.content.to_string())
                .collect()
        })
        .collect();
    assert_eq!(
        rows,
        [
            format!("bob | {}", said[0].time),
            "today the weather is nice, so ".to_owned(),
            "shall we go and have lunch ".to_owned(),
            "together".to_owned(),
        ]
    );
}

#[test]
fn the_newest_are_at_the_bottom_and_page_up_shows_what_went_before() {
    let mut app = filled("line", 40);
    let (width, height) = (80, 20);
    let shown = screen(&app, width, height);
    // Twenty rows: a border, the body, the notice, a line, the message, a border.
    // In the body: the pane's border, three rows of warning at this width, whole,
    // then the messages, the newest at the bottom.
    assert_eq!(row_of(&shown, "line 39"), Some(14), "{shown}");
    assert_eq!(row_of(&shown, "line 35"), Some(6), "{shown}");
    assert!(!shown.contains("line 29"), "{shown}");

    // Page up: ten lines of it come back into view.
    app.on_key(key(KeyCode::PageUp));
    let shown = screen(&app, width, height);
    assert_eq!(row_of(&shown, "line 30"), Some(6), "{shown}");
    assert_eq!(row_of(&shown, "line 34"), Some(14), "{shown}");
    assert!(!shown.contains("line 39"), "{shown}");

    // All the way up, and no further than the first line.
    for _ in 0..10 {
        app.on_key(key(KeyCode::PageUp));
    }
    let shown = screen(&app, width, height);
    assert_eq!(row_of(&shown, "line 0 "), Some(6), "{shown}");
    assert!(!shown.contains("line 10 "), "{shown}");
}

#[test]
fn a_long_message_in_chinese_is_wrapped_between_its_characters() {
    let text = "今天天气不错，我们一起去吃饭吧。".repeat(4);
    let bob = identity(2);
    let mut app = a_client();
    app.on_event(received(&bob, &text));
    confirmed(&mut app);
    let shown = screen(&app, 80, 24);
    // The marker and the text share a row. (A character twice as wide as a
    // column leaves the next cell of the buffer blank.)
    assert!(shown.contains("││今 天 天 气"), "{shown}");
    // What was said is all there, in the order it was said in: the text's own
    // characters, read row by row, are the text. (The title's dot is left out.)
    let frame = "│┌┐└┘─├┤┬┴┼·…●";
    let said: String = shown
        .chars()
        .filter(|unit| !unit.is_ascii() && !frame.contains(*unit))
        .collect();
    assert_eq!(said, text, "{shown}");
    // The continuation starts below the text after the time and marker.
    let first = row_of(&shown, "││今").unwrap();
    let rows: Vec<&str> = shown.lines().collect();
    assert!(
        rows[first + 1]
            .chars()
            .any(|unit| "今天天气不错，我们一起去吃饭吧。".contains(unit))
    );
    assert!(
        rows[first + 2]
            .chars()
            .any(|unit| "今天天气不错，我们一起去吃饭吧。".contains(unit))
    );
}

#[test]
fn a_long_word_is_cut_where_the_row_ends_and_goes_on() {
    let text = format!("https://example.com/{}", "z".repeat(100));
    let bob = identity(2);
    let mut app = a_client();
    app.on_event(received(&bob, &text));
    confirmed(&mut app);
    let shown = screen(&app, 80, 24);
    assert!(shown.contains("││https://example.com/zzzz"), "{shown}");
    assert_eq!(shown.matches('z').count(), 100, "{shown}");
    let rows = shown.lines().filter(|line| line.contains('z')).count();
    assert_eq!(rows, 3, "fifty columns: fifty, fifty, eighteen: {shown}");

    // Said by this client: its marker, and what became of it, after the text.
    let mut app = a_client();
    app.on_event(received(&bob, &text));
    confirmed(&mut app);
    let tag = send(&mut app, &text).tag;
    app.on_event(Event::Sent {
        tag,
        to: bob.id(),
        outcome: Outcome::Forwarded,
    });
    let shown = screen(&app, 80, 24);
    assert!(shown.contains("││https://example.com/zzzz"), "{shown}");
    assert!(shown.contains("| ✓"), "{shown}");
    assert_eq!(shown.matches('z').count(), 200, "{shown}");
}

/// Every conversation with a public identity file given for it: no warning
/// over its messages.
fn confirmed(app: &mut App) {
    for talk in &mut app.conversations {
        talk.name = Some("bob".to_owned());
    }
}

#[test]
fn what_is_said_sits_at_the_bottom_of_the_pane_next_to_what_is_typed() {
    let shown = screen(&filled("hello", 2), 80, 20);
    // The pane's rows are the fourth to the fourteenth, and three rows over
    // them say what it means that this is no buddy. What was said ends next to
    // the line under it, with what is left of the pane empty above.
    assert_eq!(row_of(&shown, "hello 0"), Some(12), "{shown}");
    assert_eq!(row_of(&shown, "hello 1"), Some(14), "{shown}");
    let rows: Vec<&str> = shown.lines().collect();
    for row in [5, 8, 12] {
        assert!(
            rows[row].starts_with("││") && rows[row].trim_end().ends_with("││"),
            "{row}: {shown}"
        );
    }
    assert!(rows[16].starts_with("│  "));
    // The list marks the chosen one with "> "; the message line has no prompt.
    assert_eq!(row_of(&shown, "> "), Some(2), "{shown}");
    assert!(shown.lines().nth(18).unwrap().starts_with("│  "), "{shown}");
}

#[test]
fn unread_messages_are_counted_and_the_chosen_conversation_is_marked() {
    let bob = identity(2);
    let carol = identity(3);
    let mut app = a_client();
    for text in ["one", "two"] {
        app.on_event(received(&bob, text));
    }
    for text in ["three", "four", "five"] {
        app.on_event(received(&carol, text));
    }
    // Bob's is chosen; Carol has three unread.
    let shown = screen(&app, 100, 24);
    let rows = list(&shown);
    assert!(
        rows[0].starts_with("> ?") && !rows[0].contains('('),
        "{rows:?}"
    );
    assert!(
        rows[1].starts_with(&format!("  ? {}", id_prefix(&carol.id())))
            && rows[1].ends_with(" (3)"),
        "{rows:?}"
    );
    assert!(shown.contains("one") && shown.contains("two"));
    assert!(!shown.contains("three"), "{shown}");
    // Choosing Carol reads them.
    app.on_key(key(KeyCode::Down));
    let shown = screen(&app, 100, 24);
    let rows = list(&shown);
    assert!(
        rows[1].starts_with("> ?") && !rows[1].contains('('),
        "{rows:?}"
    );
    assert!(shown.contains("three") && shown.contains("five"));
    assert!(!shown.contains("one"), "{shown}");
}

#[test]
fn the_settings_screen_shows_stars_and_never_the_password() {
    let mut app = a_client();
    app.open_settings("the relay's address is not set");
    app.form.proxy_password = "hunter2".to_owned();
    app.form.proxy_user = "alice".to_owned();
    app.form.relay = "wss://relay.example/v1/ws".to_owned();
    let shown = screen(&app, 100, 24);
    assert!(shown.contains("Settings"));
    assert!(shown.contains("wss://relay.example/v1/ws"));
    assert!(shown.contains("alice"));
    assert!(shown.contains("*******"), "{shown}");
    assert!(!shown.contains("hunter2"), "{shown}");
    // Why they were not saved, and what to press.
    assert!(shown.contains("the relay's address is not set"));
    assert!(shown.contains("Ctrl+S save and connect"), "{shown}");
    assert!(shown.contains("Esc back"), "{shown}");
    // Every field is named.
    for field in Field::ALL {
        assert!(shown.contains(field.label()), "{}: {shown}", field.label());
    }

    // While the password is being edited, it is stars still.
    app.field = Field::ProxyPassword;
    app.on_key(key(KeyCode::Enter));
    let shown = screen(&app, 100, 24);
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(shown.contains("*******"));
}

#[test]
fn the_way_the_proxy_is_configured_is_named_in_the_title() {
    let mut app = a_client();
    app.settings.proxy = ProxyChoice::Socks5;
    app.settings.proxy_host = "127.0.0.1".to_owned();
    app.settings.proxy_port = "7890".to_owned();
    assert!(
        top(&app, 120, 24).contains("SOCKS5 · ● Not configured"),
        "{}",
        top(&app, 120, 24)
    );
    // None, or none that is whole, is not spoken of.
    app.settings.proxy = ProxyChoice::None;
    assert!(!top(&app, 120, 24).contains("SOCKS5"));
}

#[test]
fn the_help_lists_the_keys_the_marks_and_whose_this_is() {
    let mut app = a_client();
    app.help = true;
    let shown = screen(&app, 100, 24);
    assert!(
        shown.contains("Ctrl+C            leave kard-tui"),
        "{shown}"
    );
    assert!(shown.contains("F2                settings"));
    assert!(shown.contains("me no key read yet"), "{shown}");
    // With the name and the whole fingerprint once the key has been read.
    app.settings.key = "alice.key".to_owned();
    app.on_session_started(identity(1).id());
    let shown = screen(&app, 100, 24);
    assert!(
        shown.contains(&format!("me alice · {}", identity(1).id().to_hex())),
        "{shown}"
    );
}

#[test]
fn adding_a_buddy_asks_for_a_file() {
    let mut app = a_client();
    app.on_key(key(KeyCode::F(3)));
    let shown = screen(&app, 100, 24);
    assert!(shown.contains("Add a buddy"));
    assert!(shown.contains("file:"));
    assert!(shown.contains("compare fingerprints out of band"));
}

#[test]
fn a_terminal_too_small_says_so_and_nothing_is_drawn_wrong() {
    let mut app = filled("hello", 3);
    for (width, height) in [(20, 6), (63, 14), (64, 13)] {
        let shown = screen(&app, width, height);
        assert!(
            shown.contains("kard-tui needs at"),
            "{width}x{height}: {shown}"
        );
    }
    // The least that is drawn as usual, with every screen there is.
    app.help = true;
    assert!(screen(&app, 64, 14).contains("leave kard-tui"));
    app.help = false;
    app.on_key(key(KeyCode::F(3)));
    assert!(screen(&app, 64, 14).contains("file:"));
    app.on_key(key(KeyCode::Esc));
    app.open_settings("");
    assert!(screen(&app, 64, 14).contains("Settings"));
    // And nothing panics even in a terminal of one cell.
    screen(&app, 1, 1);
}

#[test]
fn nothing_at_all_is_drawn_as_an_empty_screen() {
    for (width, height) in [(64, 14), (80, 24), (200, 60)] {
        let shown = screen(&a_client(), width, height);
        assert!(
            shown.contains("Conversations") && shown.contains("Messages"),
            "{width}x{height}: {shown}"
        );
        assert!(shown.contains("● Not configured"));
        assert!(shown.contains("No conversations · :add"));
    }
}

#[test]
fn what_is_typed_is_shown_with_the_cursor_and_without_it_when_it_is_elsewhere() {
    let mut app = a_client();
    app.on_key(key(KeyCode::Tab));
    for unit in "héllo".chars() {
        app.on_key(key(KeyCode::Char(unit)));
    }
    // The cursor past the end is a blank cell; on a character, it is still text.
    assert!(screen(&app, 80, 24).contains("> héllo"));
    app.on_key(key(KeyCode::Home));
    assert!(screen(&app, 80, 24).contains("héllo"));
    // Somewhere else there is no prompt; the text stays.
    app.on_key(key(KeyCode::Tab));
    let shown = screen(&app, 80, 24);
    assert!(shown.contains("héllo"));
    assert!(!shown.contains("> héllo"));
}

#[test]
fn a_notice_replaces_the_hint_until_the_next_one() {
    let mut app = a_client();
    assert!(screen(&app, 80, 24).contains("No conversations · :add"));
    app.say("forgotten");
    let shown = screen(&app, 80, 24);
    assert!(shown.contains("forgotten"));
    assert!(!shown.contains("No conversations · :add"));
    // On the settings screen too, where a file was refused.
    app.open_settings("");
    assert!(screen(&app, 100, 24).contains("forgotten"));
}

#[test]
fn a_reason_is_shown_whole_however_long_it_is() {
    let mut app = a_client();
    // A file others could read: the longest reason there is, with a path.
    let reason = "/home/me/.config/kard/kard-tui.conf: mode 644 lets other users read this file, \
                  and it may hold a proxy's password; make it 0600 and try again";
    app.open_settings(reason);
    for (width, height) in [(80, 24), (100, 24), (120, 30)] {
        let shown = screen(&app, width, height);
        assert!(
            shown.contains("mode 644 lets other users read")
                && shown.contains("make it 0600 and try again"),
            "{width}x{height}: {shown}"
        );
        // With the fields and the keys still there.
        assert!(
            shown.contains("proxy password") && shown.contains("Esc back"),
            "{width}x{height}: {shown}"
        );
    }
    // In the least terminal there is, the start of it is.
    assert!(
        screen(&app, 64, 14).contains("kard-tui.conf: mode 644"),
        "{}",
        screen(&app, 64, 14)
    );
}

#[test]
fn what_adding_a_buddy_says_is_shown_whole_in_a_narrow_terminal() {
    let mut app = a_client();
    app.on_key(key(KeyCode::F(3)));
    for width in [64, 70, 100, 140] {
        let shown = screen(&app, width, 14);
        // The end of it, which may be on a row of its own.
        assert!(
            shown.contains("compare fingerprints")
                && shown.contains("out of band.")
                && shown.contains("file:"),
            "{width}: {shown}"
        );
    }
}

#[test]
fn rows_are_made_at_spaces_and_where_there_are_none() {
    fn rows(text: &str, width: u16) -> Vec<String> {
        wrap(&[Span::raw(text)], width)
            .iter()
            .map(|line| {
                line.spans
                    .iter()
                    .map(|span| span.content.to_string())
                    .collect::<String>()
            })
            .collect()
    }
    assert_eq!(rows("aaa bbb ccc", 7), ["aaa bbb", "ccc"]);
    assert_eq!(rows("aaa  bbb", 4), ["aaa ", "bbb"]);
    assert_eq!(rows("aa bbbby", 6), ["aa ", "bbbby"]);
    // A word too long for a row is cut where the row ends.
    assert_eq!(rows("aaaaaa b", 5), ["aaaaa", "a b"]);
    assert_eq!(rows("aaaaaa", 3), ["aaa", "aaa"]);
    assert_eq!(rows("今天天气", 5), ["今天", "天气"]);
    // A row narrower than a grapheme: one on each, and not forever.
    assert_eq!(rows("ab", 0), ["a", "b"]);
    assert_eq!(rows("今天", 0), ["今", "天"]);
    assert!(rows("", 5).is_empty());
    assert_eq!(rows("  ", 5), ["  "]);
    // A no-break space is not a place to end a row.
    assert_eq!(rows("ok ✓ sent", 8), ["ok ✓ ", "sent"]);
    assert_eq!(
        rows(&format!("ok ✓{NB}sent"), 8),
        ["ok ", &format!("✓{NB}sent")]
    );

    // What is shown differently stays apart, and what is shown the same is together.
    let red = Style::new().fg(Color::Red);
    let line = wrap(
        &[Span::styled("ab", red), Span::raw("cd"), Span::raw("ef")],
        10,
    );
    assert_eq!(line.len(), 1);
    let styles: Vec<Style> = line[0].spans.iter().map(|span| span.style).collect();
    assert_eq!(styles, [red, Style::new()]);
    assert_eq!(line[0].spans[1].content, "cdef");
}
