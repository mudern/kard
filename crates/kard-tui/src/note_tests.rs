#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use kard_client::display::printable;

use super::*;

const A: &str = "a34145dcb62e302f";
const B: &str = "51d8d04f61b9a57b";
const C: &str = "b270fb84e1c2d3f4";

fn codes(text: &[&str]) -> Vec<String> {
    text.iter().map(|code| (*code).to_owned()).collect()
}

#[test]
fn what_says_something_of_itself_is_written_as_a_block_and_read_back() {
    let note = Note {
        group: Some(Group {
            name: "friends".to_owned(),
            members: codes(&[A, B, C]),
        }),
        cc: vec![Other::Code(C.to_owned()), Other::Group("work".to_owned())],
        forwarded: Some(Forwarded {
            code: B.to_owned(),
            name: Some("bob".to_owned()),
            in_group: Some("work".to_owned()),
        }),
    };
    let wire = note.written("see you at six");
    assert_eq!(
        wire,
        format!(
            "[kard-tui 1]\nGroup: friends\nMembers: {A} {B} {C}\nCc: {C}\nCc-Group: work\n\
             Forwarded-From: {B} bob\nForwarded-In: work\n\nsee you at six"
        )
    );
    assert_eq!(
        Note::read(wire.as_bytes()),
        Some((note, "see you at six".to_owned()))
    );
}

#[test]
fn a_plain_message_is_sent_as_it_was_and_read_as_it_came() {
    // Nothing to say: nothing is added.
    assert_eq!(Note::default().written("hi\nthere"), "hi\nthere");
    for said in [
        "hi",
        "",
        "[kard-tui 1] this is not a block",
        // What a person typed that happens to start like a block, and goes on.
        "[kard-tui 1]\nGroup: friends\nbut no empty line comes",
        // An empty block says nothing: the text is the message whole.
        "[kard-tui 1]\n\nhi",
    ] {
        match Note::read(said.as_bytes()) {
            None => {}
            Some((note, text)) => {
                assert!(note.is_empty(), "{said:?}: {note:?}");
                assert_eq!(text, "hi", "{said:?}");
            }
        }
    }
}

#[test]
fn a_block_that_is_not_whole_is_no_block() {
    for said in [
        // A line that is not a header.
        "[kard-tui 1]\nGroup: friends\nand then this\n\nhi".to_owned(),
        // A code that is not one: short, capital, or not hexadecimal.
        format!("[kard-tui 1]\nGroup: friends\nMembers: {A} 51d8\n\nhi"),
        format!("[kard-tui 1]\nGroup: friends\nMembers: {A} 51D8D04F61B9A57B\n\nhi"),
        "[kard-tui 1]\nCc: z70fb84e1c2d3f40\n\nhi".to_owned(),
        // A name that no group or buddy may have.
        "[kard-tui 1]\nGroup: a,b\n\nhi".to_owned(),
        "[kard-tui 1]\nCc-Group: [x]\n\nhi".to_owned(),
        format!("[kard-tui 1]\nGroup: {}\n\nhi", "x".repeat(33)),
        // Said to be in a group by a message that says whose it is not.
        "[kard-tui 1]\nForwarded-In: friends\n\nhi".to_owned(),
        // A header with nothing said.
        "[kard-tui 1]\nCc: \n\nhi".to_owned(),
        // More lines than a block takes.
        format!(
            "[kard-tui 1]\n{}\n\nhi",
            ["# once seen: left alone"; 30].join("\n")
        ),
        // More bytes than a block takes.
        format!("[kard-tui 1]\nOther: {}\n\nhi", "x".repeat(3000)),
        // More named than a block names.
        format!(
            "[kard-tui 1]\n{}\n\nhi",
            vec![format!("Cc: {A}"); 65].join("\n")
        ),
    ] {
        assert_eq!(Note::read(said.as_bytes()), None, "{said:?}");
    }
}

#[test]
fn what_this_does_not_know_is_left_alone_and_what_comes_under_is_the_message() {
    let (note, text) = Note::read(
        format!("[kard-tui 1]\nCc: {C}\nLater: something\n\nGroup: not a header of the block\nhi")
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(note.cc, vec![Other::Code(C.to_owned())]);
    assert!(note.group.is_none() && note.forwarded.is_none());
    assert_eq!(text, "Group: not a header of the block\\nhi");
}

#[test]
fn what_comes_under_a_block_is_made_printable_and_bad_bytes_are_no_refusal() {
    let (_, text) = Note::read(b"[kard-tui 1]\nCc: b270fb84e1c2d3f4\n\n\x1b[31mred\xff").unwrap();
    assert_eq!(text, printable(b"\x1b[31mred\xff"));
    // A block that is not text is no block.
    assert_eq!(Note::read(b"[kard-tui 1]\n\xff\n\nhi"), None);
}

#[test]
fn a_group_is_who_its_members_are_and_a_forward_is_whose_words_they_are() {
    // Members before the group, or after: the same is read.
    let group = Group {
        name: "a group with spaces in its name".to_owned(),
        members: codes(&[A, B]),
    };
    for said in [
        format!(
            "[kard-tui 1]\nGroup: {}\nMembers: {A} {B}\n\nhi",
            group.name
        ),
        format!(
            "[kard-tui 1]\nMembers: {A}  {B} \nGroup: {}\n\nhi",
            group.name
        ),
    ] {
        assert_eq!(
            Note::read(said.as_bytes()),
            Some((
                Note {
                    group: Some(group.clone()),
                    ..Note::default()
                },
                "hi".to_owned()
            )),
            "{said:?}"
        );
    }
    // No name said for the one whose words they are, or one that is cut short.
    for (value, name) in [
        (B.to_owned(), None),
        (format!("{B}  "), None),
        (format!("{B} bob"), Some("bob".to_owned())),
        (format!("{B} {}", "x".repeat(40)), Some("x".repeat(32))),
        (format!("{B} a\x1b[0mb"), Some("a\\x1b[0mb".to_owned())),
    ] {
        let (note, _) =
            Note::read(format!("[kard-tui 1]\nForwarded-From: {value}\n\nhi").as_bytes())
                .unwrap_or_else(|| panic!("{value:?}"));
        assert_eq!(
            note.forwarded.map(|forwarded| forwarded.name),
            Some(name),
            "{value:?}"
        );
    }
}
