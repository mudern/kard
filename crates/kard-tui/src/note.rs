//! What kard-tui says at the top of a message about the message: which group
//! it was sent to and who, as the sender has it, is in that group; who else it
//! was sent to; and whose words these are when the sender passed them on.
//!
//! This is between kard-tui's only: a convention, not the protocol's. Nothing
//! on the wire checks it. A packet is sealed and signed as every packet is, so
//! the sender stands behind what their message says of itself; but who else a
//! message went to, and whose words a passed-on message holds, is the sender's
//! word. The keys (F1) say so.
//!
//! A plain message to one buddy is sent as it was typed, with nothing added:
//! only what has something to say of itself carries a block. The block is
//! written to be read by a person too, as `kard connect` shows it whole:
//!
//! ```text
//! [kard-tui 1]
//! Group: friends
//! Members: a34145dcb62e302f 51d8d04f61b9a57b b270fb84e1c2d3f4
//!
//! see you at six
//! ```
//!
//! Whoever is no buddy may say anything, so nothing of this is read from a
//! message of theirs: [`Note::read`] is called for buddies only. A block that
//! is not whole as written here is no block: the message is shown as it came.

use kard_client::display::printable;

use crate::config::check_name;

/// The first line of a block, so that it is told from what a person types.
const BEGIN: &str = "[kard-tui 1]\n";
/// The most a block takes, in lines and in bytes: more than this is no block.
const MOST_LINES: usize = 24;
const MOST_BYTES: usize = 2048;
/// How many characters of a fingerprint a code is, as the list has it.
pub const CODE: usize = 16;
/// The most a block names: who else it went to, and who is in a group.
const MOST_NAMED: usize = 64;

/// A group as the sender has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    /// Who is in it, the sender among them: each one's code.
    pub members: Vec<String>,
}

/// Whose words a passed-on message holds, as the one passing it on says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forwarded {
    /// Their code.
    pub code: String,
    /// What the one passing it on calls them, if they said.
    pub name: Option<String>,
    /// The group it was said in, if it was.
    pub in_group: Option<String>,
}

/// Who else a message was sent to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Other {
    /// One more person, by their code.
    Code(String),
    /// A group, by the name the sender has for it.
    Group(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Note {
    pub group: Option<Group>,
    /// Who else it was sent to.
    pub cc: Vec<Other>,
    pub forwarded: Option<Forwarded>,
}

impl Note {
    pub fn is_empty(&self) -> bool {
        self.group.is_none() && self.cc.is_empty() && self.forwarded.is_none()
    }

    /// `text` as it goes on the wire: the block over it, where there is one.
    pub fn written(&self, text: &str) -> String {
        if self.is_empty() {
            return text.to_owned();
        }
        let mut out = String::from(BEGIN);
        if let Some(group) = &self.group {
            out.push_str("Group: ");
            out.push_str(&group.name);
            out.push_str("\nMembers:");
            for member in &group.members {
                out.push(' ');
                out.push_str(member);
            }
            out.push('\n');
        }
        for other in &self.cc {
            match other {
                Other::Code(code) => {
                    out.push_str("Cc: ");
                    out.push_str(code);
                }
                Other::Group(name) => {
                    out.push_str("Cc-Group: ");
                    out.push_str(name);
                }
            }
            out.push('\n');
        }
        if let Some(forwarded) = &self.forwarded {
            out.push_str("Forwarded-From: ");
            out.push_str(&forwarded.code);
            if let Some(name) = &forwarded.name {
                out.push(' ');
                out.push_str(name);
            }
            out.push('\n');
            if let Some(group) = &forwarded.in_group {
                out.push_str("Forwarded-In: ");
                out.push_str(group);
                out.push('\n');
            }
        }
        out.push('\n');
        out.push_str(text);
        out
    }

    /// The block at the top of `content`, and what comes under it, made
    /// printable. `None` where there is none that is whole as written here:
    /// then the whole of `content` is the message.
    pub fn read(content: &[u8]) -> Option<(Self, String)> {
        let rest = content.strip_prefix(BEGIN.as_bytes())?;
        // The block ends where a line ends and an empty one follows.
        let mut lines = rest.iter().enumerate();
        let end = loop {
            let (at, byte) = lines.next()?;
            if *byte == b'\n' && rest.get(at + 1) == Some(&b'\n') {
                break at;
            }
            if at >= MOST_BYTES {
                return None;
            }
        };
        let first = std::str::from_utf8(rest.get(..end)?).ok()?;
        if first.lines().count() > MOST_LINES {
            return None;
        }
        let mut said = Said::default();
        for line in first.lines() {
            let (name, value) = header(line)?;
            match name {
                "Group" => {
                    check_name(value).ok()?;
                    said.group = Some(value.to_owned());
                }
                "Members" => {
                    said.members = codes(value)?;
                }
                "Cc" => said.cc.push(Other::Code(code(value)?)),
                "Cc-Group" => {
                    check_name(value).ok()?;
                    said.cc.push(Other::Group(value.to_owned()));
                }
                "Forwarded-From" => {
                    let (whose, name) = value.split_once(' ').unwrap_or((value, ""));
                    said.forwarded = Some(Forwarded {
                        code: code(whose)?,
                        name: (!name.trim().is_empty())
                            .then(|| printable(name.trim().as_bytes()).chars().take(32).collect()),
                        in_group: None,
                    });
                }
                "Forwarded-In" => {
                    check_name(value).ok()?;
                    said.forwarded.as_mut()?.in_group = Some(value.to_owned());
                }
                // What this does not know is left alone.
                _ => {}
            }
            if said.cc.len() > MOST_NAMED {
                return None;
            }
        }
        Some((said.into_note(), printable(rest.get(end + 2..)?)))
    }
}

/// What the lines of a block said, before it is seen to be whole.
#[derive(Default)]
struct Said {
    group: Option<String>,
    members: Vec<String>,
    cc: Vec<Other>,
    forwarded: Option<Forwarded>,
}

impl Said {
    fn into_note(self) -> Note {
        Note {
            group: self.group.map(|name| Group {
                name,
                members: self.members,
            }),
            cc: self.cc,
            forwarded: self.forwarded,
        }
    }
}

/// One line of a block: a name, a colon, a space, and what it says.
fn header(line: &str) -> Option<(&str, &str)> {
    let (name, value) = line.split_once(": ")?;
    let mut chars = name.chars();
    let first = chars.next()?;
    (first.is_ascii_uppercase() && chars.all(|unit| unit.is_ascii_alphanumeric() || unit == '-'))
        .then_some((name, value))
}

/// `text` as a code, where it is one: sixteen lowercase hexadecimal characters.
fn code(text: &str) -> Option<String> {
    (text.len() == CODE
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then(|| text.to_owned())
}

fn codes(text: &str) -> Option<Vec<String>> {
    let codes: Vec<String> = text
        .split(' ')
        .filter(|code| !code.is_empty())
        .map(code)
        .collect::<Option<_>>()?;
    (codes.len() <= MOST_NAMED).then_some(codes)
}

#[cfg(test)]
#[path = "note_tests.rs"]
mod tests;
